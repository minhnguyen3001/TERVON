"""tree-sitter parsers for the supported languages, one per language, cached per process.

Parsing is pure C over the bytes given: no threads, no files, no network, so it runs inside the
strict engine child (seccomp filter, RLIMIT_AS, RLIMIT_NPROC=0).
"""

import os
import resource
import time
from collections.abc import Callable
from functools import cache

import tree_sitter
import tree_sitter_c
import tree_sitter_c_sharp
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_hcl
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_php
import tree_sitter_python
import tree_sitter_ruby
import tree_sitter_rust
import tree_sitter_typescript
import tree_sitter_yaml

_GRAMMARS: dict[str, Callable[[], object]] = {
    "python": tree_sitter_python.language,
    "javascript": tree_sitter_javascript.language,
    "typescript": tree_sitter_typescript.language_typescript,
    "java": tree_sitter_java.language,
    "c": tree_sitter_c.language,
    "cpp": tree_sitter_cpp.language,
    "go": tree_sitter_go.language,
    "php": tree_sitter_php.language_php,  # PHP mixed with HTML; language_php_only needs no <?php
    "ruby": tree_sitter_ruby.language,
    "rust": tree_sitter_rust.language,
    "csharp": tree_sitter_c_sharp.language,
    "yaml": tree_sitter_yaml.language,
    "hcl": tree_sitter_hcl.language,
}
LANGUAGES = tuple(_GRAMMARS)


@cache
def get_parser(language: str) -> tree_sitter.Parser:
    if language not in _GRAMMARS:
        raise ValueError("unsupported language")
    return tree_sitter.Parser(tree_sitter.Language(_GRAMMARS[language]()))


def parse(language: str, source: bytes) -> tree_sitter.Tree:
    return get_parser(language).parse(source)


# Some small inputs make tree-sitter's error recovery blow up: 100 KB of `a<` takes about 27 s
# and 13 GB in Java, 1 MB about 5 s and 2.8 GB in C++ (measured). Much of that cost lands in one
# stretch where the progress callback is not called, so a callback alone cannot stop it.
# parse_bounded therefore parses growing prefixes (1 KB, then 4x each time, then the whole input)
# and gives up when a prefix shows a cost that would not fit: normal code costs about 0.06-0.5 us
# per byte (measured on about 2,300 real files), the pathological inputs 2-50 us per byte at
# 1-16 KB and growing faster than the input. The next prefix's time and (on Linux) memory are
# predicted from the growth so far. The cost depends on how the sample ends (measured: C `a[<`
# repeated costs 9 MB at 16 KB but 689 MB at 20 KB, by where the cut falls), so a sample is the
# input's start cut where the bytes before the cut repeat the bytes before the input's real tail
# (found with rfind; a plain cut if there is none), then that real tail.
# Total work is about 4/3 of one full parse.
_FIRST_STAGE = 1024
_CHUNK = 256  # small: a query predicate reads each node's text through this reader again
_MAX_US_PER_BYTE = 1.5
_MIN_STAGE_S = 0.005  # below this a stage's time is noise
_MEMORY_MARGIN = 64 * 2**20  # kept free under RLIMIT_AS for the reply and the rest of the run
_CHECK_EVERY = 16  # progress callbacks (each about 10-30 input bytes) between checks
_GROWTH = 4  # each sample is this many times the last
_TAIL = 16  # the input's last bytes, ending every sample
_KEY = 16  # bytes before the tail that the cut must repeat
_RETRY_BELOW_S = 0.1  # a sample this fast that looks too slow is timed once more (pauses)


def _as_limit() -> int | None:
    """The address-space limit when one is set and /proc can be read (Linux), else None."""
    soft = resource.getrlimit(resource.RLIMIT_AS)[0]
    if soft == resource.RLIM_INFINITY or not os.path.exists("/proc/self/statm"):
        return None
    return soft


def _statm(field: int) -> int:
    """Field 0 is the address-space size (what RLIMIT_AS limits), field 1 the resident size."""
    with open("/proc/self/statm", "rb") as f:
        return int(f.read().split()[field]) * os.sysconf("SC_PAGE_SIZE")


def _peak_since_reset() -> int | None:
    """Resident peak (VmHWM) since the last _reset_peak, in bytes; None if unavailable."""
    try:
        with open("/proc/self/status", "rb") as f:
            for line in f:
                if line.startswith(b"VmHWM:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


def _reset_peak() -> bool:
    try:
        with open("/proc/self/clear_refs", "wb") as f:
            f.write(b"5")
        return True
    except OSError:
        return False


def _reader(data: bytes) -> Callable[[int, tree_sitter.Point], bytes]:
    return lambda offset, _point: data[offset : offset + _CHUNK]


def _sample(source: bytes, size: int) -> bytes:
    """About `size` bytes: the start of `source` cut in phase with its end, then its last bytes."""
    if size >= len(source) or size < 4 * (_TAIL + _KEY):
        return source[:size]
    tail = source[-_TAIL:]
    key = source[-_TAIL - _KEY : -_TAIL]
    found = source.rfind(key, size // 2, size - _TAIL)
    cut = found + _KEY if found >= 0 else size - _TAIL
    return source[:cut] + tail


def parse_bounded(
    language: str, source: bytes, max_seconds: float, halt: Callable[[], bool]
) -> tree_sitter.Tree | None:
    """Parse `source`, or return None if it would cost more than `max_seconds`, more memory than
    the address-space limit leaves free (Linux), or `halt()` returns True. This is a heuristic on
    samples taken from the start of the file: a benign prefix followed by a hostile tail is NOT
    caught and can end the child (engine crash). The runner's crash search
    (workers.runner.without_crashing_files) then finds such files and runs again without them,
    counted as engine_crash; past its limits the analysis fails closed as before."""
    parser = get_parser(language)
    limit = _as_limit()
    start = time.monotonic()
    calls = 0

    def progress(_offset: int, _has_error: bool) -> bool:
        nonlocal calls
        calls += 1
        if calls % _CHECK_EVERY:
            return False
        if halt() or time.monotonic() - start > max_seconds:
            return True
        return limit is not None and _statm(0) > limit - _MEMORY_MARGIN

    def timed(stage: bytes) -> tuple[tree_sitter.Tree | None, float]:
        t0 = time.monotonic()
        try:
            return parser.parse(_reader(stage), progress_callback=progress), time.monotonic() - t0
        except ValueError:  # halted by progress(): "Parsing failed"
            parser.reset()  # otherwise the next parse would resume this one
            return None, 0.0

    def too_slow(seconds: float, size: int) -> bool:
        return seconds > _MIN_STAGE_S and seconds / size * 1e6 > _MAX_US_PER_BYTE

    size = min(_FIRST_STAGE, len(source))
    last_s = last_mem = 0.0
    while True:
        stage = _sample(source, size)
        measure_memory = limit is not None and _reset_peak()
        base = _statm(1) if measure_memory else 0
        tree, seconds = timed(stage)
        if tree is None or size == len(source):
            return tree
        del tree
        if (
            too_slow(seconds, size) and seconds < _RETRY_BELOW_S
        ):  # once more, so a pause of this process is not mistaken
            tree, again = timed(stage)  # this cost was just survived, so it is safe to repeat
            if tree is None:
                return None
            seconds = min(seconds, again)
            del tree
        if too_slow(seconds, size):
            return None
        growth = max(_GROWTH, seconds / last_s) if last_s > _MIN_STAGE_S else _GROWTH**2
        if time.monotonic() - start + seconds * growth > max_seconds:
            return None
        if measure_memory:
            peak = _peak_since_reset()
            mem = max(0.0, float(peak) - base) if peak is not None else 0.0
            mem_growth = max(_GROWTH, mem / last_mem) if last_mem > 2**20 else _GROWTH**2
            assert limit is not None
            if _statm(0) + mem * mem_growth > limit - _MEMORY_MARGIN:
                return None
            last_mem = mem
        last_s = seconds
        size = min(size * _GROWTH, len(source))
