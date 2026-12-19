"""Task 1 feasibility spike: the tree-sitter grammars parse every supported language, survive
deeply nested input, and run inside the strict engine child (network namespace, seccomp filter,
512 MB address space, no threads). The big single-line parses print their measured seconds and
peak RSS (run with -s to see them)."""

import json
import sys
from typing import Any

import pytest

from tervon.engines.base import AnalysisInput
from tervon.engines.codebase.parsers import LANGUAGES, get_parser, parse
from tervon.intake.types import InputType
from tervon.workers.isolation import EngineCrashed, run_isolated
from tests.engines.codebase.sources import DEPTH, HELLO, NESTED

HELPERS = ("tests.engines.codebase.parser_engines",)
MB = 1_000_000
EXPECTED_ROOT = {
    "python": "module",
    "javascript": "program",
    "typescript": "program",
    "java": "program",
    "c": "translation_unit",
    "cpp": "translation_unit",
    "go": "source_file",
}
linux_only = pytest.mark.skipif(
    sys.platform != "linux", reason="strict isolation and RLIMIT_AS are only enforced on Linux"
)
MODE = "strict" if sys.platform == "linux" else "none"


def _item(data: bytes) -> AnalysisInput:
    return AnalysisInput(InputType.REPOSITORY, "x.zip", data, ())


def test_languages_are_the_supported_set() -> None:
    assert set(LANGUAGES) == set(EXPECTED_ROOT)


@pytest.mark.parametrize("language", sorted(EXPECTED_ROOT))
def test_each_language_parses_a_hello_world(language: str) -> None:
    root = parse(language, HELLO[language]).root_node
    assert (root.type, root.has_error) == (EXPECTED_ROOT[language], False)
    assert root.end_byte == len(HELLO[language])


def test_parser_is_cached_and_unknown_language_raises() -> None:
    assert get_parser("go") is get_parser("go")
    with pytest.raises(ValueError):
        get_parser("cobol")
    with pytest.raises(ValueError):
        parse("ruby", b"puts 1")


@pytest.mark.parametrize("language", sorted(EXPECTED_ROOT))
def test_deeply_nested_source_does_not_crash(language: str) -> None:
    for source in NESTED:
        root = parse(language, source).root_node  # a tree, often an ERROR root: no crash
        assert root.type in (EXPECTED_ROOT[language], "ERROR")
        assert root.end_byte == 2 * DEPTH


@linux_only
def test_parse_runs_in_strict_child() -> None:
    result = run_isolated("t_parse_all", _item(b""), 30, 512 * MB, "strict", extra_modules=HELPERS)
    out = json.loads(result.findings[0].evidence)
    for language, root in EXPECTED_ROOT.items():
        assert out[language] == [root, False, [2 * DEPTH] * len(NESTED)]


def _single_line_js(size_mb: int) -> bytes:
    unit = b"var a=[1,2,3].map(function(x){return x*2});"
    source = unit * (size_mb * MB // len(unit) + 1)  # just over size_mb MB, whole statements
    assert b"\n" not in source and len(source) >= size_mb * MB
    return source


@pytest.mark.parametrize(("size_mb", "mode", "mem"), [(1, MODE, 512 * MB), (5, "none", 4000 * MB)])
def test_parse_1mb_and_5mb_single_line_time_and_memory(size_mb: int, mode: Any, mem: int) -> None:
    # Dense minified JS costs about 95 MB of RSS per MB of source (measured), so 5 MB does not
    # fit the strict child's 512 MB; it is timed here without the memory limit (see next test).
    source = _single_line_js(size_mb)
    result = run_isolated("t_parse_big", _item(source), 30, mem, mode, extra_modules=HELPERS)
    stats = json.loads(result.findings[0].evidence)
    print(
        f"\n[measured] {sys.platform} mode={mode} limit={mem // MB} MB, {size_mb} MB single line: "
        f"{stats['seconds']:.3f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB "
        f"(before parse {stats['rss_before'] / MB:.1f} MB)"
    )
    assert stats["root"] == "program" and stats["end_byte"] == len(source)
    assert stats["seconds"] < 10


@linux_only
def test_5mb_single_line_over_the_strict_memory_limit_fails_closed() -> None:
    # Measured: 4 MB fits (about 406 MB peak RSS); at 5 MB tree-sitter's allocation fails inside
    # the C parser and the child dies with SIGSEGV. The parent sees a crash, never a partial
    # result. The engine must cap per-file bytes well below this (Task 2: 1 MB).
    with pytest.raises(EngineCrashed):
        run_isolated(
            "t_parse_big", _item(_single_line_js(5)), 30, 512 * MB, "strict", extra_modules=HELPERS
        )
