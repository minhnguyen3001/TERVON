"""Crash search: when the codebase child crashes, the runner runs an adaptive binary search over
prefixes of the member list (probe the first part; a crash there narrows into it, no crash puts
the culprit in the rest), finds up to 8 members after which the child crashes, and runs once
more without them (engine_crash). A crash from cumulative memory can blame an innocent file.

The unit tests fake the crash in the runner (a chosen member index "crashes" the child); the
engine itself runs in-process. The strict test crashes a real 512 MB child. All repositories
here are synthetic, built in memory."""

import io
import sys
import time
import zipfile
from collections.abc import Callable, Iterable

import pytest

from tervon.engines.base import AnalysisInput, EngineResult, MemberSelection
from tervon.engines.base import Engine as DetectionEngine
from tervon.engines.codebase import CodebaseEngine
from tervon.intake.types import InputType
from tervon.workers import runner as runner_mod
from tervon.workers.isolation import AnalysisTimeout, EngineCrashed, run_isolated
from tervon.workers.runner import MAX_RETRY_RUNS, RETRY_MESSAGE, run_direct, without_crashing_files

MB = 1_000_000
SECRET_LINE = b'key = "AK' + b'IASYNTHETICTEST000"\n'
linux_only = pytest.mark.skipif(
    sys.platform != "linux", reason="strict isolation and RLIMIT_AS are only enforced on Linux"
)


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _repo(n: int, secret_at: int | None = None) -> AnalysisInput:
    """`n` small Python files src/f000.py ... in sorted order; one holds a secret."""
    files = {f"src/f{i:03d}.py": b"x = 1\n" for i in range(n)}
    if secret_at is not None:
        files[f"src/f{secret_at:03d}.py"] = SECRET_LINE
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", _zip(files), ())


def _selected(members: MemberSelection | None, n: int) -> set[int]:
    if members is None:
        return set(range(n))
    return set(range(members.lo, min(members.hi, n))) - set(members.exclude)


class FakeChild:
    """A runner whose child "crashes" when it would read a culprit member (or, with `together`,
    only when it would read all of them), else runs the engine in-process."""

    def __init__(self, n: int, culprits: Iterable[int], together: bool = False) -> None:
        self.n, self.culprits, self.together = n, set(culprits), together
        self.calls: list[tuple[MemberSelection | None, float]] = []

    def __call__(
        self, engine: DetectionEngine, item: AnalysisInput, timeout_s: float
    ) -> EngineResult:
        self.calls.append((item.members, timeout_s))
        chosen = _selected(item.members, self.n) & self.culprits
        if chosen == self.culprits if self.together else chosen:
            raise EngineCrashed(-11)
        return run_direct(engine, item, timeout_s)


def _search(item: AnalysisInput, child: Callable[..., EngineResult], timeout_s: float = 30):
    retries: list[None] = []
    result = without_crashing_files(
        CodebaseEngine(), item, child, lambda: retries.append(None), timeout_s
    )
    return result, len(retries)


def _rules(result: EngineResult) -> dict[str, str]:
    return {f.rule_id or "": f.evidence for f in result.findings}


def test_one_culprit_is_skipped_and_the_rest_is_analysed() -> None:
    child = FakeChild(10, {3})
    result, retries = _search(_repo(10, secret_at=7), child)
    rules = _rules(result)
    assert "secret.aws_access_key" in rules
    assert rules["code.truncated"] == "Skipped: engine_crash 1"
    assert rules["code.inventory"] == "source:python 10"  # the skipped file is listed too
    assert retries == len(child.calls) <= MAX_RETRY_RUNS
    assert child.calls[0][0] == MemberSelection(0, 0)  # the count probe
    assert child.calls[-1][0] == MemberSelection(0, 10, (3,))  # one final run over the rest


def test_one_culprit_in_1000_members_takes_12_runs() -> None:
    child = FakeChild(1000, {999})
    result, retries = _search(_repo(1000, secret_at=0), child)
    rules = _rules(result)
    assert "secret.aws_access_key" in rules
    assert rules["code.truncated"] == "Skipped: engine_crash 1"
    assert retries == 12  # count probe, 10 first-half probes, final run
    assert child.calls[-1][0] == MemberSelection(0, 1000, (999,))


def test_a_final_run_that_still_crashes_starts_a_second_search() -> None:
    child = FakeChild(10, {0, 9})  # the first and the last member
    result, retries = _search(_repo(10, secret_at=5), child)
    rules = _rules(result)
    assert "secret.aws_access_key" in rules
    assert rules["code.truncated"] == "Skipped: engine_crash 2"
    selections = [m for m, _ in child.calls]
    assert MemberSelection(0, 10, (0,)) in selections  # the first final run, which crashed
    assert selections[-1] == MemberSelection(0, 10, (0, 9))
    assert retries == 10  # count, 3 probes, final (crashes), 4 probes, final


def test_a_selection_probe_never_reads_outside_its_range() -> None:
    child = FakeChild(10, {1, 6})
    _search(_repo(10), child)
    probes = [m for m, _ in child.calls[1:] if m is not None and m.hi < 10]
    assert probes and all(m.lo <= c < m.hi for m in probes for c in m.exclude)


def test_the_run_cap_stops_a_search_that_needs_more() -> None:
    child = FakeChild(1000, {0, 999})  # 1 + 10 + 1 + 10 + 1 runs needed
    with pytest.raises(EngineCrashed):
        _search(_repo(1000), child)
    assert len(child.calls) == MAX_RETRY_RUNS == 16


def test_eight_culprits_are_skipped_and_nine_fail_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runner_mod, "MAX_RETRY_RUNS", 1000)  # so only the culprit cap stops it
    child = FakeChild(8, set(range(8)))
    result, _ = _search(_repo(8), child)
    assert _rules(result)["code.truncated"] == "Skipped: engine_crash 8"
    child = FakeChild(9, set(range(9)))
    with pytest.raises(EngineCrashed):
        _search(_repo(9), child)
    assert all(len(m.exclude) <= 8 for m, _ in child.calls if m is not None)


def test_a_crash_no_single_member_explains_fails_as_before() -> None:
    child = FakeChild(10, {2, 7}, together=True)  # only both together crash it
    with pytest.raises(EngineCrashed):
        _search(_repo(10), child)
    assert len(child.calls) < MAX_RETRY_RUNS  # stops when the search ends on a skipped member


def test_a_crashing_count_probe_fails_as_before() -> None:
    def always(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        raise EngineCrashed(-9)

    with pytest.raises(EngineCrashed):
        _search(_repo(3), always)


def test_a_probe_timeout_fails_as_before_and_stops_the_search() -> None:
    calls = []

    def times_out(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        calls.append(item.members)
        if len(calls) == 2:
            raise AnalysisTimeout()
        return FakeChild(10, {3})(engine, item, timeout_s)

    with pytest.raises(EngineCrashed):
        _search(_repo(10), times_out)
    assert len(calls) == 2


def test_the_time_budget_is_twice_the_timeout_and_bounds_each_child() -> None:
    timeouts: list[float] = []

    def slow_crash(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        timeouts.append(timeout_s)
        time.sleep(0.3)
        if item.members == MemberSelection(0, 0):
            return EngineResult(findings=(), indicators=(), members=64)
        raise EngineCrashed(-11)

    start = time.monotonic()
    with pytest.raises(EngineCrashed):
        _search(_repo(1), slow_crash, timeout_s=0.5)
    assert time.monotonic() - start < 1.0 + 0.3 + 0.2  # 2 x 0.5 s, plus the last child's sleep
    assert 2 <= len(timeouts) < MAX_RETRY_RUNS
    assert all(0 < t <= 0.5 for t in timeouts)
    assert timeouts[-1] < 0.5  # the last child only got what was left


def test_retry_message_is_fixed_vocabulary() -> None:
    assert RETRY_MESSAGE == "codebase engine crashed; retrying without some files"
    assert runner_mod.MAX_CULPRITS == 8


# A Java file the sampling in parse_bounded passes (a normal start) whose tail makes tree-sitter's
# error recovery take far more than the 512 MB strict child has: the child dies (Task 2 limit).
HOSTILE_JAVA = b"class A { int x = 1; }\n" * 700 + b"a<" * 10_000


@linux_only
def test_strict_child_crash_is_bisected_and_the_secret_survives() -> None:
    files = {f"src/f{i:02d}.py": b"x = 1\n" for i in range(20)}
    files["src/f05.py"] = SECRET_LINE
    files["src/f13.java"] = HOSTILE_JAVA
    item = AnalysisInput(InputType.REPOSITORY, "repo.zip", _zip(files), ())

    def strict(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        return run_isolated(engine.name, item, timeout_s, 512 * 2**20, "strict")

    with pytest.raises(EngineCrashed):  # the whole repository crashes the child today
        strict(CodebaseEngine(), item, 30)
    start = time.monotonic()
    result, retries = _search(item, strict)
    seconds = time.monotonic() - start
    print(f"\n[measured] crash search, strict 512 MB: {seconds:.2f} s, {retries} child runs")
    rules = _rules(result)
    assert "secret.aws_access_key" in rules
    assert rules["code.truncated"] == "Skipped: engine_crash 1"
    assert retries <= MAX_RETRY_RUNS and seconds < 60
