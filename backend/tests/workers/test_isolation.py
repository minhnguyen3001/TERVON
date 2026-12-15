import os
import subprocess
import sys
import time
from typing import Any

import pytest

import tervon.workers.isolation as iso
from tervon.engines.base import AnalysisInput, Severity
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType
from tervon.workers.isolation import (
    AnalysisTimeout,
    EngineCrashed,
    InvalidReply,
    IsolationUnavailable,
    run_isolated,
)

HELPERS = ("tests.workers.isolation_engines",)
MB = 1_000_000
ITEM = AnalysisInput(
    InputType.EMAIL,
    "a\nb.eml",
    b"hello \xe2\x9c\x93 body",
    (Indicator(IndicatorKind.SHA256, "ab" * 32), Indicator(IndicatorKind.URL, "https://x.test/")),
)
linux_only = pytest.mark.skipif(
    sys.platform != "linux",
    reason="strict isolation (unshare --net) and RLIMIT_AS are only enforced on Linux",
)


def run(name: str, timeout_s: float = 20, memory: int = 512 * MB, **kw: Any) -> Any:
    return run_isolated(name, ITEM, timeout_s, memory, "none", extra_modules=HELPERS, **kw)


def test_normal_engine_result_roundtrips() -> None:
    result = run("t_echo")
    (f,) = result.findings
    assert f.evidence == "hello ✓ body"
    assert f.explanation == "email|a\nb.eml|2"
    assert f.severity is Severity.HIGH
    assert (f.prediction, f.confidence, f.cwe) == ("p", 0.5, "CWE-79")
    assert (f.file_path, f.line_start, f.line_end) == ("a/b.py", 3, 4)
    assert result.indicators == (Indicator(IndicatorKind.DOMAIN, "x.test"),)


def test_builtin_engine_runs_without_extra_modules() -> None:
    result = run_isolated("indicator_inventory", ITEM, 20, 512 * MB, "none")
    assert result.findings[0].category == "indicator-inventory"


def test_timeout_kills_child(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[subprocess.Popen[bytes]] = []
    real_popen = subprocess.Popen

    def spy(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        proc = real_popen(*args, **kwargs)
        started.append(proc)
        return proc

    monkeypatch.setattr("subprocess.Popen", spy)
    t0 = time.monotonic()
    with pytest.raises(AnalysisTimeout):
        run("t_sleep", timeout_s=1)
    assert time.monotonic() - t0 < 10
    (proc,) = started
    assert proc.returncode is not None  # reaped
    with pytest.raises(ProcessLookupError):
        os.kill(proc.pid, 0)


@linux_only
def test_memory_limit_enforced() -> None:
    assert run("t_hog", memory=4000 * MB).findings  # the engine itself works with room
    with pytest.raises(EngineCrashed):
        run("t_hog", memory=256 * MB)


@linux_only
def test_strict_mode_blocks_network() -> None:
    result = run_isolated("t_net", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)
    assert result.findings[0].evidence == "ifaces=;connected=no"  # nothing up, no route out


def test_strict_unavailable_raises_not_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_popen(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("must not start a child")

    monkeypatch.setattr("subprocess.Popen", no_popen)
    monkeypatch.setattr("sys.platform", "darwin")
    with pytest.raises(IsolationUnavailable):
        run_isolated("t_echo", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(IsolationUnavailable):
        run_isolated("t_echo", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)


def test_strict_refused_when_unshare_cannot_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("shutil.which", lambda _: "/bin/false")  # every probe fails
    iso._probe_unshare.cache_clear()
    try:
        with pytest.raises(IsolationUnavailable):
            run_isolated("t_echo", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)
    finally:
        iso._probe_unshare.cache_clear()


@pytest.mark.parametrize("name", ["t_crash", "t_raise"])
def test_child_crash_becomes_failure_not_worker_crash(name: str) -> None:
    with pytest.raises(EngineCrashed) as info:
        run(name)
    assert "hello" not in str(info.value)  # carries exit status only, never child output


def test_unknown_engine_is_a_failure() -> None:
    with pytest.raises(EngineCrashed):
        run("no_such_engine")


def test_oversized_reply_is_a_failure() -> None:
    t0 = time.monotonic()
    with pytest.raises(InvalidReply):
        run("t_noisy")
    assert time.monotonic() - t0 < 15


def test_malformed_reply_is_a_failure() -> None:
    with pytest.raises(InvalidReply):
        run("t_garbage")


def test_child_gets_no_secrets_and_no_db_layer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TERVON_SERVER_SECRET", "s" * 40)
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@h/d")
    evidence = run("t_env").findings[0].evidence
    keys = evidence.split(";")[0].removeprefix("keys=").split(",")
    assert not [k for k in keys if k.startswith("TERVON_") or "DATABASE" in k]
    assert evidence.endswith(";db=False")


@pytest.mark.parametrize("bad", ["os;rm", "../x", "", "a..b", "1abc"])
def test_extra_modules_must_be_dotted_names(bad: str) -> None:
    with pytest.raises(ValueError):
        run_isolated("t_echo", ITEM, 20, 512 * MB, "none", extra_modules=(bad,))


def test_none_mode_warns_once(caplog: pytest.LogCaptureFixture) -> None:
    monkey_flag = iso._warned_none
    iso._warned_none = False
    try:
        with caplog.at_level("WARNING", logger=iso.__name__):
            run("t_echo")
            run("t_echo")
        assert sum("isolation is off" in r.getMessage() for r in caplog.records) == 1
    finally:
        iso._warned_none = monkey_flag


@linux_only
def test_strict_refused_when_child_still_has_network(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "lo" in iso.up_interfaces()  # the check sees real interfaces here
    monkeypatch.setattr(iso, "_network_wrapper", lambda mode: [])  # a broken wrapper
    with pytest.raises(IsolationUnavailable):
        run_isolated("t_echo", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)
