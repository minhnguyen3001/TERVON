import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import tervon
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


def test_rule_id_and_plain_roundtrip_through_child() -> None:
    (f,) = run("t_echo").findings
    assert (f.rule_id, f.plain) == ("test.rule", "A plain sentence.")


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


@linux_only
@pytest.mark.skipif(
    sys.platform == "linux" and os.getuid() == 0,
    reason="a root parent maps to root in the child's user namespace; the worker runs non-root",
)
def test_strict_child_has_no_capabilities() -> None:
    # `unshare -r` would make the child root with every capability in its namespace (netlink,
    # nf_tables); mapping the current uid leaves it an ordinary user with none.
    result = run_isolated("t_caps", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)
    zero = "0000000000000000"
    assert result.findings[0].evidence == f"uid={os.getuid()};prm={zero};eff={zero}"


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


def test_strict_wrapper_maps_current_user_and_never_tries_root_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        tried.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/unshare")
    monkeypatch.setattr("subprocess.run", fake_run)
    iso._probe_unshare.cache_clear()
    try:
        assert iso._network_wrapper("strict") == ["/usr/bin/unshare", "--map-current-user", "--net"]
    finally:
        iso._probe_unshare.cache_clear()
    assert [cmd[:3] for cmd in tried] == [["/usr/bin/unshare", "--map-current-user", "--net"]]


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


@pytest.mark.parametrize("members", [b"-1", b"true", b'"3"', b"1.5", b"2147483648"])
def test_bad_member_count_in_reply_is_a_failure(members: bytes) -> None:
    item = AnalysisInput(InputType.EMAIL, None, members, ())
    with pytest.raises(InvalidReply):
        run_isolated("t_bad_members", item, 20, 512 * MB, "none", extra_modules=HELPERS)


def test_good_member_count_in_reply_roundtrips() -> None:
    item = AnalysisInput(InputType.EMAIL, None, b"7", ())
    result = run_isolated("t_bad_members", item, 20, 512 * MB, "none", extra_modules=HELPERS)
    assert result.members == 7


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


@pytest.mark.skipif(
    sys.platform != "linux", reason="/proc and prctl(PR_SET_DUMPABLE) exist only on Linux"
)
def test_child_cannot_read_parent_environ() -> None:
    # The worker calls harden_process() at startup; this test process stands in for the worker.
    iso.harden_process()
    assert run("t_proc").findings[0].evidence == "denied"


def test_harden_process_is_safe_on_any_platform() -> None:
    iso.harden_process()


def test_child_runs_in_an_empty_temp_dir_that_is_removed() -> None:
    cwd, listing = run("t_cwd").findings[0].evidence.split("|")
    assert listing == ""
    # Not the code root: ../.env and friends must not be reachable by relative path.
    assert os.path.realpath(cwd) != os.path.realpath(Path(tervon.__file__).resolve().parents[1])
    assert not os.path.exists(cwd)


def test_child_failing_before_it_is_ready_is_isolation_failure_in_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A wrapper that dies before Python starts, like `unshare` failing at spawn time.
    monkeypatch.setattr(iso, "_network_wrapper", lambda mode: ["/bin/sh", "-c", "exit 1", "sh"])
    with pytest.raises(IsolationUnavailable):
        run_isolated("t_echo", ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)
    with pytest.raises(EngineCrashed):  # without strict it is an ordinary crash
        run("t_echo")


# --- In-child seccomp filter (strict mode): no nested namespaces -------------------------------


def strict(name: str) -> Any:
    return run_isolated(name, ITEM, 20, 512 * MB, "strict", extra_modules=HELPERS)


@linux_only
def test_child_cannot_unshare_user_namespace() -> None:
    assert strict("t_unshare").findings[0].evidence == "rc=-1;errno=EPERM"


@linux_only
def test_child_cannot_setns() -> None:
    assert strict("t_setns").findings[0].evidence == "rc=-1;errno=EPERM"


@linux_only
def test_child_clone_with_newuser_denied() -> None:
    assert strict("t_clone").findings[0].evidence == "rc=-1;errno=EPERM"


@linux_only
def test_child_can_still_run_normal_engines_and_threads() -> None:
    result = run_isolated("indicator_inventory", ITEM, 20, 512 * MB, "strict")
    assert result.findings[0].category == "indicator-inventory"
    assert strict("t_echo").findings[0].evidence == "hello ✓ body"
    nnp, filters = strict("t_seccomp_status").findings[0].evidence.split(";")
    assert nnp == "nnp=1"
    # One filter more than a none-mode child, which inherits only what this process has.
    none_filters = run("t_seccomp_status").findings[0].evidence.split(";")[1]
    assert int(filters.removeprefix("filters=")) == int(none_filters.removeprefix("filters=")) + 1
    # The engine child cannot start threads anyway (RLIMIT_NPROC=0), so threads and a
    # subprocess are proven in a plain filtered process: glibc's clone3 gets ENOSYS and falls
    # back to clone.
    script = (
        "import subprocess, threading\n"
        "from tervon.workers.seccomp_child import install_child_filter\n"
        "install_child_filter()\n"
        "done = []\n"
        "ts = [threading.Thread(target=done.append, args=(i,)) for i in range(4)]\n"
        "[t.start() for t in ts]; [t.join() for t in ts]\n"
        "out = subprocess.run(['true']).returncode\n"
        "print(sorted(done), out)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=30, check=True
    )
    assert done.stdout == "[0, 1, 2, 3] 0\n"


@linux_only
def test_filter_failure_raises_isolation_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    # The child is another process, so the failing install is patched in there: the wrapper
    # runs the child module with install_child_filter replaced by one that raises.
    boom = (
        "import runpy, tervon.workers.seccomp_child as s\n"
        "def boom(): raise OSError('install failed')\n"
        "s.install_child_filter = boom\n"
        "runpy.run_module('tervon.workers.isolation', run_name='__main__')\n"
    )
    real = iso._network_wrapper("strict")
    monkeypatch.setattr(iso, "_network_wrapper", lambda mode: [*real, sys.executable, "-c", boom])
    with pytest.raises(IsolationUnavailable):
        strict("t_echo")


def _child_main_in_process(monkeypatch: pytest.MonkeyPatch, strict_mode: bool) -> io.BytesIO:
    header = {
        "engine": "indicator_inventory",
        "modules": [],
        "strict": strict_mode,
        "input_type": "email",
        "filename": "a.eml",
        "indicators": [],
    }
    line = json.dumps(header).encode() + b"\n"
    stdin, stdout = io.BytesIO(line + b"untrusted body"), io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(stdin))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(stdout))
    monkeypatch.setattr(iso, "up_interfaces", lambda: [])
    monkeypatch.setattr(iso, "harden_process", lambda: None)  # keep pytest itself dumpable

    def failing_install() -> None:
        # Installed before the input is read and before the child says it is ready.
        assert stdin.tell() == len(line)
        assert stdout.getvalue() == b""
        raise OSError("install failed")

    monkeypatch.setattr("tervon.workers.seccomp_child.install_child_filter", failing_install)
    return stdout


def test_filter_installed_before_input_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    stdout = _child_main_in_process(monkeypatch, strict_mode=True)
    with pytest.raises(OSError, match="install failed"):
        iso._child_main()
    assert stdout.getvalue() == b""  # no ready byte, so the parent reports isolation unavailable


def test_noop_in_none_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    stdout = _child_main_in_process(monkeypatch, strict_mode=False)
    assert iso._child_main() == 0
    sys.stdout.flush()
    assert stdout.getvalue()[:1] == b"R"
