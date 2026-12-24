"""Test-only engines for the isolation runner. The child imports this module by name through
run_isolated(extra_modules=...), so it must stay importable as `tests.workers.isolation_engines`
from the backend directory and must not import the database layer."""

import ctypes
import errno
import os
import platform
import socket
import sys
import time

from tervon.engines import registry
from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType
from tervon.workers.isolation import up_interfaces


def _result(evidence: str) -> EngineResult:
    finding = FindingData(
        category="test", severity=Severity.LOW, evidence=evidence, explanation="x", remediation="r"
    )
    return EngineResult(findings=(finding,), indicators=())


class _Base:
    version = "1.0"
    input_types = frozenset(InputType)
    name = ""

    def analyze(self, item: AnalysisInput) -> EngineResult:
        raise NotImplementedError


class Echo(_Base):
    name = "t_echo"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        finding = FindingData(
            category="echo",
            severity=Severity.HIGH,
            evidence=item.data.decode(),
            explanation=f"{item.input_type}|{item.filename}|{len(item.indicators)}",
            remediation="r",
            prediction="p",
            confidence=0.5,
            cwe="CWE-79",
            file_path="a/b.py",
            line_start=3,
            line_end=4,
            rule_id="test.rule",
            plain="A plain sentence.",
        )
        return EngineResult(
            findings=(finding,), indicators=(Indicator(IndicatorKind.DOMAIN, "x.test"),)
        )


class Sleeper(_Base):
    name = "t_sleep"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        time.sleep(60)
        return _result("woke")


class Hog(_Base):
    name = "t_hog"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        block = bytearray(1024 * 1024 * 1024)  # 1 GiB
        return _result(str(len(block)))


class Crash(_Base):
    name = "t_crash"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        os._exit(7)


class Raises(_Base):
    name = "t_raise"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        raise RuntimeError(item.data.decode())


class Noisy(_Base):
    """Writes past the reply size cap."""

    name = "t_noisy"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        chunk = b"x" * (1024 * 1024)
        for _ in range(64):
            sys.stdout.buffer.write(chunk)
        sys.stdout.flush()
        os._exit(0)


class Garbage(_Base):
    """Replies with JSON that is not a valid EngineResult."""

    name = "t_garbage"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        sys.stdout.write('{"findings": [{"category": "c", "severity": "NOPE"}], "indicators": []}')
        sys.stdout.flush()
        os._exit(0)


class BadMembers(_Base):
    """Replies with a member count that is not a small non-negative integer."""

    name = "t_bad_members"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        sys.stdout.write(f'{{"findings": [], "indicators": [], "members": {item.data.decode()}}}')
        sys.stdout.flush()
        os._exit(0)


class Env(_Base):
    """Reports its environment variable names and whether the DB layer got loaded."""

    name = "t_env"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        db = any(m.startswith(("sqlalchemy", "tervon.db", "tervon.core")) for m in sys.modules)
        return _result(f"keys={','.join(sorted(os.environ))};db={db}")


class Net(_Base):
    """Reports its network interfaces and whether an outbound connection could be opened."""

    name = "t_net"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        names = ",".join(sorted(up_interfaces()))
        try:
            socket.create_connection(("1.1.1.1", 53), timeout=2).close()
            connected = "yes"
        except OSError:
            connected = "no"
        return _result(f"ifaces={names};connected={connected}")


class Proc(_Base):
    """Tries to read the parent's environment through /proc."""

    name = "t_proc"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        try:
            with open(f"/proc/{os.getppid()}/environ", "rb") as f:
                f.read()
            outcome = "read"
        except PermissionError:
            outcome = "denied"
        except OSError as exc:
            outcome = type(exc).__name__
        return _result(outcome)


class Caps(_Base):
    """Reports its uid and its permitted and effective capability sets."""

    name = "t_caps"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        with open("/proc/self/status") as f:
            caps = dict(
                line.split(":\t", 1) for line in f.read().splitlines() if line.startswith("Cap")
            )
        return _result(f"uid={os.getuid()};prm={caps['CapPrm']};eff={caps['CapEff']}")


class Cwd(_Base):
    """Reports its working directory and what is in it."""

    name = "t_cwd"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        return _result(f"{os.getcwd()}|{','.join(os.listdir('.'))}")


def _errno_result(rc: int) -> EngineResult:
    err = ctypes.get_errno()
    return _result(f"rc={rc};errno={errno.errorcode.get(err, err)}")


class Unshare(_Base):
    """Tries to make a nested user namespace with unshare(CLONE_NEWUSER)."""

    name = "t_unshare"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        libc = ctypes.CDLL(None, use_errno=True)
        return _errno_result(libc.unshare(0x10000000))


class Setns(_Base):
    """Tries setns() into its own user namespace (EINVAL without the filter, EPERM with it)."""

    name = "t_setns"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        libc = ctypes.CDLL(None, use_errno=True)
        fd = os.open("/proc/self/ns/user", os.O_RDONLY)
        try:
            return _errno_result(libc.setns(fd, 0))
        finally:
            os.close(fd)


class CloneNewUser(_Base):
    """Raw clone(CLONE_NEWUSER | SIGCHLD) through syscall(), bypassing libc's wrappers."""

    name = "t_clone"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        from tervon.workers.seccomp_child import ARCHES

        clone_nr = ARCHES[platform.machine()][3]
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        zero = ctypes.c_long(0)
        rc = libc.syscall(
            ctypes.c_long(clone_nr), ctypes.c_long(0x10000000 | 17), zero, zero, zero, zero
        )
        if rc == 0:  # the clone succeeded and this is the new process
            os._exit(0)
        if rc > 0:
            os.waitpid(rc, 0)
        return _errno_result(rc)


class SeccompStatus(_Base):
    """Reports its own no_new_privs flag and seccomp filter count. (No threads here: the child's
    RLIMIT_NPROC=0 already stops a non-root worker's child starting any.)"""

    name = "t_seccomp_status"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        with open("/proc/self/status") as f:
            status = dict(line.split(":\t", 1) for line in f.read().splitlines() if ":\t" in line)
        return _result(f"nnp={status['NoNewPrivs']};filters={status['Seccomp_filters']}")


for _engine in (
    Unshare(),
    Setns(),
    CloneNewUser(),
    SeccompStatus(),
    Proc(),
    Caps(),
    Cwd(),
    Echo(),
    Sleeper(),
    Hog(),
    Crash(),
    Raises(),
    Noisy(),
    Garbage(),
    BadMembers(),
    Env(),
    Net(),
):
    if not registry.is_registered(_engine.name):
        registry.register(_engine)
