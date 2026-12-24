"""Run one engine on one input in a locked-down child process.

The parent sends a one-line JSON header (engine name, input metadata, indicators) followed by the
raw input bytes over the child's stdin; untrusted bytes never go into argv, env or a file. For
the codebase crash search the header also carries a MemberSelection as plain integers, which
the child validates (a bad one is ignored). The child replies with one JSON document on
stdout, which the parent reads up to MAX_REPLY_BYTES and rebuilds through the validating
FindingData/EngineResult constructors (with a selection, also the member count). No pickle
either way.

The child gets: an empty environment (no TERVON_* secrets), rlimits (address space, CPU seconds,
no core dumps, no file writes, no new processes where the OS allows), its own session so a
timeout kills the whole process group, and in `strict` mode its own empty network namespace
(entered as its own uid, so it holds no capabilities) plus a seccomp filter that stops it making
further namespaces (seccomp_child).
Child stdout/stderr content is never logged; errors carry only exit statuses.

This module is also the child's entry point (`python -m tervon.workers.isolation`), so it must
import only the stdlib, tervon.engines / tervon.intake / tervon.limits and seccomp_child, never the
database layer or settings.
"""

import ctypes
import dataclasses
import fcntl
import importlib
import json
import logging
import math
import os
import re
import resource
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from functools import lru_cache
from typing import IO, Any, Literal

from tervon.engines import register_builtin_engines
from tervon.engines.base import AnalysisInput, EngineResult, FindingData, MemberSelection
from tervon.engines.registry import get_engine
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType
from tervon.workers import seccomp_child

log = logging.getLogger(__name__)

IsolationMode = Literal["strict", "none"]

MAX_REPLY_BYTES = 16 * 1024 * 1024
_CPU_SLACK_S = 2
_EXIT_NOT_ISOLATED = 75  # the child found a network interface that is up
# The child writes this first, once it is hardened and isolated and before it touches the input
# or the engine. A strict child that fails without it never got isolated (e.g. unshare failed).
_READY = b"R"
_MODULE_NAME = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)*\Z", re.ASCII)
_CHILD_ENV = {"PATH": os.defpath}
_warned_none = False


class IsolationUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("isolation unavailable")


class AnalysisTimeout(Exception):
    def __init__(self) -> None:
        super().__init__("analysis timed out")


class EngineCrashed(Exception):
    """Carries only the exit status (negative = signal number), never child output."""

    def __init__(self, returncode: int | None) -> None:
        super().__init__(f"engine child ended with status {returncode}")
        self.returncode = returncode


class InvalidReply(EngineCrashed):
    """The child exited cleanly but its reply was too large or not a valid EngineResult."""

    def __init__(self) -> None:
        super().__init__(None)


def harden_process() -> None:
    """Linux: make this process non-dumpable, so a same-uid process (e.g. an exploited engine
    child) cannot read its /proc/<pid>/environ or memory, or ptrace it. No-op elsewhere.

    The worker calls it once at startup; each child calls it again because exec resets it.
    """
    if not _is_linux():
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE, 0
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE) failed")


def _is_linux() -> bool:
    platform: str = sys.platform  # a plain str, so mypy checks both branches
    return platform.startswith("linux")


@lru_cache
def _probe_unshare(unshare: str) -> tuple[str, ...] | None:
    """The `unshare` prefix if it can start a process here, or None.

    Own user + network namespace, mapping our own uid (util-linux >= 2.38). Never `-r`: that
    makes the child root in its namespace with every capability there (netlink, nf_tables);
    with the current uid mapped, exec leaves the child with no capabilities at all."""
    prefix = (unshare, "--map-current-user", "--net")
    try:
        done = subprocess.run(
            [*prefix, sys.executable, "-c", ""],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=_CHILD_ENV,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return prefix if done.returncode == 0 else None


def _network_wrapper(mode: IsolationMode) -> list[str]:
    """Command prefix that cuts the child off the network (`unshare --map-current-user --net`)."""
    global _warned_none
    if mode == "none":
        if not _warned_none:
            _warned_none = True
            log.warning(
                "isolation is off (isolation_mode=none): network is open%s; local development only",
                "" if _is_linux() else " and the memory limit is not enforced on this OS",
            )
        return []
    if mode != "strict":
        raise ValueError("mode must be 'strict' or 'none'")
    unshare = shutil.which("unshare") if _is_linux() else None
    prefix = None if unshare is None else _probe_unshare(unshare)
    if prefix is None:
        raise IsolationUnavailable()
    return list(prefix)


def _limits(timeout_s: float, memory_bytes: int) -> Callable[[], None]:
    cpu = math.ceil(timeout_s) + _CPU_SLACK_S
    linux = _is_linux()

    def apply() -> None:  # runs in the forked child before exec
        for limit, value, required in (
            (resource.RLIMIT_CORE, 0, True),
            (resource.RLIMIT_FSIZE, 0, True),
            (resource.RLIMIT_CPU, cpu, True),
            (resource.RLIMIT_AS, memory_bytes, linux),  # macOS refuses RLIMIT_AS
            (resource.RLIMIT_NPROC, 0, False),  # root ignores it; the worker runs as uid 10001
        ):
            try:
                resource.setrlimit(limit, (value, value))
            except (ValueError, OSError):
                if required:
                    raise

    return apply


def _feed(stream: IO[bytes], parts: tuple[bytes, ...]) -> None:
    try:
        for part in parts:
            stream.write(part)
        stream.close()
    except OSError:  # the child exited or was killed before reading everything
        pass


def _read_capped(stream: IO[bytes], deadline: float) -> bytes:
    chunks: list[bytes] = []
    size = 0
    with selectors.DefaultSelector() as sel:
        sel.register(stream, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not sel.select(left):
                raise AnalysisTimeout()
            chunk = os.read(stream.fileno(), 65536)
            if not chunk:
                return b"".join(chunks)
            size += len(chunk)
            if size > MAX_REPLY_BYTES:
                raise InvalidReply()
            chunks.append(chunk)


def _indicator(raw: Any) -> Indicator:
    if not (isinstance(raw, list) and len(raw) == 2 and isinstance(raw[1], str)):
        raise TypeError("indicator must be [kind, value]")
    return Indicator(IndicatorKind(raw[0]), raw[1])


def _parse_reply(raw: bytes) -> EngineResult:
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or not (
            {"findings", "indicators"} <= set(data) <= {"findings", "indicators", "members"}
        ):
            raise TypeError("reply must have findings and indicators, and maybe members")
        findings = data["findings"]
        if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
            raise TypeError("findings must be a list of objects")
        return EngineResult(
            findings=tuple(FindingData(**f) for f in findings),  # validates every field
            indicators=tuple(_indicator(i) for i in data["indicators"]),
            members=data.get("members"),  # validated: a non-negative int or None
        )
    except Exception:  # anything malformed, however deep, is the engine's failure
        raise InvalidReply() from None


def _stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def run_isolated(
    engine_name: str,
    item: AnalysisInput,
    timeout_s: float,
    memory_bytes: int,
    mode: IsolationMode,
    *,
    extra_modules: tuple[str, ...] = (),
) -> EngineResult:
    """Run the registered engine `engine_name` on `item` in a child process.

    `extra_modules` (test/extension hook) are imported in the child before the engine lookup,
    so engines registered by those modules can run; they must be dotted module names importable
    from the directory that holds the tervon package.
    """
    if not all(isinstance(m, str) and _MODULE_NAME.match(m) for m in extra_modules):
        raise ValueError("extra_modules must be dotted module names")
    if not (timeout_s > 0 and memory_bytes > 0):
        raise ValueError("timeout_s and memory_bytes must be positive")
    prefix = _network_wrapper(mode)
    header = {
        "engine": engine_name,
        "modules": list(extra_modules),
        "strict": mode == "strict",
        "input_type": str(item.input_type),
        "filename": item.filename,
        "indicators": [[str(i.kind), i.value] for i in item.indicators],
        "members": None if (m := item.members) is None else [m.lo, m.hi, list(m.exclude)],
    }
    workdir = tempfile.mkdtemp(prefix="tervon-engine-")  # mode 0700, empty
    try:
        returncode, reply = _run_child(prefix, header, item.data, timeout_s, memory_bytes, workdir)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    ready = reply[:1] == _READY
    if mode == "strict" and returncode != 0 and not ready:
        raise IsolationUnavailable()
    if returncode != 0:
        raise EngineCrashed(returncode)
    if not ready:
        raise InvalidReply()
    return _parse_reply(reply[1:])


def _run_child(
    prefix: list[str],
    header: dict[str, Any],
    data: bytes,
    timeout_s: float,
    memory_bytes: int,
    workdir: str,
) -> tuple[int, bytes]:
    deadline = time.monotonic() + timeout_s
    try:
        proc = subprocess.Popen(
            [*prefix, sys.executable, "-E", "-s", "-B", "-m", "tervon.workers.isolation"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_CHILD_ENV,
            cwd=workdir,
            start_new_session=True,  # its own process group, so a timeout kills everything
            preexec_fn=_limits(timeout_s, memory_bytes),
        )
    except (OSError, subprocess.SubprocessError):
        raise IsolationUnavailable() from None
    assert proc.stdin is not None and proc.stdout is not None
    parts = (json.dumps(header).encode() + b"\n", data)
    writer = threading.Thread(target=_feed, args=(proc.stdin, parts), daemon=True)
    writer.start()
    try:
        reply = _read_capped(proc.stdout, deadline)
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise AnalysisTimeout() from None
    finally:
        _stop(proc)
        # shortcut: a grandchild that escaped the process group could keep stdin open and
        # strand this daemon thread. RLIMIT_NPROC=0 stops the child forking because the worker
        # runs as uid 10001 (not root); add a per-child cgroup if a worker ever runs as root.
        writer.join(timeout=5)
        proc.stdout.close()
    return proc.returncode, reply


def up_interfaces() -> list[str]:
    """Network interfaces that are up in this process's network namespace (Linux).

    A fresh namespace may still list down fallback tunnels (sit0, tunl0, ...); those cannot
    carry traffic, so only interfaces that are up count."""
    up = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            request = struct.pack("16sh", name.encode()[:15], 0)
            flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, request))[1]  # SIOCGIFFLAGS
            if flags & 0x1:  # IFF_UP
                up.append(name)
    return up


def _member_selection(raw: Any) -> MemberSelection | None:
    """The header's [lo, hi, [excluded...]], or None when absent or malformed (then the engine
    reads every member, as without a selection)."""
    if not (isinstance(raw, list) and len(raw) == 3 and isinstance(raw[2], list)):
        return None
    try:
        return MemberSelection(raw[0], raw[1], tuple(raw[2]))
    except ValueError:
        return None


def _child_main() -> int:
    harden_process()
    stdin = sys.stdin.buffer
    header = json.loads(stdin.readline())
    if header["strict"]:
        if up_interfaces():
            return _EXIT_NOT_ISOLATED
        # No nested namespaces from here on. Before the ready byte, so a failed install is
        # reported as "isolation unavailable", and before the input or any extra module loads.
        seccomp_child.install_child_filter()
    sys.stdout.buffer.write(_READY)
    sys.stdout.flush()
    register_builtin_engines()
    for module in header["modules"]:
        importlib.import_module(module)
    engine = get_engine(header["engine"])
    item = AnalysisInput(
        InputType(header["input_type"]),
        header["filename"],
        stdin.read(),
        tuple(Indicator(IndicatorKind(k), v) for k, v in header["indicators"]),
        _member_selection(header.get("members")),
    )
    result = engine.analyze(item)
    reply: dict[str, Any] = {
        "findings": [dataclasses.asdict(f) for f in result.findings],
        "indicators": [[str(i.kind), i.value] for i in result.indicators],
    }
    if result.members is not None:
        reply["members"] = result.members
    sys.stdout.write(json.dumps(reply))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    try:
        code = _child_main()
    except BaseException:  # noqa: B036 - any failure is just a non-zero exit; never print it
        code = 1
    os._exit(code)
