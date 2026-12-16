"""Seccomp filter the strict engine child installs on itself (Linux, x86_64 and aarch64).

The child already sits in its own user + network namespace (the `unshare` wrapper set them up
before Python started). This filter stops it making more: `unshare` and `setns` fail with EPERM,
`clone` with any CLONE_NEW* flag fails with EPERM, and `clone3` fails with ENOSYS (its flags sit
behind a pointer that classic BPF cannot read; glibc then falls back to `clone`, so threads still
work). Everything else is allowed: this is not a general sandbox policy.

Only stdlib; ctypes is touched inside install_child_filter() alone, so this imports anywhere.
"""

import struct
import sys

# struct seccomp_data: int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6]
_NR, _ARCH, _ARG0_LOW = 0, 4, 16  # both supported arches are little-endian: low half first

_LD_W_ABS = 0x20  # BPF_LD | BPF_W | BPF_ABS
_JEQ_K = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
_JGE_K = 0x35  # BPF_JMP | BPF_JGE | BPF_K
_JSET_K = 0x45  # BPF_JMP | BPF_JSET | BPF_K
_RET_K = 0x06  # BPF_RET | BPF_K

KILL_PROCESS = 0x80000000
ALLOW = 0x7FFF0000
ERRNO = 0x00050000
EPERM = 1
ENOSYS = 38
X32_SYSCALL_BIT = 0x40000000

# CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET. All sit in the low 32 bits, and the
# kernel's clone() reads only lower_32_bits(flags), so the high half needs no check.
# CLONE_NEWTIME (0x80) is left out: in clone() that bit belongs to the exit signal (CSIGNAL); a
# time namespace can only be asked for through unshare or clone3, which this filter refuses.
CLONE_NEW_MASK = 0x00020000 | 0x7E000000

# arch -> (AUDIT_ARCH_*, unshare, setns, clone, clone3)
ARCHES = {
    "x86_64": (0xC000003E, 272, 308, 56, 435),
    "aarch64": (0xC00000B7, 97, 268, 220, 435),
}

Insn = tuple[int, int, int, int]  # code, jt, jf, k


def program(arch: str) -> list[Insn]:
    """The filter as (code, jt, jf, k) instructions. Raises KeyError for other arches."""
    audit_arch, unshare, setns, clone, clone3 = ARCHES[arch]
    head: list[Insn] = [
        (_LD_W_ABS, 0, 0, _ARCH),
        (_JEQ_K, 1, 0, audit_arch),
        (_RET_K, 0, 0, KILL_PROCESS),  # any other ABI (i386, arm32 compat): kill
        (_LD_W_ABS, 0, 0, _NR),
    ]
    if arch == "x86_64":  # x32 calls carry AUDIT_ARCH_X86_64 too, with bit 30 set in nr
        head += [(_JGE_K, 0, 1, X32_SYSCALL_BIT), (_RET_K, 0, 0, KILL_PROCESS)]
    # Jump offsets count from the next instruction; the targets are the three returns at the end.
    body: list[Insn] = [
        (_JEQ_K, 6, 0, unshare),  # -> EPERM
        (_JEQ_K, 5, 0, setns),  # -> EPERM
        (_JEQ_K, 5, 0, clone3),  # -> ENOSYS
        (_JEQ_K, 0, 2, clone),  # not clone -> ALLOW
        (_LD_W_ABS, 0, 0, _ARG0_LOW),  # clone flags
        (_JSET_K, 1, 0, CLONE_NEW_MASK),  # any CLONE_NEW* -> EPERM, else ALLOW
        (_RET_K, 0, 0, ALLOW),
        (_RET_K, 0, 0, ERRNO | EPERM),
        (_RET_K, 0, 0, ERRNO | ENOSYS),
    ]
    return head + body


def program_bytes(arch: str) -> bytes:
    """struct sock_filter[] as the kernel reads it (little-endian on both supported arches)."""
    return b"".join(struct.pack("<HBBI", *insn) for insn in program(arch))


def install_child_filter() -> None:
    """Set no_new_privs and install the filter on this process. Raises on any failure, so the
    caller exits before it reads input (fail closed)."""
    import ctypes
    import platform
    import threading

    arch = platform.machine()
    if not sys.platform.startswith("linux") or arch not in ARCHES or sys.maxsize <= 2**32:
        raise OSError("seccomp child filter: unsupported platform")
    if threading.active_count() != 1:  # the filter binds this thread and threads made later
        raise OSError("seccomp child filter: must be installed before any thread starts")
    code = program_bytes(arch)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    buf = ctypes.create_string_buffer(code, len(code))
    fprog = SockFprog(len(code) // 8, ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(38, 1, None, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
    if prctl(22, 2, ctypes.addressof(fprog), 0, 0) != 0:  # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP) failed")
