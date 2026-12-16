"""The in-child seccomp program, checked without Linux: exact instructions for both
architectures, and a small classic-BPF interpreter that runs the program on sample calls."""

import struct

import pytest

from tervon.workers import seccomp_child as sc

KILL, ALLOW = 0x80000000, 0x7FFF0000
EPERM, ENOSYS = 0x00050001, 0x00050026
NEW_MASK = 0x7E020000  # CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET

TAIL = [
    (0x15, 6, 0, None),  # nr == unshare -> EPERM
    (0x15, 5, 0, None),  # nr == setns -> EPERM
    (0x15, 5, 0, 435),  # nr == clone3 -> ENOSYS
    (0x15, 0, 2, None),  # nr != clone -> ALLOW
    (0x20, 0, 0, 16),  # A = low 32 bits of args[0] (clone flags)
    (0x45, 1, 0, NEW_MASK),  # flags & CLONE_NEW* -> EPERM
    (0x06, 0, 0, ALLOW),
    (0x06, 0, 0, EPERM),
    (0x06, 0, 0, ENOSYS),
]


def _tail(unshare: int, setns: int, clone: int) -> list[tuple[int, int, int, int]]:
    ks = [unshare, setns, 435, clone]
    return [(c, t, f, ks[i] if k is None else k) for i, (c, t, f, k) in enumerate(TAIL)]


EXPECTED = {
    "x86_64": [
        (0x20, 0, 0, 4),  # A = arch
        (0x15, 1, 0, 0xC000003E),  # AUDIT_ARCH_X86_64 or kill
        (0x06, 0, 0, KILL),
        (0x20, 0, 0, 0),  # A = nr
        (0x35, 0, 1, 0x40000000),  # x32 ABI -> kill
        (0x06, 0, 0, KILL),
        *_tail(unshare=272, setns=308, clone=56),
    ],
    "aarch64": [
        (0x20, 0, 0, 4),
        (0x15, 1, 0, 0xC00000B7),  # AUDIT_ARCH_AARCH64 or kill
        (0x06, 0, 0, KILL),
        (0x20, 0, 0, 0),
        *_tail(unshare=97, setns=268, clone=220),
    ],
}


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_program_bytes_match_expected_instructions(arch: str) -> None:
    expected = b"".join(struct.pack("<HBBI", *insn) for insn in EXPECTED[arch])
    assert sc.program_bytes(arch) == expected


def test_unsupported_arch_has_no_program() -> None:
    with pytest.raises(KeyError):
        sc.program_bytes("armv7l")


def _run(prog: bytes, nr: int, arch: int, arg0: int = 0) -> int:
    data = struct.pack("<iIQ6Q", nr, arch, 0, arg0, 0, 0, 0, 0, 0)
    insns = [struct.unpack_from("<HBBI", prog, i) for i in range(0, len(prog), 8)]
    pc, acc = 0, 0
    while True:
        code, jt, jf, k = insns[pc]
        pc += 1
        if code == 0x20:
            acc = struct.unpack_from("<I", data, k)[0]
        elif code == 0x06:
            return k
        else:
            hit = {0x15: acc == k, 0x35: acc >= k, 0x45: bool(acc & k)}[code]
            pc += jt if hit else jf


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_program_decisions(arch: str) -> None:
    audit, unshare, setns, clone, clone3 = sc.ARCHES[arch]
    prog = sc.program_bytes(arch)
    assert _run(prog, unshare, audit) == EPERM
    assert _run(prog, setns, audit) == EPERM
    assert _run(prog, clone3, audit) == ENOSYS
    for flag in (
        0x00020000,
        0x02000000,
        0x04000000,
        0x08000000,
        0x10000000,
        0x20000000,
        0x40000000,
    ):
        assert _run(prog, clone, audit, flag | 17) == EPERM
    assert _run(prog, clone, audit, 0x003D0F00) == ALLOW  # glibc pthread_create flags
    assert (
        _run(prog, clone, audit, 0x01200011) == ALLOW
    )  # glibc fork: CHILD_SETTID|CLEARTID|SIGCHLD
    assert _run(prog, 63, audit) == ALLOW  # an ordinary call (uname on x86_64)
    assert _run(prog, unshare, 0x40000003) == KILL  # i386 / other ABI
    assert _run(prog, unshare, 0x40000028) == KILL  # arm32 compat
    x32 = _run(prog, 0x40000000 + unshare, audit)
    assert x32 == (KILL if arch == "x86_64" else ALLOW)  # aarch64 has no x32-style alias


def test_install_refuses_off_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.platform", "darwin")
    with pytest.raises(OSError):
        sc.install_child_filter()
