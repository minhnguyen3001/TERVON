import builtins
import io
import os
import stat
import struct
import tempfile
import time
import zipfile

import pytest

from tervon.intake.archives import (
    UnsafeArchive,
    UploadTooLarge,
    enforce_upload_limit,
    read_zip_safely,
)

MB = 1_000_000
CHUNK = 64 * 1024
SECRET = b"TOPSECRET-CONTENT"
CENTRAL = b"PK\x01\x02"
LOCAL = b"PK\x03\x04"


def make_zip(
    entries: list[tuple[str | zipfile.ZipInfo, bytes]],
    compression: int = zipfile.ZIP_STORED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def with_mode(name: str, mode: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = mode << 16
    return info


def patch_all(data: bytes, sig: bytes, offset: int, fmt: str, value: int) -> bytes:
    """Overwrite a field in every record that starts with `sig`."""
    out = bytearray(data)
    i = out.find(sig)
    while i >= 0:
        struct.pack_into(fmt, out, i + offset, value)
        i = out.find(sig, i + 4)
    return bytes(out)


def read(data: bytes, max_files: int = 1000, max_total: int = 50 * MB) -> dict[str, bytes]:
    return read_zip_safely(data, max_files=max_files, max_total_bytes=max_total)


def assert_unsafe(data: bytes, **kw: int) -> UnsafeArchive:
    with pytest.raises(UnsafeArchive) as exc:
        read(data, **kw)
    return exc.value


def test_normal_zip_returns_files() -> None:
    data = make_zip([("a.txt", b"hello"), ("dir/b.bin", b"\x00\x01"), ("./c.txt", b"c")])
    assert read(data) == {"a.txt": b"hello", "dir/b.bin": b"\x00\x01", "c.txt": b"c"}


def test_deflated_zip_returns_files() -> None:
    data = make_zip([("a.txt", b"abc" * 1000)], zipfile.ZIP_DEFLATED)
    assert read(data) == {"a.txt": b"abc" * 1000}


def test_directory_entry_not_returned() -> None:
    data = make_zip([("dir/", b""), ("dir/a", b"1")])
    assert read(data) == {"dir/a": b"1"}


@pytest.mark.parametrize("name", ["../evil", "a/../../evil", "a/..", ".."])
def test_traversal_rejected(name: str) -> None:
    assert_unsafe(make_zip([(name, b"x")]))


@pytest.mark.parametrize("name", ["..\\evil", "a\\..\\..\\evil"])
def test_backslash_traversal_rejected(name: str) -> None:
    assert_unsafe(make_zip([(name, b"x")]))


@pytest.mark.parametrize("name", ["/etc/passwd", "\\windows\\x"])
def test_absolute_path_rejected(name: str) -> None:
    # Patch the raw stored name so no writer-side normalisation can hide the case.
    placeholder = "Q" + name[1:]
    data = make_zip([(placeholder, b"x")]).replace(placeholder.encode(), name.encode())
    assert_unsafe(data)


@pytest.mark.parametrize("name", ["C:/x", "c:x", "D:\\x"])
def test_drive_letter_rejected(name: str) -> None:
    assert_unsafe(make_zip([(name, b"x")]))


def test_nul_in_name_rejected() -> None:
    # zipfile truncates names at NUL on write, so patch the raw bytes.
    data = make_zip([("aXb.txt", b"x")]).replace(b"aXb.txt", b"a\x00b.txt")
    assert_unsafe(data)


def test_control_char_in_name_rejected() -> None:
    assert_unsafe(make_zip([("a\x1bb", b"x")]))


def test_overlong_name_rejected() -> None:
    assert_unsafe(make_zip([("a" * 1025, b"x")]))
    assert read(make_zip([("a" * 1024, b"x")])) == {"a" * 1024: b"x"}


def test_duplicate_names_rejected() -> None:
    with pytest.warns(UserWarning, match="Duplicate name"):
        data = make_zip([("a.txt", b"1"), ("a.txt", b"2")])
    assert_unsafe(data)


def test_dot_slash_duplicate_rejected() -> None:
    assert_unsafe(make_zip([("a.txt", b"1"), ("./a.txt", b"2")]))


def test_symlink_rejected() -> None:
    assert_unsafe(make_zip([(with_mode("link", stat.S_IFLNK | 0o777), b"/etc/passwd")]))


@pytest.mark.parametrize("kind", [stat.S_IFBLK, stat.S_IFCHR, stat.S_IFIFO, stat.S_IFSOCK])
def test_special_file_rejected(kind: int) -> None:
    assert_unsafe(make_zip([(with_mode("dev", kind | 0o644), b"")]))


def test_regular_unix_mode_allowed() -> None:
    data = make_zip([(with_mode("run.sh", stat.S_IFREG | 0o755), b"echo")])
    assert read(data) == {"run.sh": b"echo"}


def test_encrypted_entry_rejected() -> None:
    data = make_zip([("a.txt", b"x")])
    data = patch_all(data, CENTRAL, 8, "<H", 0x1)
    data = patch_all(data, LOCAL, 6, "<H", 0x1)
    assert "encrypt" in str(assert_unsafe(data))


def test_too_many_files_rejected() -> None:
    data = make_zip([(f"f{i}", b"x") for i in range(11)])
    assert_unsafe(data, max_files=10)


def test_exactly_max_files_ok_and_one_more_rejected() -> None:
    ok = make_zip([(f"f{i}", b"x") for i in range(1000)])
    assert len(read(ok, max_files=1000)) == 1000
    too_many = make_zip([(f"f{i}", b"x") for i in range(1001)])
    assert_unsafe(too_many, max_files=1000)


def test_directory_entries_count_toward_max_files() -> None:
    data = make_zip([("d1/", b""), ("d2/", b""), ("a", b"x")])
    assert_unsafe(data, max_files=2)


class CountingReads:
    """Counts every decompressed byte zipfile hands back."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.total = 0
        real = zipfile.ZipExtFile.read

        def counting(f: zipfile.ZipExtFile, n: int = -1) -> bytes:
            out = real(f, n)
            self.total += len(out)
            return out

        monkeypatch.setattr(zipfile.ZipExtFile, "read", counting)


def test_zip_bomb_rejected_without_reading_it_all(monkeypatch: pytest.MonkeyPatch) -> None:
    cap = 1 * MB
    bomb = make_zip([("bomb", b"\x00" * (20 * MB))], zipfile.ZIP_DEFLATED)
    assert len(bomb) < 100_000
    counter = CountingReads(monkeypatch)

    # Honest headers: rejected from the declared size, nothing decompressed.
    assert_unsafe(bomb, max_total=cap)
    assert counter.total == 0

    # Lying headers (declared size 10 bytes): still stopped well before the real 20 MB.
    liar = patch_all(bomb, CENTRAL, 24, "<I", 10)
    assert_unsafe(liar, max_total=cap)
    assert counter.total < cap + CHUNK


def test_actual_bytes_capped_even_if_decompressor_overproduces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If zipfile ever yielded more than the header says, we stop after one extra chunk."""
    cap = 1 * MB
    data = make_zip([("a", b"x" * 100)])
    produced = 0

    def endless(_self: zipfile.ZipFile, _info: zipfile.ZipInfo) -> io.RawIOBase:
        class Endless(io.RawIOBase):
            def read(self, n: int | None = -1) -> bytes:
                nonlocal produced
                size = CHUNK if n is None or n < 0 else n
                produced += size
                return b"\x00" * size

        return Endless()

    monkeypatch.setattr(zipfile.ZipFile, "open", endless)
    assert_unsafe(data, max_total=cap)
    assert produced <= 100 + CHUNK


def test_header_lie_rejected() -> None:
    real = make_zip([("a", b"x" * 5000)])
    liar = patch_all(real, CENTRAL, 24, "<I", 10)
    assert_unsafe(liar)


def test_declared_total_above_cap_rejected_before_reading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = make_zip([("a", b"x" * 600), ("b", b"x" * 600)])

    def no_open(*_a: object, **_k: object) -> None:
        raise AssertionError("member opened")

    monkeypatch.setattr(zipfile.ZipFile, "open", no_open)
    assert_unsafe(data, max_total=1000)


def test_total_at_cap_allowed() -> None:
    data = make_zip([("a", b"x" * 500), ("b", b"x" * 500)])
    assert len(read(data, max_total=1000)) == 2


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not a zip at all",
        LOCAL + b"garbage" * 10,
        make_zip([("a", b"x" * 100)])[:-30],
    ],
)
def test_corrupt_zip_rejected(data: bytes) -> None:
    assert "corrupt" in str(assert_unsafe(data))


def test_bad_crc_rejected() -> None:
    data = make_zip([("a", b"hello")]).replace(b"hello", b"jello")
    assert_unsafe(data)


def test_unsupported_compression_rejected() -> None:
    data = make_zip([("a", b"x")])
    data = patch_all(data, CENTRAL, 10, "<H", 99)
    data = patch_all(data, LOCAL, 8, "<H", 99)
    assert_unsafe(data)


def test_nested_zip_returned_as_opaque_bytes() -> None:
    inner = make_zip([("bomb", b"\x00" * (50 * MB))], zipfile.ZIP_DEFLATED)
    outer = make_zip([("inner.zip", inner), ("readme", b"hi")])
    start = time.monotonic()
    result = read(outer, max_total=1 * MB)
    assert time.monotonic() - start < 5
    assert result == {"inner.zip": inner, "readme": b"hi"}


def test_error_messages_never_contain_member_content() -> None:
    cases = [
        make_zip([("../x", SECRET)]),
        make_zip([("a", SECRET)]).replace(SECRET, SECRET[:-1] + b"!"),
        make_zip([(with_mode("l", stat.S_IFLNK | 0o777), SECRET)]),
        make_zip([("a", SECRET), ("b", SECRET)]),
    ]
    for data in cases:
        err = assert_unsafe(data, max_files=1)
        assert SECRET.decode()[:9] not in str(err)


def test_long_name_truncated_and_escaped_in_message() -> None:
    err = assert_unsafe(make_zip([("\x1b" + "a" * 2000, b"x")]))
    assert "\x1b" not in str(err)
    assert len(str(err)) < 300


def test_no_files_written_to_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    data = make_zip([("a.txt", b"hello"), ("d/", b""), ("d/b", b"x")], zipfile.ZIP_DEFLATED)

    def forbidden(*_a: object, **_k: object) -> None:
        raise AssertionError("disk access attempted")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(io, "open", forbidden)
    monkeypatch.setattr(os, "open", forbidden)
    monkeypatch.setattr(os, "mkdir", forbidden)
    monkeypatch.setattr(os, "makedirs", forbidden)
    for name in (
        "TemporaryFile",
        "NamedTemporaryFile",
        "SpooledTemporaryFile",
        "mkstemp",
        "mkdtemp",
    ):
        monkeypatch.setattr(tempfile, name, forbidden)
    monkeypatch.setattr(zipfile.ZipFile, "extract", forbidden)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", forbidden)

    assert read(data) == {"a.txt": b"hello", "d/b": b"x"}


def test_upload_limit_exact_boundary() -> None:
    enforce_upload_limit(10_000_000, 10_000_000)
    enforce_upload_limit(0, 10_000_000)
    with pytest.raises(UploadTooLarge):
        enforce_upload_limit(10_000_001, 10_000_000)


def test_oversized_input_refused_before_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    import tervon.intake.archives as archives

    monkeypatch.setattr(archives, "MAX_INPUT_BYTES", 1000)

    def no_parse(*_a: object, **_k: object) -> None:
        raise AssertionError("archive parsed")

    monkeypatch.setattr(zipfile, "ZipFile", no_parse)
    with pytest.raises(UploadTooLarge):
        read_zip_safely(b"PK" + b"\x00" * 1000, max_files=10, max_total_bytes=MB)
