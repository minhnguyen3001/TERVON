"""Read an uploaded ZIP safely, entirely in memory, and enforce the upload size limit.

Pure stdlib. Nothing is ever written to disk: members are read into bytes in bounded
chunks. Headers are never trusted: the declared sizes are checked before reading, and the
bytes actually produced are counted while reading.

Nested archives: a member that is itself an archive (zip, jar, tar, gz, 7z, ...) is
returned as opaque bytes and never opened or recursed into, so nesting can never go
deeper than one level by construction.

Error messages never include member contents; at most a truncated, escaped member name.
"""

import io
import re
import stat
import struct
import zipfile
import zlib

_CHUNK = 64 * 1024
# Defence in depth: callers enforce max_upload_bytes first; this bounds central-directory
# parse cost (time and memory) if one ever forgets.
MAX_INPUT_BYTES = 100_000_000
_MAX_NAME_LEN = 1024
_SHOWN_NAME_LEN = 100
_DRIVE = re.compile(r"^[A-Za-z]:")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ALLOWED_TYPES = (0, stat.S_IFREG, stat.S_IFDIR)  # 0 = no Unix mode stored (e.g. Windows zips)
_CORRUPT_ERRORS = (
    zipfile.BadZipFile,
    NotImplementedError,
    RuntimeError,
    zlib.error,
    EOFError,
    OSError,
    struct.error,
    ValueError,
)


class UnsafeArchive(Exception):
    pass


class UploadTooLarge(Exception):
    pass


def enforce_upload_limit(size: int, max_bytes: int) -> None:
    if size > max_bytes:
        raise UploadTooLarge(f"upload is {size} bytes; the limit is {max_bytes}")


def _show(name: str) -> str:
    return repr(name[:_SHOWN_NAME_LEN])


def _check_entry(info: zipfile.ZipInfo) -> str:
    """Validate one member's metadata and return its normalised name."""
    raw = info.orig_filename  # zipfile truncates .filename at NUL; check the stored name
    if not raw or len(raw) > _MAX_NAME_LEN or _CONTROL.search(raw):
        raise UnsafeArchive(f"bad member name {_show(raw)}")
    if raw[0] in "/\\" or _DRIVE.match(raw):
        raise UnsafeArchive(f"absolute path {_show(raw)}")
    if ".." in re.split(r"[/\\]", raw):
        raise UnsafeArchive(f"path traversal {_show(raw)}")
    if stat.S_IFMT(info.external_attr >> 16) not in _ALLOWED_TYPES:
        raise UnsafeArchive(f"link or special file {_show(raw)}")
    if info.flag_bits & 0x1:
        raise UnsafeArchive(f"encrypted member {_show(raw)}")
    return raw.removeprefix("./")


def read_zip_safely(data: bytes, max_files: int, max_total_bytes: int) -> dict[str, bytes]:
    """Validate every member and return {normalised name: bytes}; raise UnsafeArchive.

    Precondition: the caller has already enforced the upload size limit on `data`
    (enforce_upload_limit). Parsing the central directory costs time and memory in proportion
    to its size before max_files can be checked. Inputs above MAX_INPUT_BYTES raise
    UploadTooLarge regardless."""
    enforce_upload_limit(len(data), MAX_INPUT_BYTES)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > max_files:
                raise UnsafeArchive(f"{len(infos)} entries; the limit is {max_files}")
            if sum(i.file_size for i in infos) > max_total_bytes:
                raise UnsafeArchive(f"declared size is above {max_total_bytes} bytes")

            names: set[str] = set()
            files: list[tuple[str, zipfile.ZipInfo]] = []
            for info in infos:
                name = _check_entry(info)
                if name in names:
                    raise UnsafeArchive(f"duplicate member {_show(name)}")
                names.add(name)
                if not info.is_dir():
                    files.append((name, info))

            # Each member is capped at its declared size, and the declared sizes sum to at
            # most max_total_bytes (checked above), so the output total is bounded too.
            out: dict[str, bytes] = {}
            for name, info in files:
                parts: list[bytes] = []
                size = 0
                with zf.open(info) as member:
                    while chunk := member.read(_CHUNK):
                        size += len(chunk)
                        if size > info.file_size:
                            raise UnsafeArchive(f"member larger than declared {_show(name)}")
                        parts.append(chunk)
                out[name] = b"".join(parts)
            return out
    except _CORRUPT_ERRORS as exc:
        raise UnsafeArchive("corrupt or unsupported archive") from exc
