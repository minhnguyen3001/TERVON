"""Guess what a visitor handed us. Content first; a filename never forces a type on its own.

Pure stdlib, no I/O, never raises: anything unrecognised is InputType.FILE.
"""

import io
import re
import zipfile
from itertools import islice
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from tervon.intake.languages import SOURCE_LANGUAGES
from tervon.intake.types import InputType

_PCAP_MAGICS = (
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b23c4d"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("0a0d0d0a"),  # pcapng section header block
)
_OLE2_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
_PDF_MAX_OFFSET = 1024
_MAX_ZIP_NAMES = 10_000

_PROJECT_FILES = frozenset(
    {
        "package.json",
        "pyproject.toml",
        "setup.py",
        "requirements.txt",
        "pom.xml",
        "build.gradle",
        "go.mod",
        "Cargo.toml",
        "CMakeLists.txt",
        "Makefile",
        "composer.json",
        "Gemfile",
    }
)
_PROJECT_SUFFIXES = (".sln", ".csproj")

_EMAIL_SCAN_BYTES = 16 * 1024
_EMAIL_HEADERS = frozenset(
    h.lower()
    for h in (
        "From",
        "To",
        "Subject",
        "Date",
        "Message-ID",
        "Received",
        "MIME-Version",
        "Content-Type",
        "Reply-To",
        "Return-Path",
    )
)
_EML_SINGLE_HEADERS = frozenset({"from", "subject", "received"})
_HEADER_LINE = re.compile(r"^([!-9;-~]+):")  # printable ASCII name, no space, no colon
_NEWLINE = re.compile(r"\r\n|\n|\r")

_MAX_URL_LEN = 2048


def _zip_names(data: bytes) -> list[str] | None:
    # Reads only the central directory; member contents are never touched.
    if not data.startswith(b"PK"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return list(islice(zf.namelist(), _MAX_ZIP_NAMES))
    except Exception:  # any odd archive is simply "not a zip"
        return None


def looks_like_zip(data: bytes) -> bool:
    """True when detection would treat `data` as a zip: callers must validate it as one."""
    return _zip_names(data) is not None


def _is_ooxml(names: list[str]) -> bool:
    return "[Content_Types].xml" in names and any(
        n.startswith(("word/", "xl/", "ppt/")) for n in names
    )


def _is_repository(names: list[str]) -> bool:
    """A `.git` folder or a project file near the top, or any file the codebase engine
    analyses (a folder of loose source files with no manifest), by member name only."""
    for name in names:
        if PurePosixPath(name.replace("\\", "/").lower()).suffix in SOURCE_LANGUAGES:
            return True
        parts = name.split("/")
        # Only top level, or directly under one top-level folder (GitHub zips).
        if len(parts) > 3:
            continue
        if parts[0] == ".git" or (len(parts) >= 2 and parts[1] == ".git"):
            return True
        leaf = parts[-1]
        if (
            len(parts) <= 2
            and leaf
            and (leaf in _PROJECT_FILES or leaf.endswith(_PROJECT_SUFFIXES))
        ):
            return True
    return False


def _is_email(filename: str | None, data: bytes) -> bool:
    text = data[:_EMAIL_SCAN_BYTES].decode("utf-8", errors="replace")
    lines = _NEWLINE.split(text)
    if len(data) > _EMAIL_SCAN_BYTES:
        lines = lines[:-1]  # the last line was cut mid-way
    if lines and lines[0].startswith("From "):  # mbox separator
        lines = lines[1:]
    found: set[str] = set()
    for line in lines:
        if not line:
            break
        if line[0] in " \t":
            if not found:  # continuation with nothing to continue
                return False
            continue
        match = _HEADER_LINE.match(line)
        if not match:
            return False
        name = match.group(1).lower()
        if name in _EMAIL_HEADERS:
            found.add(name)
    if len(found) >= 2:
        return True
    is_eml = filename is not None and filename.lower().endswith(".eml")
    return is_eml and bool(found & _EML_SINGLE_HEADERS)


def _is_url(data: bytes) -> bool:
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return False
    if not 0 < len(text) <= _MAX_URL_LEN or re.search(r"\s", text):
        return False
    try:
        parts = urlsplit(text)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


def detect_input_type(filename: str | None, data: bytes) -> InputType:
    if data.startswith(_PCAP_MAGICS):
        return InputType.NETWORK_CAPTURE
    # Slice first: lstrip on the whole upload would copy it.
    head = data[:_PDF_MAX_OFFSET].lstrip(b"\xef\xbb\xbf \t\r\n\x0c")
    if data.startswith(_OLE2_MAGIC) or head.startswith(b"%PDF-"):
        return InputType.DOCUMENT
    names = _zip_names(data)
    if names is not None:
        if _is_ooxml(names):
            return InputType.DOCUMENT
        if _is_repository(names):
            return InputType.REPOSITORY
        return InputType.FILE
    if _is_email(filename, data):
        return InputType.EMAIL
    if _is_url(data):
        return InputType.URL
    # Adobe tolerates junk before the header; last, so emails/URLs that mention it win.
    if data.find(b"%PDF-", 0, _PDF_MAX_OFFSET + 5) != -1:
        return InputType.DOCUMENT
    return InputType.FILE
