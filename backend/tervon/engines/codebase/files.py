"""Classify repository files by path alone. Content checks (a NUL byte means binary) happen when
the file is read."""

import unicodedata
from collections.abc import Iterable
from enum import StrEnum
from pathlib import PurePosixPath

MAX_SHOWN_PATH = 256
HIDDEN = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}  # unicodedata categories never shown


class FileKind(StrEnum):
    PYTHON = "source:python"
    JAVASCRIPT = "source:javascript"
    TYPESCRIPT = "source:typescript"
    JAVA = "source:java"
    C = "source:c"
    CPP = "source:cpp"
    GO = "source:go"
    MANIFEST = "manifest"
    BINARY = "binary"
    VENDOR = "vendor"
    MINIFIED = "minified"
    OTHER = "other"

    @property
    def language(self) -> str | None:
        """The parsers.py language name for a source kind, else None."""
        return self.value.removeprefix("source:") if self.value.startswith("source:") else None


_SOURCE = {
    ".py": FileKind.PYTHON,
    ".js": FileKind.JAVASCRIPT,
    ".mjs": FileKind.JAVASCRIPT,
    ".cjs": FileKind.JAVASCRIPT,
    ".jsx": FileKind.JAVASCRIPT,
    ".ts": FileKind.TYPESCRIPT,
    ".mts": FileKind.TYPESCRIPT,
    ".cts": FileKind.TYPESCRIPT,
    ".java": FileKind.JAVA,
    ".c": FileKind.C,
    ".h": FileKind.C,
    ".cpp": FileKind.CPP,
    ".cc": FileKind.CPP,
    ".cxx": FileKind.CPP,
    ".hpp": FileKind.CPP,
    ".hh": FileKind.CPP,
    ".hxx": FileKind.CPP,
    ".go": FileKind.GO,
}  # .tsx is not wired in (needs the TSX grammar): it stays "other"
_CPP_SIBLINGS = {".cpp", ".cc", ".hpp"}  # a .h file in the same folder as one is read as C++
_MANIFESTS = {"requirements.txt", "package.json", "go.mod", "pom.xml"}
_VENDOR_DIRS = {
    "node_modules",
    "vendor",
    ".git",
    "dist",
    "build",
    "target",
    "__pycache__",
    "venv",
    ".venv",
    "site-packages",
}
_BINARY = set(
    ".png .jpg .jpeg .gif .bmp .ico .webp .tif .tiff .psd .class .jar .war .ear .pyc .pyo .exe "
    ".dll .so .dylib .o .a .obj .lib .bin .wasm .zip .gz .tgz .tar .bz2 .xz .7z .rar .pdf .woff "
    ".woff2 .ttf .otf .eot .mp3 .mp4 .wav .ogg .mov .avi .sqlite .db".split()
)


def _posix(path: str) -> PurePosixPath:
    return PurePosixPath(path.replace("\\", "/").lower())


def cpp_folders(paths: Iterable[str]) -> frozenset[PurePosixPath]:
    """Folders holding a .cpp, .cc or .hpp file (any name): `classify` reads a .h file there
    as C++, elsewhere as C."""
    return frozenset(p.parent for p in map(_posix, paths) if p.suffix in _CPP_SIBLINGS)


def classify(path: str, size: int, cpp: frozenset[PurePosixPath] = frozenset()) -> FileKind:
    """`path` is the in-zip path (either separator); an empty file has nothing to analyse.
    `cpp` is the archive's `cpp_folders`."""
    p = _posix(path)
    if _VENDOR_DIRS.intersection(p.parts[:-1]):
        return FileKind.VENDOR
    if p.name.endswith(".min.js"):
        return FileKind.MINIFIED
    if p.suffix in _BINARY:
        return FileKind.BINARY
    if size == 0:
        return FileKind.OTHER
    if p.name in _MANIFESTS:
        return FileKind.MANIFEST
    if p.suffix == ".h" and p.parent in cpp:
        return FileKind.CPP
    return _SOURCE.get(p.suffix, FileKind.OTHER)


def display_path(path: str) -> str:
    """An in-zip path made fit for a finding: control, format (bidi, zero-width) and line or
    paragraph separator characters dropped; no empty, `.`, `..` or drive parts, so never
    absolute; at most MAX_SHOWN_PATH characters (the tail, which holds the file name, is kept)."""
    kept = "".join(c for c in path if unicodedata.category(c) not in HIDDEN)
    parts = [p for p in kept.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    if parts and len(parts[0]) == 2 and parts[0][1] == ":":
        parts = parts[1:]  # a Windows drive such as C:
    shown = "/".join(parts) or "(unnamed)"
    return shown if len(shown) <= MAX_SHOWN_PATH else "..." + shown[3 - MAX_SHOWN_PATH :]


def clean_text(text: str, limit: int) -> str:
    """`text` with control, format (bidi, zero-width) and separator characters as spaces,
    trimmed, at most `limit` characters."""
    shown = "".join(" " if unicodedata.category(c) in HIDDEN else c for c in text[: 4 * limit])
    return shown.strip()[:limit].rstrip()
