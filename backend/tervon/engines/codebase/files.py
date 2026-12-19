"""Classify repository files by path alone. Content checks (a NUL byte means binary) happen when
the file is read."""

from enum import StrEnum
from pathlib import PurePosixPath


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


def classify(path: str, size: int) -> FileKind:
    """`path` is the in-zip path (either separator); an empty file has nothing to analyse."""
    p = PurePosixPath(path.replace("\\", "/").lower())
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
    return _SOURCE.get(p.suffix, FileKind.OTHER)
