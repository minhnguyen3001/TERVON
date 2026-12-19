import pytest

from tervon.core.config import Settings
from tervon.engines.codebase import MAX_ARCHIVE_BYTES, MAX_ARCHIVE_FILES
from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.files import FileKind, classify


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("app/main.py", FileKind.PYTHON),
        ("web/index.js", FileKind.JAVASCRIPT),
        ("web/App.jsx", FileKind.JAVASCRIPT),
        ("web/lib.ts", FileKind.TYPESCRIPT),
        ("src/Main.java", FileKind.JAVA),
        ("src/x.c", FileKind.C),
        ("src/x.h", FileKind.C),
        ("src/x.cpp", FileKind.CPP),
        ("src/x.HPP", FileKind.CPP),
        ("cmd/main.go", FileKind.GO),
        ("requirements.txt", FileKind.MANIFEST),
        ("web/package.json", FileKind.MANIFEST),
        ("go.mod", FileKind.MANIFEST),
        ("pom.xml", FileKind.MANIFEST),
        ("web/node_modules/left-pad/index.js", FileKind.VENDOR),
        ("vendor/lib/x.go", FileKind.VENDOR),
        (".git/config", FileKind.VENDOR),
        ("dist/bundle.js", FileKind.VENDOR),
        ("build/out.c", FileKind.VENDOR),
        ("target/A.java", FileKind.VENDOR),
        ("pkg/__pycache__/m.py", FileKind.VENDOR),
        (".venv/lib/python3.12/site-packages/x.py", FileKind.VENDOR),
        ("venv/x.py", FileKind.VENDOR),
        ("lib\\site-packages\\x.py", FileKind.VENDOR),
        ("static/jquery.min.js", FileKind.MINIFIED),
        ("img/logo.png", FileKind.BINARY),
        ("img/photo.JPG", FileKind.BINARY),
        ("out/A.class", FileKind.BINARY),
        ("lib/x.jar", FileKind.BINARY),
        ("README.md", FileKind.OTHER),
        ("web/App.tsx", FileKind.OTHER),  # TSX is not wired in yet
        ("Makefile", FileKind.OTHER),
        ("app/empty.py", FileKind.OTHER),  # size 0: nothing to analyse
    ],
)
def test_classify_by_extension_and_directory(path: str, kind: FileKind) -> None:
    assert classify(path, 0 if "empty" in path else 10) is kind


def test_source_kinds_name_their_parser_language() -> None:
    assert FileKind.PYTHON.language == "python"
    assert FileKind.CPP.language == "cpp"
    assert FileKind.MANIFEST.language is None


def test_budget_counts_skips_and_expires() -> None:
    b = Budget(0)
    assert b.expired()
    assert Budget(60).expired() is False
    b.skip(SkipReason.FILE_TOO_LARGE)
    b.skip(SkipReason.FILE_TOO_LARGE)
    assert b.skipped == {"file_too_large": 2}
    with pytest.raises(ValueError):
        b.skip("made up")  # type: ignore[arg-type]
    assert (b.max_file_bytes, b.max_findings) == (1_000_000, 300)


def test_child_archive_limits_equal_the_settings_defaults() -> None:
    fields = Settings.model_fields
    assert MAX_ARCHIVE_FILES == fields["max_archive_files"].default
    assert MAX_ARCHIVE_BYTES == fields["max_archive_uncompressed_bytes"].default
