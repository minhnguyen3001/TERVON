import io
import os
import random
import time
import zipfile

import pytest

from tervon.intake.detect import detect_input_type, looks_like_zip
from tervon.intake.languages import SOURCE_LANGUAGES
from tervon.intake.types import InputType

PCAP = bytes.fromhex("d4c3b2a1") + b"\x02\x00\x04\x00" + b"\x00" * 16
EML = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\n\r\nbody\r\n"


def make_zip(names: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for n in names:
            z.writestr(n, b"x")
    return buf.getvalue()


@pytest.mark.parametrize("magic", ["a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a"])
def test_network_capture_magics(magic: str) -> None:
    assert detect_input_type(None, bytes.fromhex(magic) + b"\x00" * 20) is InputType.NETWORK_CAPTURE


def test_pcap_is_network_capture() -> None:
    assert detect_input_type("x.bin", PCAP) is InputType.NETWORK_CAPTURE


def test_input_type_values_are_lowercase_names() -> None:
    assert InputType.NETWORK_CAPTURE.value == "network_capture"
    assert all(t.value == t.name.lower() for t in InputType)


def test_pdf_is_document() -> None:
    assert detect_input_type("a.pdf", b"%PDF-1.7\n...") is InputType.DOCUMENT


def test_pdf_renamed_txt_is_document() -> None:
    assert detect_input_type("a.txt", b"%PDF-1.4\n%%EOF") is InputType.DOCUMENT


def test_pdf_with_leading_junk_is_document() -> None:
    assert detect_input_type(None, b"\n  junk\n%PDF-1.4") is InputType.DOCUMENT


def test_email_mentioning_pdf_marker_is_email() -> None:
    data = b"X-Mailer: %PDF-\nFrom: a\nTo: b\n\n"
    assert detect_input_type(None, data) is InputType.EMAIL


def test_url_containing_pdf_marker_is_url() -> None:
    assert detect_input_type(None, b"http://a.com/%PDF-") is InputType.URL


def test_pdf_with_bom_and_whitespace_prefix_is_document() -> None:
    assert detect_input_type(None, b"\xef\xbb\xbf \r\n\t%PDF-1.7\n") is InputType.DOCUMENT


def test_pdf_with_500_bytes_of_junk_prefix_is_document() -> None:
    assert detect_input_type("a.txt", b"\x00\x01junk" * 71 + b"%PDF-1.4") is InputType.DOCUMENT


def test_pdf_marker_past_1024_bytes_is_file() -> None:
    assert detect_input_type(None, b"a" * 1100 + b"%PDF-1.4") is InputType.FILE


def test_ole2_is_document() -> None:
    assert detect_input_type("a.doc", bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 40) is (
        InputType.DOCUMENT
    )


@pytest.mark.parametrize("folder", ["word/", "xl/", "ppt/"])
def test_ooxml_is_document_not_repository(folder: str) -> None:
    data = make_zip(["[Content_Types].xml", f"{folder}document.xml", "package.json"])
    assert detect_input_type("a.docx", data) is InputType.DOCUMENT


def test_zip_with_git_dir_is_repository() -> None:
    assert detect_input_type(None, make_zip([".git/", ".git/HEAD"])) is InputType.REPOSITORY


def test_zip_with_nested_git_dir_is_repository() -> None:
    assert detect_input_type(None, make_zip(["proj/.git/HEAD"])) is InputType.REPOSITORY


def test_github_style_zip_is_repository() -> None:
    data = make_zip(["repo-main/", "repo-main/package.json", "repo-main/src/a.js"])
    assert detect_input_type("repo-main.zip", data) is InputType.REPOSITORY


def test_zip_with_toplevel_project_file_is_repository() -> None:
    assert detect_input_type(None, make_zip(["pyproject.toml"])) is InputType.REPOSITORY


def test_zip_with_csproj_is_repository() -> None:
    assert detect_input_type(None, make_zip(["App/App.csproj"])) is InputType.REPOSITORY


def test_zip_with_unrelated_files_is_file() -> None:
    assert detect_input_type("a.zip", make_zip(["a.txt", "b/c.txt"])) is InputType.FILE


@pytest.mark.parametrize(
    "name", ["main.py", "src/deep/er/app.js", "lib/x.GO", "a\\b.c", "inc/x.hpp"]
)
def test_zip_of_loose_source_files_is_repository(name: str) -> None:
    # No manifest and no .git (the VS Code extension never sends .git): the engine's own
    # suffix table decides, at any depth.
    assert detect_input_type("ws.zip", make_zip(["notes.txt", name])) is InputType.REPOSITORY


def test_php_suffix_typed_repository() -> None:
    assert detect_input_type("site.zip", make_zip(["public/index.php"])) is InputType.REPOSITORY
    assert detect_input_type("site.zip", make_zip(["views/a.phtml"])) is InputType.FILE


def test_ruby_suffix_typed_repository() -> None:
    assert detect_input_type("app.zip", make_zip(["app/models/user.rb"])) is InputType.REPOSITORY
    assert detect_input_type("app.zip", make_zip(["views/a.html.erb"])) is InputType.FILE


def test_rust_suffix_typed_repository() -> None:
    assert detect_input_type("crate.zip", make_zip(["src/main.rs"])) is InputType.REPOSITORY


def test_zip_of_text_and_images_only_is_file() -> None:
    data = make_zip(["a.txt", "img/logo.png", "page.tsx", "docs/readme.md"])
    assert detect_input_type("a.zip", data) is InputType.FILE


def test_detection_uses_the_engines_suffix_table() -> None:
    from tervon.engines.codebase.files import FileKind, classify

    for suffix, lang in SOURCE_LANGUAGES.items():
        assert classify(f"x{suffix}", 1).language == lang
        assert detect_input_type(None, make_zip([f"x{suffix}"])) is InputType.REPOSITORY
    assert {k.language for k in FileKind if k.language} == set(SOURCE_LANGUAGES.values())


def test_project_file_two_levels_deep_is_file() -> None:
    assert detect_input_type(None, make_zip(["a/b/package.json"])) is InputType.FILE


def test_corrupt_zip_is_file() -> None:
    assert detect_input_type("a.zip", b"PK\x03\x04" + b"junk" * 50) is InputType.FILE


def test_huge_name_count_is_capped_and_does_not_raise() -> None:
    names = [f"f{i}.txt" for i in range(100_000)] + ["package.json"]
    data = make_zip(names)
    start = time.monotonic()
    result = detect_input_type(None, data)
    assert time.monotonic() - start < 5
    assert result is InputType.FILE  # package.json sits past the 10,000-name cap


def test_email_is_email() -> None:
    assert detect_input_type("msg", EML) is InputType.EMAIL


def test_email_with_mbox_from_line_and_continuation() -> None:
    data = b"From a@b.c Mon Jan  1 00:00:00 2024\nSubject: a\n long\nDate: today\n\nbody"
    assert detect_input_type(None, data) is InputType.EMAIL


def test_single_header_eml_is_email_but_txt_is_file() -> None:
    data = b"From: a@example.com\n\nbody"
    assert detect_input_type("x.EML", data) is InputType.EMAIL
    assert detect_input_type("x.txt", data) is InputType.FILE


def test_garbage_named_eml_is_file() -> None:
    assert detect_input_type("a.eml", bytes(range(256)) * 4) is InputType.FILE


def test_prose_with_stray_from_is_file() -> None:
    data = b"Hello there,\nthis is a letter.\nFrom: me\nTo: you\nbye\n"
    assert detect_input_type("a.eml", data) is InputType.FILE


def test_url_is_url() -> None:
    assert detect_input_type(None, b"https://example.com/a?b=c") is InputType.URL


def test_url_with_surrounding_whitespace_is_url() -> None:
    assert detect_input_type(None, b"  \n http://example.com/\r\n") is InputType.URL


def test_url_with_userinfo_is_url() -> None:
    assert detect_input_type(None, b"http://good.com@evil.com/") is InputType.URL


def test_two_urls_is_file() -> None:
    assert detect_input_type(None, b"http://a.com\nhttp://b.com\n") is InputType.FILE


@pytest.mark.parametrize("text", [b"javascript:alert(1)", b"ftp://x", b"http://", b"https:///x"])
def test_non_http_or_hostless_is_file(text: bytes) -> None:
    assert detect_input_type(None, text) is InputType.FILE


def test_long_url_is_file() -> None:
    assert detect_input_type(None, b"http://a.com/" + b"a" * 3000) is InputType.FILE


def test_invalid_utf8_url_is_file() -> None:
    assert detect_input_type(None, b"http://a.com/\xff") is InputType.FILE


def test_empty_bytes_is_file() -> None:
    assert detect_input_type(None, b"") is InputType.FILE


def test_random_bytes_never_raise() -> None:
    rng = random.Random(1234)
    for size in (0, 1, 3, 4, 8, 100, 1000, 20_000):
        for _ in range(20):
            assert isinstance(detect_input_type("f.eml", os.urandom(size)), InputType)
            blob = bytes(rng.choice(b"PK\x03\x04\x05\x06%PDF-:\n ") for _ in range(size))
            assert isinstance(detect_input_type(None, blob), InputType)


def test_looks_like_zip_matches_what_detection_opens() -> None:
    real = make_zip(["proj/package.json"])
    assert looks_like_zip(real) and looks_like_zip(b"PKJUNK" + real)
    assert detect_input_type(None, b"PKJUNK" + real) is InputType.REPOSITORY
    assert not looks_like_zip(b"PK not an archive") and not looks_like_zip(b"junk" + real)
