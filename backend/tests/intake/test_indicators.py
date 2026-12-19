import hashlib
import io
import random
import time
import zipfile

from tervon.intake.indicators import Indicator, IndicatorKind, extract_indicators
from tervon.intake.types import InputType

K = IndicatorKind


def _extract(text: str | bytes, **kw: object) -> list[Indicator]:
    data = text.encode() if isinstance(text, str) else text
    return extract_indicators(InputType.FILE, kw.pop("filename", None), data, **kw)  # type: ignore[arg-type]


def _of(kind: IndicatorKind, found: list[Indicator]) -> list[str]:
    return [i.value for i in found if i.kind is kind]


def test_userinfo_trick_extracts_real_host() -> None:
    found = _extract("click http://good.com@evil.com/x now")
    assert _of(K.URL, found) == ["http://good.com@evil.com/x"]
    assert _of(K.DOMAIN, found) == ["evil.com"]


def test_punycode_host_kept_in_xn_form() -> None:
    found = _extract("see https://xn--80ak6aa92e.com/login")
    assert _of(K.DOMAIN, found) == ["xn--80ak6aa92e.com"]


def test_trailing_punctuation_stripped() -> None:
    found = _extract("go to evil.com.), and (https://bad.org/a?b=1). or 'x@ok.net'!")
    assert _of(K.DOMAIN, found) == ["evil.com", "bad.org", "ok.net"]
    assert _of(K.URL, found) == ["https://bad.org/a?b=1"]
    assert _of(K.EMAIL_ADDRESS, found) == ["x@ok.net"]


def test_ipv4_and_ipv6() -> None:
    found = _extract("hosts 10.0.0.1 and 2001:DB8::1, bad 999.1.1.1 and 01.2.3.4")
    assert _of(K.IPV4, found) == ["10.0.0.1"]
    assert _of(K.IPV6, found) == ["2001:db8::1"]


def test_email_addresses() -> None:
    found = _extract("From: Alice <alice.b+tag@Example.COM> cc bob@@x.com, a@b")
    assert _of(K.EMAIL_ADDRESS, found) == ["alice.b+tag@example.com"]
    assert _of(K.DOMAIN, found) == ["example.com"]


def test_dedupes_and_orders_stably() -> None:
    data = b"b.com a.com http://b.com/ b.com A.COM"
    found = extract_indicators(InputType.FILE, "note.txt", data)
    assert found == [
        Indicator(K.SHA256, hashlib.sha256(data).hexdigest()),
        Indicator(K.FILENAME, "note.txt"),
        Indicator(K.DOMAIN, "b.com"),
        Indicator(K.DOMAIN, "a.com"),
        Indicator(K.URL, "http://b.com/"),
    ]
    assert extract_indicators(InputType.FILE, "note.txt", data) == found


def test_binary_data_does_not_crash() -> None:
    data = bytes(range(256)) * 64 + b"\xff\xfe http://ok.com \x00\x80"
    found = extract_indicators(InputType.FILE, None, data)
    assert _of(K.DOMAIN, found) == ["ok.com"]


def test_one_megabyte_single_line_finishes_under_budget() -> None:
    data = ("http://a.b@" * (1024 * 1024 // 11)).encode()
    start = time.monotonic()
    found = extract_indicators(InputType.FILE, None, data)
    assert time.monotonic() - start < 3.0
    assert found[0].kind is K.SHA256


def test_sha256_always_present() -> None:
    for data in (b"", b"plain", b"\x00" * 10):
        found = extract_indicators(InputType.FILE, None, data)
        assert found[0] == Indicator(K.SHA256, hashlib.sha256(data).hexdigest())


def test_kind_values_are_lowercase_names() -> None:
    assert [k.value for k in K] == [k.name.lower() for k in K]


def test_control_chars_rejected() -> None:
    found = _extract(b"http://ev\x01il.com/x http://ok.com/\x00y")
    assert not any(ord(c) < 0x20 or c == "\x7f" for i in found for c in i.value)
    assert "evil.com" not in _of(K.DOMAIN, found)


def test_overlong_url_skipped() -> None:
    url = "http://long.com/" + "a" * (2049 - len("http://long.com/"))
    assert len(url) == 2049
    assert _of(K.URL, _extract(url)) == []
    ok = url[:2048]
    assert _of(K.URL, _extract(ok)) == [ok]


def test_discovered_indicators_capped_at_2000() -> None:
    text = " ".join(f"h{n}.com" for n in range(3000))
    found = _extract(text, filename="f.txt")
    assert len(found) == 2002
    assert found[2].value == "h0.com"


def test_filename_path_stripped_and_cleaned() -> None:
    found = extract_indicators(InputType.FILE, "C:\\x\\..\\/etc/ev\x00il.bin", b"")
    assert _of(K.FILENAME, found) == ["evil.bin"]
    assert _of(K.FILENAME, extract_indicators(InputType.FILE, "dir/", b"")) == []
    long = extract_indicators(InputType.FILE, "a" * 300, b"")
    assert _of(K.FILENAME, long) == ["a" * 255]


def test_containers_return_only_hash_and_filename() -> None:
    text = b"http://evil.com/ 1.2.3.4"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", text)
    ole = bytes.fromhex("d0cf11e0a1b11ae1") + text
    cases = [
        (InputType.REPOSITORY, text),
        (InputType.NETWORK_CAPTURE, text),
        (InputType.DOCUMENT, buf.getvalue() + text),
        (InputType.FILE, ole),
    ]
    for input_type, data in cases:
        found = extract_indicators(input_type, "x.bin", data)
        assert [i.kind for i in found] == [K.SHA256, K.FILENAME]


def test_unicode_idn_converted_to_punycode() -> None:
    found = _extract("visit https://bücher.de/ and münchen.de")
    assert _of(K.DOMAIN, found) == ["xn--bcher-kva.de", "xn--mnchen-3ya.de"]


def test_uppercase_scheme_and_host_lowercased() -> None:
    found = _extract("HTTPS://EVIL.Example.COM/Path")
    assert _of(K.URL, found) == ["HTTPS://EVIL.Example.COM/Path"]
    assert _of(K.DOMAIN, found) == ["evil.example.com"]


def test_ip_host_url_yields_ip_not_domain() -> None:
    found = _extract("http://1.2.3.4:8080/x?y#z http://[::1]/")
    assert _of(K.IPV4, found) == ["1.2.3.4"]
    assert _of(K.IPV6, found) == ["::1"]
    assert _of(K.DOMAIN, found) == []


def test_file_names_not_domains() -> None:
    found = _extract("edit file.txt and main.py then report.PDF")
    assert _of(K.DOMAIN, found) == []


def test_zero_time_budget_returns_promptly() -> None:
    data = b"a.com " * 100_000
    start = time.monotonic()
    found = extract_indicators(InputType.FILE, None, data, time_budget_s=0.0)
    assert time.monotonic() - start < 1.0
    assert found[0].kind is K.SHA256


def test_random_bytes_fuzz_never_raises() -> None:
    rng = random.Random(7)
    for _ in range(200):
        data = rng.randbytes(rng.randrange(0, 4096))
        for input_type in InputType:
            extract_indicators(input_type, "f", data)


def test_five_megabytes_of_junk_is_bounded() -> None:
    rng = random.Random(11)
    alphabet = "abc.:/@[]-0123456789 \n"
    data = "".join(rng.choices(alphabet, k=5 * 1024 * 1024)).encode()
    start = time.monotonic()
    extract_indicators(InputType.FILE, None, data)
    assert time.monotonic() - start < 6.0


def test_time_budget_checked_on_every_token() -> None:
    host = ".".join(["ü" * 50] * 39) + ".de"
    data = " ".join([host] * 3000).encode()
    start = time.monotonic()
    found = extract_indicators(InputType.FILE, None, data, time_budget_s=0.3)
    assert time.monotonic() - start < 1.5
    assert found[0].kind is K.SHA256


def test_trailing_dot_host_keeps_domain() -> None:
    found = _extract("http://evil.com./x http://evil.com.:80/ http://1.2.3.4./ http://.../ ...")
    assert _of(K.DOMAIN, found) == ["evil.com"]
    assert _of(K.IPV4, found) == ["1.2.3.4"]


def test_scheme_prefixed_tokens_are_not_emails() -> None:
    found = _extract("mailto:x@y.com ftp://a@evil.com user:pass@host.com MAILTO:q@r.org")
    assert _of(K.EMAIL_ADDRESS, found) == ["x@y.com", "q@r.org"]
    assert _of(K.DOMAIN, found) == ["y.com", "evil.com", "r.org"]
    assert _of(K.URL, found) == []
    found = _extract("x@y.com <z@y.com>")
    assert _of(K.EMAIL_ADDRESS, found) == ["x@y.com", "z@y.com"]


def test_scheme_less_links_yield_host() -> None:
    found = _extract("evil.com/login www.evil.com:8080 1.2.3.4:80 a.org?x=1 b.org#frag")
    assert _of(K.DOMAIN, found) == ["evil.com", "www.evil.com", "a.org", "b.org"]
    assert _of(K.IPV4, found) == ["1.2.3.4"]
    assert _of(K.URL, found) == []
    assert _extract("file.txt:12 main.py/x a:b")[1:] == []
    assert _of(K.IPV6, _extract("2001:db8::1")) == ["2001:db8::1"]


def test_defanged_url_extracted_as_real_url() -> None:
    found = _extract("hxxps[:]//evil[.]example(.)com/login HXXP://a[.]org bob[at]evil[.]net")
    assert _of(K.URL, found) == ["https://evil.example.com/login", "HTTP://a.org"]
    assert _of(K.DOMAIN, found) == ["evil.example.com", "a.org", "evil.net"]
    assert _of(K.EMAIL_ADDRESS, found) == ["bob@evil.net"]


def test_utf16_and_nul_padded_text_scanned() -> None:
    text = "see https://évil.com/x and 1.2.3.4"
    for data in (
        text.encode("utf-16"),  # with BOM
        text.encode("utf-16-le"),  # NUL-padded ASCII, no BOM
        text.encode("utf-16-be"),
    ):
        found = extract_indicators(InputType.FILE, None, data)
        assert _of(K.URL, found) == ["https://évil.com/x"], data[:8]
        assert _of(K.DOMAIN, found) == ["xn--vil-9la.com"]
        assert _of(K.IPV4, found) == ["1.2.3.4"]
    # Fixed-width fields padded with NULs: a NUL ends a token instead of hiding it.
    found = _extract(b"http://pad.com/\x00\x00\x00\x00evil.org\x00\x00 MZ\x90\x00\x03\x00")
    assert _of(K.URL, found) == ["http://pad.com/"]
    assert _of(K.DOMAIN, found) == ["pad.com", "evil.org"]


def test_two_urls_in_one_token() -> None:
    found = _extract("http://a.com/xhttps://b.org/y http://c.comhttp://d.net")
    assert _of(K.URL, found) == [
        "http://a.com/xhttps://b.org/y",  # embedded in the path: the outer URL stays whole
        "https://b.org/y",
        "http://c.com",  # glued into the host: cut where the next URL starts
        "http://d.net",
    ]
    assert _of(K.DOMAIN, found) == ["a.com", "b.org", "c.com", "d.net"]
    found = _extract("https://r.com/go?u=http://evil.com/p")
    assert _of(K.URL, found) == ["https://r.com/go?u=http://evil.com/p", "http://evil.com/p"]


def test_ipv6_noise_not_indicator() -> None:
    found = _extract("Foo::Bar A::B :: 1:: ::1 dead::beef fe80::1%eth0 a:b:c 12:30:45")
    assert _of(K.IPV6, found) == []
    found = _extract("2001:db8::1 2001:DB8:0:0:0:0:0:1 http://[::1]/")
    assert _of(K.IPV6, found) == ["2001:db8::1", "::1"]


def test_many_urls_in_one_token_is_bounded() -> None:
    token = ("http://a" * 256)[:2048]
    data = " ".join([token] * 2000).encode()
    start = time.monotonic()
    found = extract_indicators(InputType.FILE, None, data)
    assert time.monotonic() - start < 3.0
    assert found[0].kind is K.SHA256


def test_many_urls_capped_at_2000() -> None:
    found = _extract(" ".join(f"https://u{n}.test/p" for n in range(3000)))
    assert len(found) == 2001  # SHA256 + 2000 (each URL also yields its domain)
    assert _of(K.URL, found)[-1] == "https://u999.test/p"
