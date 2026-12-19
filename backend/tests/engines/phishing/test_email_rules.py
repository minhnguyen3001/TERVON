import base64
import time

import pytest

from tervon.core.config import Settings
from tervon.engines.base import AnalysisInput, EngineResult
from tervon.engines.phishing import PhishingEngine
from tervon.engines.phishing.rules import RULES
from tervon.intake.indicators import extract_indicators
from tervon.intake.types import InputType

EMAIL, FILE, DOCUMENT = InputType.EMAIL, InputType.FILE, InputType.DOCUMENT


def _eml(headers: str = "", body: str = "Hello, see you on Monday.", *, ctype: str = "") -> bytes:
    base = "From: Example Shop <news@shop.example.com>\nTo: you@example.org\nSubject: Hi\n"
    if ctype:
        base += f"Content-Type: {ctype}\n"
    return (base + headers + "\n" + body).encode()


def _html_mail(html: str) -> bytes:
    return _eml(body=html, ctype="text/html; charset=utf-8")


def _run(data: bytes, input_type: InputType = EMAIL, name: str = "x.eml") -> EngineResult:
    found = extract_indicators(input_type, name, data)
    return PhishingEngine().analyze(AnalysisInput(input_type, name, data, tuple(found)))


def _rules(data: bytes, input_type: InputType = EMAIL, name: str = "x.eml") -> list[str]:
    return [f.rule_id or "" for f in _run(data, input_type, name).findings]


def _attachment(filename: str) -> bytes:
    return _eml(
        ctype="multipart/mixed; boundary=XX",
        body=(
            "--XX\nContent-Type: text/plain\n\nSee attached.\n"
            f"--XX\nContent-Type: application/octet-stream\nContent-Disposition: attachment; "
            f'filename="{filename}"\nContent-Transfer-Encoding: base64\n\nAAAA\n--XX--\n'
        ),
    )


HTML_PAGE = "<!DOCTYPE html><html><body>{}</body></html>"

POSITIVE: dict[str, tuple[bytes, InputType, str]] = {
    "email.display_name_mismatch": (
        b"From: PayPal Service <billing@pay-notice.test>\nSubject: Hi\n\nHello",
        EMAIL,
        "x.eml",
    ),
    "email.reply_to_mismatch": (_eml("Reply-To: help@other-place.test\n"), EMAIL, "x.eml"),
    "email.return_path_mismatch": (_eml("Return-Path: <b@bounce.test>\n"), EMAIL, "x.eml"),
    "email.auth_failed_claim": (
        _eml("Authentication-Results: mx.example.org; spf=pass; dkim=fail header.d=x\n"),
        EMAIL,
        "x.eml",
    ),
    "html.link_text_mismatch": (
        _html_mail('<p><a href="https://evil.test/login">www.paypal.com</a></p>'),
        EMAIL,
        "x.eml",
    ),
    "html.form_in_email": (
        _html_mail('<form action="https://collect.test/p"><input name=pw></form>'),
        EMAIL,
        "x.eml",
    ),
    "email.urgent_credential_request": (
        _eml(body="URGENT: your account will be suspended. Please verify your account today."),
        EMAIL,
        "x.eml",
    ),
    "email.risky_attachment": (_attachment("invoice.pdf.exe"), EMAIL, "x.eml"),
    "html.hidden_frame": (
        _html_mail('<iframe src="https://track.test/" width="0" height="0"></iframe>'),
        EMAIL,
        "x.eml",
    ),
}

NEGATIVE: dict[str, list[tuple[bytes, InputType, str]]] = {
    "email.display_name_mismatch": [
        (b"From: PayPal <service@paypal.com>\nSubject: Hi\n\nHello", EMAIL, "x.eml"),
        (b"From: Anna Smith <anna@mail.example.com>\n\nHi", EMAIL, "x.eml"),
        (b"From: anna@example.com <anna@mail.example.com>\n\nHi", EMAIL, "x.eml"),
    ],
    "email.reply_to_mismatch": [(_eml("Reply-To: help@support.example.com\n"), EMAIL, "x.eml")],
    "email.return_path_mismatch": [
        (_eml("Return-Path: <bounce@mail.example.com>\n"), EMAIL, "x.eml"),
        (_eml("Return-Path: <>\n"), EMAIL, "x.eml"),
    ],
    "email.auth_failed_claim": [
        (_eml("Authentication-Results: mx.example.org; spf=pass; dkim=pass\n"), EMAIL, "x.eml"),
        (_eml("Authentication-Results: mx.example.org; spf=softfail\n"), EMAIL, "x.eml"),
    ],
    "html.link_text_mismatch": [
        (_html_mail('<a href="https://www.paypal.com/x">www.paypal.com</a>'), EMAIL, "x.eml"),
        (_html_mail('<a href="https://evil.test/">Click here</a>'), EMAIL, "x.eml"),
        (_html_mail('<a href="mailto:a@b.test">help.example.com</a>'), EMAIL, "x.eml"),
    ],
    "html.form_in_email": [
        (_html_mail("<p>The form is attached.</p>"), EMAIL, "x.eml"),
        # A form in a web page (HTML file) is normal; the rule is for emails.
        (HTML_PAGE.format("<form action=/s><input></form>").encode(), FILE, "p.html"),
    ],
    "email.urgent_credential_request": [
        (_eml(body="Urgent: the meeting moved to 3pm."), EMAIL, "x.eml"),
        (_eml(body="Please verify your account settings when you have time."), EMAIL, "x.eml"),
    ],
    "email.risky_attachment": [
        (_attachment("report.pdf"), EMAIL, "x.eml"),
        (_attachment("archive.tar.gz"), EMAIL, "x.eml"),
        (_attachment("notes.v2.docx"), EMAIL, "x.eml"),
    ],
    "html.hidden_frame": [
        (
            _html_mail('<iframe src="https://v.test/" width="560" height="315"></iframe>'),
            EMAIL,
            "x.eml",
        ),  # fmt: skip
    ],
}

EMAIL_RULES = {r for r in RULES if r.startswith(("email.", "html."))} - {"email.truncated"}


def test_every_email_rule_has_a_positive_and_negative_case() -> None:
    assert set(POSITIVE) == EMAIL_RULES
    assert set(NEGATIVE) == EMAIL_RULES


@pytest.mark.parametrize("rule_id", sorted(EMAIL_RULES))
def test_rule_fires(rule_id: str) -> None:
    findings = [f for f in _run(*POSITIVE[rule_id]).findings if f.rule_id == rule_id]
    assert len(findings) == 1
    (f,) = findings
    assert f.severity is RULES[rule_id].severity
    assert f.plain == RULES[rule_id].plain
    assert f.confidence is None
    assert f.category == "phishing"


@pytest.mark.parametrize("rule_id", sorted(EMAIL_RULES))
def test_rule_ignores_benign(rule_id: str) -> None:
    for case in NEGATIVE[rule_id]:
        assert rule_id not in _rules(*case), case


def test_plain_email_triggers_nothing() -> None:
    assert _run(_eml()).findings == ()


def test_display_name_with_other_address_fires() -> None:
    data = b'From: "support@bank.example.com" <x@evil.test>\n\nHi'
    (f,) = [f for f in _run(data).findings if f.rule_id == "email.display_name_mismatch"]
    assert f.evidence == '"support@bank.example.com" <x@evil.test>'


def test_encoded_display_name_is_decoded() -> None:
    name = base64.b64encode("PayPal Sécurité".encode()).decode()
    data = f"From: =?utf-8?b?{name}?= <a@evil.test>\n\nHi".encode()
    assert "email.display_name_mismatch" in _rules(data)


def test_auth_failed_claim_evidence_says_header_can_be_forged() -> None:
    (f,) = [
        f
        for f in _run(POSITIVE["email.auth_failed_claim"][0]).findings
        if f.rule_id == "email.auth_failed_claim"
    ]
    assert "forged" in f.evidence
    assert "dkim=fail" in f.evidence


def test_html_rules_apply_to_html_files() -> None:
    page = HTML_PAGE.format(
        '<a href="https://evil.test/">paypal.com</a>'
        '<iframe style="display: none" src="https://t.test/"></iframe>'
    ).encode()
    for input_type in (FILE, DOCUMENT):
        rules = _rules(page, input_type, "page.html")
        assert "html.link_text_mismatch" in rules
        assert "html.hidden_frame" in rules
    # Not HTML: the same markup in a plain-text file name and no HTML start is left alone.
    assert "html.hidden_frame" not in _rules(b"notes: width=0 iframe", FILE, "notes.txt")


def test_link_text_url_with_scheme_and_entities() -> None:
    html = '<a href="https://evil.test/a?x=1&amp;y=2"><b>https://paypal.com/</b></a>'
    assert "html.link_text_mismatch" in _rules(_html_mail(html))
    quoted = '<a title=">" href="https://evil.test/">paypal.com</a>'  # > inside a quoted value
    assert "html.link_text_mismatch" in _rules(_html_mail(quoted))


def test_risky_attachment_variants() -> None:
    for name in ("page.html", "disk.ISO", "run.lnk", "a.js", "b.vbs", "budget.xlsm", "x.docm"):
        assert "email.risky_attachment" in _rules(_attachment(name)), name


def test_multipart_html_part_and_base64_links_reach_rules() -> None:
    html = '<a href="https://paypal.com@evil.test/">paypal.com</a><form></form>'
    data = _eml(
        ctype="multipart/alternative; boundary=B",
        body=(
            "--B\nContent-Type: text/plain\n\nplain version\n"
            "--B\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\n"
            + base64.b64encode(html.encode()).decode()
            + "\n--B--\n"
        ),
    )
    rules = _rules(data)
    assert {"html.link_text_mismatch", "html.form_in_email", "url.userinfo"} <= set(rules)


def test_evidence_carries_value_and_plain_is_fixed() -> None:
    for rule_id, case in POSITIVE.items():
        for f in _run(*case).findings:
            assert f.plain == RULES[f.rule_id or ""].plain
            assert "evil" not in (f.plain or "") + f.explanation + f.remediation, rule_id


def _truncated(data: bytes, input_type: InputType = EMAIL, name: str = "x.eml") -> int:
    return _rules(data, input_type, name).count("email.truncated")


def test_deeply_nested_mime_is_bounded() -> None:
    head = "From: a@b.example.com\nContent-Type: multipart/mixed; boundary=b0\n\n"
    body = "".join(
        f"--b{i}\nContent-Type: multipart/mixed; boundary=b{i + 1}\n\n" for i in range(5000)
    )
    t0 = time.monotonic()
    assert _truncated((head + body).encode()) == 1
    assert time.monotonic() - t0 < 5
    shallow = "".join(
        f"--b{i}\nContent-Type: multipart/mixed; boundary=b{i + 1}\n\n" for i in range(20)
    )
    assert _truncated((head + shallow).encode()) == 1  # depth 20 > 10
    # The stdlib parser costs lines x open boundaries before any depth check can run.
    budget = Settings().analysis_timeout_seconds / 2
    nested = "".join(
        f"--b{i}\nContent-Type: multipart/mixed; boundary=b{i + 1}\n\n" for i in range(900)
    )
    for lines in (600_000, 5_000_000):  # 1.25 MB and about 10 MB
        data = (head + nested + "x\n" * lines).encode()
        t0 = time.monotonic()
        assert _truncated(data) == 1
        assert time.monotonic() - t0 < budget, lines
    # Every spelling the stdlib parser accepts counts as a boundary declaration.
    spellings = ("boundary = b{n}", "boundary\t=b{n}", "boundary*=us-ascii''b{n}",
                 "boundary*0=b{n}", "boundary\n =b{n}", "BOUNDARY=b{n}", "boundary\x1c=b{n}",
                 "boundary\x1f=b{n}", "boundary\x0b=b{n}")  # fmt: skip
    for spelling in spellings:
        top = "From: a@b.example.com\nContent-Type: multipart/mixed; " + spelling.format(n=0)
        inner = "".join(
            f"--b{i}\nContent-Type: multipart/mixed; " + spelling.format(n=i + 1) + "\n\n"
            for i in range(900)
        )
        data = (top + "\n\n" + inner + "x\n" * 600_000).encode()
        t0 = time.monotonic()
        assert _truncated(data) == 1, spelling
        assert time.monotonic() - t0 < budget, spelling

    assert "email.reply_to_mismatch" in _rules(("Reply-To: z@evil.test\n" + head + nested).encode())


def test_spaced_boundary_email_is_fully_analysed() -> None:
    parts = (
        "--B\nContent-Type: text/plain\n\nhello\n"
        '--B\nContent-Type: text/html\n\n<a href="https://evil.test/">paypal.com</a>\n'
        "--B\nContent-Type: application/octet-stream\nContent-Disposition: attachment; "
        'filename="run.lnk"\n\nAAAA\n--B--\n'
    )
    rules = _rules(_eml(ctype="multipart/mixed; boundary = B", body=parts))
    assert "email.truncated" not in rules
    assert {"html.link_text_mismatch", "email.risky_attachment"} <= set(rules)


def test_cr_only_lines_count_toward_the_parse_bound() -> None:
    budget = Settings().analysis_timeout_seconds / 2
    head = "From: a@b.example.com\rContent-Type: multipart/mixed; boundary=b0\r\r"
    nested = "".join(
        f"--b{i}\rContent-Type: multipart/mixed; boundary=b{i + 1}\r\r" for i in range(9)
    )
    data = (head + nested).encode() + b"\r" * 10_000_000
    t0 = time.monotonic()
    assert _truncated(data) == 1
    assert time.monotonic() - t0 < budget


def test_too_many_parts_is_bounded() -> None:
    parts = "".join("--B\nContent-Type: text/plain\n\nx\n" for _ in range(300))
    assert _truncated(_eml(ctype="multipart/mixed; boundary=B", body=parts + "--B--\n")) == 1
    few = "".join("--B\nContent-Type: text/plain\n\nx\n" for _ in range(5))
    assert _truncated(_eml(ctype="multipart/mixed; boundary=B", body=few + "--B--\n")) == 0


def test_100k_headers_is_bounded() -> None:
    headers = "".join(f"X-H{i}: v\n" for i in range(100_000))
    data = ("From: a@b.example.com\n" + headers + "Reply-To: z@evil.test\n\nbody").encode()
    t0 = time.monotonic()
    rules = _rules(data)
    assert time.monotonic() - t0 < 5
    assert rules.count("email.truncated") == 1
    assert "email.reply_to_mismatch" not in rules  # header 100,002 is past the 500 bound


def test_long_header_value_is_skipped() -> None:
    data = _eml("Reply-To: " + "a" * 20_000 + "@evil.test\n")
    rules = _rules(data)
    assert "email.reply_to_mismatch" not in rules
    assert rules.count("email.truncated") == 1


def test_large_html_is_capped() -> None:
    big = HTML_PAGE.format("x" * 3_000_000 + '<a href="https://evil.test/">paypal.com</a>')
    rules = _rules(big.encode(), FILE, "big.html")
    assert rules.count("email.truncated") == 1
    assert "html.link_text_mismatch" not in rules


def test_ten_megabyte_single_line_finishes_in_budget() -> None:
    budget = Settings().analysis_timeout_seconds / 2
    line = "<a " * 3_333_333  # one 10 MB line of unclosed tags, a known slow html.parser input
    cases = [
        (_html_mail(line), EMAIL, "x.eml"),
        (_eml(body="a" * 10_000_000), EMAIL, "x.eml"),
        (("<html>" + line).encode(), FILE, "x.html"),
        (("<html>" + "</" * 5_000_000).encode(), FILE, "x.html"),
    ]
    for case in cases:
        t0 = time.monotonic()
        _run(*case)
        assert time.monotonic() - t0 < budget


def test_pathological_html_scans_linearly() -> None:
    for chunk in ("<a x", "<a", "</", "<?", "<!", "<!--", '<a "', "<a x='", "&#", "<"):
        text = HTML_PAGE.format(chunk * (2_000_000 // len(chunk)))
        t0 = time.monotonic()
        _run(text.encode(), FILE, "p.html")
        assert time.monotonic() - t0 < 5, chunk
    # Many short text segments inside one open anchor (anchor text is capped at 2048 chars).
    anchor = "<a href='https://e.test/'>" + "y<b>" * 500_000
    for case in ((HTML_PAGE.format(anchor).encode(), FILE, "p.html"), (_html_mail(anchor), EMAIL,
                 "x.eml")):  # fmt: skip
        t0 = time.monotonic()
        _run(*case)
        assert time.monotonic() - t0 < 5, case[1]


def test_total_body_text_across_parts_is_bounded() -> None:
    budget = Settings().analysis_timeout_seconds / 2
    page = "<a href='https://e.test/'>" + "y<b>" * 400_000  # 1.6 MB per part
    parts = "".join(f"--B\nContent-Type: text/html\n\n{page}\n" for _ in range(6))
    data = _eml(ctype="multipart/mixed; boundary=B", body=parts + "--B--\n")
    t0 = time.monotonic()
    assert _truncated(data) == 1  # 6 x 1.6 MB is past the 2 MB total
    assert time.monotonic() - t0 < budget
    small = "".join("--B\nContent-Type: text/html\n\n<p>hi</p>\n" for _ in range(6))
    assert _truncated(_eml(ctype="multipart/mixed; boundary=B", body=small + "--B--\n")) == 0


def test_hidden_frame_css_size_and_visibility() -> None:
    hidden = ("width:0", "height: 0px", "visibility:hidden", "WIDTH:0;HEIGHT:0",
              "display:none!important", "width: 0 !important",
              "visibility:hidden !IMPORTANT")  # fmt: skip
    for style in hidden:
        html = f'<iframe style="{style}" src="https://t.test/"></iframe>'
        assert "html.hidden_frame" in _rules(_html_mail(html)), style
    for style in ("width:600px;height:400px", "border:0", "min-width:0;width:100%",
                  "visibility:visible"):  # fmt: skip
        html = f'<iframe style="{style}" src="https://t.test/"></iframe>'
        assert "html.hidden_frame" not in _rules(_html_mail(html)), style


def test_invalid_encodings_do_not_crash() -> None:
    cases = [
        _eml(ctype="text/plain; charset=no-such-charset", body="caf\xe9"),
        _eml(ctype="text/html; charset=rot13", body="<a href='https://e.test/'>x</a>"),
        _eml("Content-Transfer-Encoding: base64\n", body="!!!not base64***"),
        _eml(ctype="text/html; charset=utf-8", body="") + b"\xff\xfe\xc0\xc1<a href=\xff>\xfe</a>",
        b"From: =?bogus?q?=FF?= <a@b.test>\nSubject: =?utf-8?b?###?=\n\nx",
        b"From: \xff\xfe <\xc0@\xc1.test>\nReply-To: <<<@@@>>>\nReturn-Path: (((\n\n\x00",
        b"Content-Type: multipart/mixed\n\n--\n--\n",  # no boundary parameter
        _attachment('"=?utf-8?q?bad?='),
        b"\x00" * 100,
        b"",
    ]
    for data in cases:
        assert isinstance(_run(data), EngineResult)
    page = ("﻿<html><a href='https://evil.test/'>paypal.com</a>").encode("utf-16")
    assert isinstance(_run(page, FILE, "x.html"), EngineResult)


def test_header_injection_characters_not_reflected() -> None:
    nasty = "PayPal\x00 <script>alert(1)</script> ‮​"
    data = f"From: {nasty} <a@evil.test>\nSubject: x\n\nhi".encode()
    (f,) = [f for f in _run(data).findings if f.rule_id == "email.display_name_mismatch"]
    assert nasty in f.evidence  # passes through unchanged; the dashboard renders it as safe text
    assert f.plain == RULES["email.display_name_mismatch"].plain
    for text in (f.plain or "", f.explanation, f.remediation):
        assert "<script>" not in text and "\x00" not in text and "‮" not in text


def test_new_rules_never_say_safe() -> None:
    for rule_id in EMAIL_RULES | {"email.truncated"}:
        rule = RULES[rule_id]
        assert "safe" not in (rule.plain + rule.explanation).lower(), rule_id


def test_html_file_long_href_is_link_checked() -> None:
    page = f"<html><a href='http://paypal.com.evil.test/?q={'a' * 2100}'>x</a></html>".encode()
    assert "url.brand_in_subdomain" in _rules(page, FILE, "x.html")


def test_html_file_href_with_control_char_is_link_checked() -> None:
    page = b"<html><a href='http://paypal.com.evil.test/a\x01b'>x</a></html>"
    assert "url.brand_in_subdomain" in _rules(page, FILE, "x.html")


def test_links_in_base64_text_plain_body_are_checked() -> None:
    body = base64.b64encode(b"Log in: http://paypal.com.account-check.test/login\n").decode()
    data = _eml("Content-Transfer-Encoding: base64\n", body=body, ctype="text/plain")
    assert "url.brand_in_subdomain" in _rules(data)


def test_links_in_quoted_printable_text_plain_body_are_checked() -> None:
    body = "Log in: http://paypal.com.acc=\nount-check.test/login\n"  # soft line break
    data = _eml("Content-Transfer-Encoding: quoted-printable\n", body=body, ctype="text/plain")
    assert "url.brand_in_subdomain" in _rules(data)


def test_email_truncated_survives_the_finding_cap() -> None:
    headers = "".join(f"X-B{i}: boundary\n" for i in range(21))  # body skipped: headers only
    body = " ".join(f"https://h{i}.test:8443/" for i in range(201))  # 201 x url.odd_port
    rules = _rules(_eml(headers, body=body))
    assert rules[-2:] == ["email.truncated", "engine.truncated"]


@pytest.mark.parametrize("href", ["java\tscript:steal()", "java\nscript:x()", "jav&#13;ascript:x()",
                                  "da\tta:text/html,<b>x</b>"])  # fmt: skip
def test_script_scheme_with_embedded_whitespace(href: str) -> None:
    page = f'<html><a href="{href}">x</a></html>'.encode()
    assert "url.script_scheme" in _rules(page, FILE, "x.html")
    assert "url.script_scheme" in _rules(_html_mail(f'<a href="{href}">x</a>'))
