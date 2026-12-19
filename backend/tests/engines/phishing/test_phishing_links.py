import subprocess
import sys
import time
from pathlib import Path

import pytest

from tervon.engines.base import AnalysisInput, Engine, EngineResult, Severity
from tervon.engines.phishing import PhishingEngine
from tervon.engines.phishing.rules import RULES
from tervon.intake.indicators import Indicator, IndicatorKind, extract_indicators
from tervon.intake.types import InputType
from tervon.limits import FINDING_LIMITS, MAX_PLAIN_CHARS
from tervon.verdict import verdict
from tervon.workers.isolation import run_isolated

BACKEND_DIR = Path(__file__).resolve().parents[3]
linux_only = pytest.mark.skipif(
    sys.platform != "linux",
    reason="strict isolation (unshare --net) and RLIMIT_AS are only enforced on Linux",
)

BENIGN = (
    "https://paypal.com/",
    "https://mail.paypal.com/inbox",
    "https://notpaypalsupplies.test/shop",
    "https://example.com/path",
    "https://www.wikipedia.org/wiki/Phishing?action=history&oldid=1234567890#References",
    "https://github.com/python/cpython/blob/main/Lib/urllib/parse.py",
    "http://example.org/about",
)


def _item(text: str | bytes, input_type: InputType = InputType.FILE) -> AnalysisInput:
    data = text.encode() if isinstance(text, str) else text
    found = extract_indicators(input_type, "x.txt", data)
    return AnalysisInput(input_type, "x.txt", data, tuple(found))


def _run(text: str | bytes) -> EngineResult:
    return PhishingEngine().analyze(_item(text))


def _rules(text: str | bytes) -> list[str]:
    return [f.rule_id or "" for f in _run(text).findings]


POSITIVE = {
    "url.userinfo": "https://paypal.com@evil.test/login",
    "url.ip_host": "http://192.0.2.10/account",
    "url.punycode": "https://xn--80ak6aa92e.com/",
    "url.mixed_script": "https://pаypal.test/",  # Cyrillic a inside a Latin label
    "url.brand_in_subdomain": "https://paypal.com.secure-check.test/",
    "url.brand_lookalike": "https://paypa1.test/",
    "url.subdomain_depth": "https://a.b.c.d.e.example.test/",
    "url.shortener": "https://bit.ly/3abcde",
    "url.credential_over_http": "http://shop.example.test/signin?next=/",
    "url.odd_port": "https://portal.example.test:8443/",
    "url.script_scheme": '<a href="javascript:alert(1)">click</a>',
    "url.embedded_redirect": "https://example.com/r?to=https://evil.test/login",
}


def test_every_rule_has_a_positive_case() -> None:
    assert set(POSITIVE) == {r for r in RULES if r.startswith("url.")}


@pytest.mark.parametrize("rule_id", sorted(POSITIVE))
def test_rule_fires(rule_id: str) -> None:
    findings = [f for f in _run(POSITIVE[rule_id]).findings if f.rule_id == rule_id]
    assert len(findings) == 1
    (f,) = findings
    assert f.severity is RULES[rule_id].severity
    assert f.plain == RULES[rule_id].plain
    assert f.confidence is None
    assert f.category == "phishing"


@pytest.mark.parametrize("rule_id", sorted(POSITIVE))
def test_rule_ignores_benign(rule_id: str) -> None:
    for url in BENIGN:
        assert rule_id not in _rules(url), url


# Named tests the plan asks for (one per rule each way); the parametrised tests above do the work.
def test_url_userinfo_fires() -> None:
    test_rule_fires("url.userinfo")


def test_url_userinfo_ignores_benign() -> None:
    test_rule_ignores_benign("url.userinfo")
    assert "url.userinfo" not in _rules("contact me at someone@example.com")


def test_url_ip_host_fires() -> None:
    test_rule_fires("url.ip_host")
    assert "url.ip_host" in _rules("http://[2001:db8::1]/x")


def test_url_ip_host_ignores_benign() -> None:
    test_rule_ignores_benign("url.ip_host")


def test_url_punycode_fires() -> None:
    test_rule_fires("url.punycode")


def test_url_punycode_ignores_benign() -> None:
    test_rule_ignores_benign("url.punycode")


def test_url_mixed_script_fires() -> None:
    test_rule_fires("url.mixed_script")


def test_url_mixed_script_ignores_benign() -> None:
    test_rule_ignores_benign("url.mixed_script")
    # One script per label, or Japanese (Han + kana + Latin), is normal.
    for url in ("https://пример.test/", "https://日本ご.jp/"):
        assert "url.mixed_script" not in _rules(url), url


def test_url_brand_in_subdomain_fires() -> None:
    test_rule_fires("url.brand_in_subdomain")


def test_url_brand_in_subdomain_ignores_benign() -> None:
    test_rule_ignores_benign("url.brand_in_subdomain")


def test_url_brand_lookalike_fires() -> None:
    test_rule_fires("url.brand_lookalike")
    for url in ("https://paypai.test/", "https://rnicrosoft.test/", "https://examp1ebank.test/"):
        assert "url.brand_lookalike" in _rules(url), url


def test_url_brand_lookalike_ignores_benign() -> None:
    test_rule_ignores_benign("url.brand_lookalike")
    assert "url.brand_lookalike" not in _rules("https://examplebank.test/")
    # A secondary brand domain's label (icloud) is not matched by one edit.
    assert "url.brand_lookalike" not in _rules("https://cloud.dev/")
    for url in ("https://goggle.com/", "https://amazom.de/"):
        assert "url.brand_lookalike" in _rules(url), url


def test_finance_is_not_a_binance_lookalike() -> None:
    assert "url.brand_lookalike" not in _rules("https://finance.example/")
    # Binance is only left out of one-edit matching; its other brand rule still applies.
    assert "url.brand_in_subdomain" in _rules("https://binance.com.wallet-check.test/")


def test_url_subdomain_depth_fires() -> None:
    test_rule_fires("url.subdomain_depth")


def test_url_subdomain_depth_ignores_benign() -> None:
    test_rule_ignores_benign("url.subdomain_depth")
    assert "url.subdomain_depth" not in _rules("https://a.b.c.d.example.test/")


def test_url_shortener_fires() -> None:
    test_rule_fires("url.shortener")


def test_url_shortener_ignores_benign() -> None:
    test_rule_ignores_benign("url.shortener")


def test_url_credential_over_http_fires() -> None:
    test_rule_fires("url.credential_over_http")


def test_url_credential_over_http_ignores_benign() -> None:
    test_rule_ignores_benign("url.credential_over_http")
    assert "url.credential_over_http" not in _rules("https://shop.example.test/signin")


def test_url_odd_port_fires() -> None:
    test_rule_fires("url.odd_port")


def test_url_odd_port_ignores_benign() -> None:
    test_rule_ignores_benign("url.odd_port")
    assert "url.odd_port" not in _rules("https://example.com:443/ http://example.com:80/")


def test_url_script_scheme_fires() -> None:
    test_rule_fires("url.script_scheme")
    assert "url.script_scheme" in _rules("<a href=data:text/html;base64,PHNjcmlwdD4=>x</a>")


def test_url_script_scheme_ignores_benign() -> None:
    test_rule_ignores_benign("url.script_scheme")
    assert "url.script_scheme" not in _rules("Metadata: none. Data: 5 rows. javascript is fun")


def test_url_embedded_redirect_fires() -> None:
    test_rule_fires("url.embedded_redirect")


def test_url_embedded_redirect_ignores_benign() -> None:
    test_rule_ignores_benign("url.embedded_redirect")
    assert "url.embedded_redirect" not in _rules(
        "https://a.example.com/r?to=https://b.example.com/"
    )


def test_each_rule_fires_once_per_distinct_url() -> None:
    url = POSITIVE["url.userinfo"]
    assert _rules(f"{url} {url} {url}").count("url.userinfo") == 1


def test_evidence_is_the_url_and_plain_never_contains_it() -> None:
    (f,) = [f for f in _run(POSITIVE["url.userinfo"]).findings if f.rule_id == "url.userinfo"]
    assert f.evidence == POSITIVE["url.userinfo"]
    assert "evil.test" not in (f.plain or "") + f.explanation + f.remediation


def test_engine_ignores_binary_garbage() -> None:
    import random

    rng = random.Random(5)
    for _ in range(20):
        result = _run(bytes(rng.randrange(256) for _ in range(4096)))
        assert isinstance(result, EngineResult)
    _run(b"\xff\xfe" + "https://pаypal.test/".encode("utf-16-le"))
    _run(b"http://[::1 http://a:99999999/ http://%zz/ https://\xc0\xc1.test/ javascript:")


def test_engine_handles_zero_bytes() -> None:
    assert _run(b"").findings == ()
    assert _run(b"\x00" * 1000).findings == ()


def test_engine_caps_findings_at_200() -> None:
    text = " ".join(f"https://paypal.com@h{i}.test/" for i in range(500))
    findings = _run(text).findings
    assert len(findings) == 201
    last = findings[-1]
    assert last.rule_id == "engine.truncated"
    assert last.severity is Severity.INFO
    assert last.plain == RULES["engine.truncated"].plain


def test_exactly_200_findings_are_not_truncated() -> None:
    findings = _run(" ".join(f"https://paypal.com@h{i}.test/" for i in range(200))).findings
    assert len(findings) == 200
    assert "engine.truncated" not in [f.rule_id for f in findings]


def test_low_padding_never_hides_a_high_finding() -> None:
    padding = " ".join(f"https://h{i}.test:8443/" for i in range(201))  # url.odd_port, LOW
    text = f'{padding} <a href="javascript:steal()">x</a> https://paypal.com@evil.test/'
    findings = _run(text).findings
    assert len(findings) == 201
    assert findings[-1].rule_id == "engine.truncated"
    rules = [f.rule_id for f in findings]
    assert rules[:2] == ["url.userinfo", "url.script_scheme"]
    assert verdict([("phishing", str(f.severity)) for f in findings]) == "dangerous"


def test_worst_case_input_is_bounded_in_time() -> None:
    # The most work extraction can hand over: 2000 URLs of 2048 characters whose query values are
    # all URLs (one registered-domain lookup each) and which trigger nothing, so no early stop.
    def url(i: int) -> str:
        query = "&".join(f"a{j}=https://{j}.example{i}.com" for j in range(80))
        return f"https://{'w' * 60}.{'v' * 60}.example{i}.com/?{query}"[:2048]

    urls = tuple(Indicator(IndicatorKind.URL, url(i)) for i in range(2000))
    item = AnalysisInput(InputType.FILE, None, b"", urls)
    t0 = time.monotonic()
    findings = PhishingEngine().analyze(item).findings
    assert time.monotonic() - t0 < 10
    assert len(findings) <= 201
    # And a large adversarial text through extraction: long IDN hosts, ports, login words.
    label = "аb" * 30
    host = ".".join([label] * 3)
    text = " ".join(f"https://{i}{host}.test:8443/login?u=https://x{i}.test/" for i in range(2500))
    t0 = time.monotonic()
    PhishingEngine().analyze(_item(text))
    assert time.monotonic() - t0 < 10


def test_each_rule_has_plain_text_within_limits() -> None:
    for rule_id, rule in RULES.items():
        assert 1 <= len(rule_id) <= FINDING_LIMITS["rule_id"]
        assert 1 <= len(rule.plain) <= MAX_PLAIN_CHARS
        assert rule.explanation
        for text in (rule.plain, rule.explanation):
            assert "safe" not in text.lower(), rule_id


def test_engine_satisfies_contract_and_registers() -> None:
    import tervon.engines
    from tervon.engines.registry import engines_for

    engine = PhishingEngine()
    assert isinstance(engine, Engine)
    assert (engine.name, engine.version) == ("phishing", "0.1.0")
    assert engine.input_types == frozenset(
        {InputType.URL, InputType.EMAIL, InputType.DOCUMENT, InputType.FILE, InputType.PAGE}
    )
    tervon.engines.register_builtin_engines()
    assert "phishing" in [e.name for e in engines_for(InputType.EMAIL)]
    assert "phishing" not in [e.name for e in engines_for(InputType.REPOSITORY)]


def test_engine_imports_no_database_layer() -> None:
    code = (
        "import tervon.engines.phishing, sys; "
        "bad = [m for m in sys.modules if m.split('.')[0] in ('sqlalchemy', 'psycopg') "
        "or m.startswith('tervon.db') or m in ('socket', 'urllib.request', 'http.client')]; "
        "assert not bad, bad"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr


@linux_only
def test_engine_runs_through_run_isolated() -> None:
    result = run_isolated("phishing", _item(POSITIVE["url.userinfo"]), 20, 512_000_000, "strict")
    assert "url.userinfo" in [f.rule_id for f in result.findings]


def test_long_url_input_gets_the_same_rule_hits_as_a_short_one() -> None:
    # Extraction drops tokens over 2048 characters; padding a query must not hide the URL.
    base = "http://paypal.com.login-check.test/verify?x="
    short = set(_rules_of(_item(base + "a" * 100, InputType.URL)))
    assert {"url.brand_in_subdomain", "url.credential_over_http"} <= short
    assert set(_rules_of(_item(base + "a" * 2100, InputType.URL))) == short
    (f, *_) = PhishingEngine().analyze(_item(base + "a" * 2100, InputType.URL)).findings
    assert len(f.evidence) == 2048


def _rules_of(item: AnalysisInput) -> list[str]:
    return [f.rule_id or "" for f in PhishingEngine().analyze(item).findings]


def test_remediation_never_says_safe() -> None:
    from tervon.engines.phishing.rules import REMEDIATION

    assert "safe" not in REMEDIATION.lower()


def test_engine_truncated_text_says_most_serious() -> None:
    assert "200 most serious" in RULES["engine.truncated"].plain
