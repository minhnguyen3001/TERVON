import json
from typing import Any

import pytest

from tervon.engines.base import AnalysisInput
from tervon.engines.phishing import PhishingEngine
from tervon.engines.phishing.rules import RULES
from tervon.intake.indicators import extract_indicators
from tervon.intake.types import InputType

PAGE_URL = "https://shop.example.com/checkout"


def _form(**overrides: Any) -> dict[str, Any]:
    form = {
        "method": "post",
        "action_same_registered_domain": True,
        "action_scheme": "https",
        "has_password_field": False,
        "field_types": ["text"],
    }
    return {**form, **overrides}


def _features(**overrides: Any) -> dict[str, Any]:
    base = {"forms": [], "link_count": 0, "external_link_count": 0, "has_hidden_frame": False}
    return {**base, **overrides}


def _rules(features: dict[str, Any], url: str = PAGE_URL) -> list[str]:
    data = json.dumps({"features": features, "url": url}, sort_keys=True).encode()
    found = extract_indicators(InputType.PAGE, None, data)
    result = PhishingEngine().analyze(AnalysisInput(InputType.PAGE, None, data, tuple(found)))
    for f in result.findings:
        assert f.confidence is None and "safe" not in (f.plain or "").lower()
    return [f.rule_id or "" for f in result.findings]


def test_page_rules_fire_and_ignore_benign() -> None:
    benign = _features(
        forms=[_form(has_password_field=True, field_types=["email", "password"])],
        link_count=40,
        external_link_count=5,
    )
    assert _rules(benign) == []
    bad = _features(
        forms=[_form(has_password_field=True, action_same_registered_domain=False)],
        link_count=10,
        external_link_count=9,
        has_hidden_frame=True,
    )
    assert set(_rules(bad)) == {
        "page.password_form_cross_domain",
        "page.hidden_frame",
        "page.mostly_external_links",
    }


def test_page_rules_are_in_the_table() -> None:
    for rule, severity in [
        ("page.password_form_cross_domain", "HIGH"),
        ("page.password_form_http", "HIGH"),
        ("page.hidden_frame", "MEDIUM"),
        ("page.mostly_external_links", "LOW"),
    ]:
        assert RULES[rule].severity == severity


def test_password_form_cross_domain() -> None:
    cross = _form(has_password_field=True, action_same_registered_domain=False)
    assert _rules(_features(forms=[cross])) == ["page.password_form_cross_domain"]
    # No password field: a search form posting elsewhere is normal.
    other = _form(action_same_registered_domain=False)
    assert _rules(_features(forms=[other])) == []


def test_password_form_http() -> None:
    plain = _form(has_password_field=True, action_scheme="http")
    assert _rules(_features(forms=[plain])) == ["page.password_form_http"]
    assert _rules(_features(forms=[_form(action_scheme="http")])) == []
    assert _rules(_features(forms=[_form(has_password_field=True, action_scheme="other")])) == []


def test_hidden_frame() -> None:
    assert _rules(_features(has_hidden_frame=True)) == ["page.hidden_frame"]
    assert _rules(_features(has_hidden_frame=False)) == []


@pytest.mark.parametrize(
    ("links", "external", "fires"),
    [(10, 8, True), (10, 10, True), (100, 80, True), (10, 7, False), (9, 9, False), (0, 0, False)],
)
def test_mostly_external_links_boundary(links: int, external: int, fires: bool) -> None:
    feats = _features(link_count=links, external_link_count=external)
    assert _rules(feats) == (["page.mostly_external_links"] if fires else [])


def test_page_evidence_is_never_free_text() -> None:
    cross = _form(has_password_field=True, action_same_registered_domain=False)
    data = json.dumps({"features": _features(forms=[cross, cross]), "url": PAGE_URL}).encode()
    result = PhishingEngine().analyze(AnalysisInput(InputType.PAGE, None, data, ()))
    evidence = [f.evidence for f in result.findings]
    assert len(evidence) == 2 and all(e.startswith("shop.example.com: form ") for e in evidence)


def test_url_rules_run_on_the_page_url() -> None:
    assert _rules(_features(), "http://192.0.2.7/login") == [
        "url.ip_host",
        "url.credential_over_http",
    ]
    assert "url.script_scheme" in _rules(_features(), "javascript:alert(1)")


def test_malformed_page_payload_yields_nothing() -> None:
    for data in (b"", b"{", b"[]", b'{"url": 5, "features": []}'):
        result = PhishingEngine().analyze(AnalysisInput(InputType.PAGE, None, data, ()))
        assert result.findings == ()
