import json
import logging
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from tervon.db.models import Analysis, AnalysisEvent, AnalysisPayload
from tervon.verdict import NO_RULE_MATCHED
from tervon.workers.queue import claim_next
from tervon.workers.runner import process, run_direct

URL = "/api/v1/analyses"
ClientFactory = Callable[..., TestClient]

PAGE_URL = "https://shop.example.com/checkout"
BAD = {"detail": "Invalid page features"}
SECRET = "TOP-SECRET-PAGE-91c2"


def _form(**overrides: Any) -> dict[str, Any]:
    form = {
        "method": "post",
        "action_same_registered_domain": True,
        "action_scheme": "https",
        "has_password_field": True,
        "field_types": ["email", "password"],
    }
    return {**form, **overrides}


def _features(**overrides: Any) -> dict[str, Any]:
    base = {
        "forms": [_form()],
        "link_count": 12,
        "external_link_count": 3,
        "has_hidden_frame": False,
    }
    return {**base, **overrides}


def register(client: TestClient) -> None:
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "owner@example.test", "password": "correct horse battery staple"},
    )
    assert r.status_code == 201


def run_worker(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        while (job := claim_next(session)) is not None:
            process(session, job.id, run_direct)


@pytest.fixture
def owner(client: TestClient) -> TestClient:
    register(client)
    return client


def _count(db: Session, model: type[Any]) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def _nothing_stored(db: Session) -> None:
    assert (_count(db, Analysis), _count(db, AnalysisPayload), _count(db, AnalysisEvent)) == (
        0,
        0,
        0,
    )


def test_page_input_stored_canonical(owner: TestClient, db: Session) -> None:
    feats = _features()
    r = owner.post(URL, json={"page_features": feats, "url": f"  {PAGE_URL} "})
    assert r.status_code == 202
    analysis = db.scalars(select(Analysis)).one()
    assert analysis.input_type == "page" and analysis.filename is None
    payload = db.get(AnalysisPayload, analysis.id)
    assert payload is not None
    expected = json.dumps(
        {"features": feats, "url": PAGE_URL}, sort_keys=True, separators=(",", ":")
    )
    assert payload.data == expected.encode()


def test_page_extra_field_rejected_400_nothing_stored(owner: TestClient, db: Session) -> None:
    cases = [
        _features(title=SECRET),
        _features(forms=[_form(action=f"https://{SECRET}.example")]),
        {k: v for k, v in _features().items() if k != "has_hidden_frame"},
    ]
    for feats in cases:
        r = owner.post(URL, json={"url": PAGE_URL, "page_features": feats})
        assert (r.status_code, r.json()) == (400, BAD)
        assert SECRET.encode() not in r.content
    _nothing_stored(db)


def test_page_features_oversize_rejected(
    owner: TestClient, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tervon.api.routes.analyses as analyses_mod

    assert analyses_mod._MAX_PAGE_FEATURES == 32 * 1024
    padded = _features(forms=[_form(field_types=["text"] * 5000)])
    assert len(json.dumps(padded, separators=(",", ":"))) > 32 * 1024
    r = owner.post(URL, json={"url": PAGE_URL, "page_features": padded})
    assert (r.status_code, r.json()) == (400, BAD)
    # The size cap on its own: a schema-valid payload just over a lowered cap is refused.
    valid = _features()
    monkeypatch.setattr(
        analyses_mod, "_MAX_PAGE_FEATURES", len(json.dumps(valid, separators=(",", ":"))) - 1
    )
    r = owner.post(URL, json={"url": PAGE_URL, "page_features": valid})
    assert (r.status_code, r.json()) == (400, BAD)
    monkeypatch.undo()
    too_many = [
        _features(forms=[_form()] * 21),
        _features(forms=[_form(field_types=["text"] * 21)]),
    ]
    for feats in too_many:
        r = owner.post(URL, json={"url": PAGE_URL, "page_features": feats})
        assert (r.status_code, r.json()) == (400, BAD)
    _nothing_stored(db)


def test_page_feature_field_type_not_in_allowlist_rejected(
    owner: TestClient, db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    cases = [
        _features(forms=[_form(field_types=["text", SECRET])]),
        _features(forms=[_form(method="put")]),
        _features(forms=[_form(action_scheme="ftp")]),
        _features(forms=[_form(has_password_field="true")]),
        _features(link_count=-1),
        _features(link_count=1_000_001, external_link_count=0),
        _features(link_count="12"),
        _features(link_count=5, external_link_count=6),
        _features(has_hidden_frame=1),
        [],
        None,
    ]
    for feats in cases:
        r = owner.post(URL, json={"url": PAGE_URL, "page_features": feats})
        assert (r.status_code, r.json()) == (400, BAD), feats
        assert SECRET.encode() not in r.content
    assert SECRET not in caplog.text
    _nothing_stored(db)


def test_page_without_url_or_with_text_rejected(owner: TestClient, db: Session) -> None:
    cases = [
        {"page_features": _features()},
        {"page_features": _features(), "url": "   "},
        {"page_features": _features(), "url": PAGE_URL, "text": "x"},
        {"page_features": _features(), "url": "https://a.example/" + "a" * 2048},
        {"page_features": _features(), "url": 5},
    ]
    for body in cases:
        assert owner.post(URL, json=body).status_code == 400
    _nothing_stored(db)


def test_page_non_http_url_handled_like_url_input(owner: TestClient, db_engine: Engine) -> None:
    # The URL input path accepts any non-empty string as text and never fetches it; so does this.
    r = owner.post(URL, json={"url": "javascript:alert(1)", "page_features": _features()})
    assert r.status_code == 202
    run_worker(db_engine)
    body = owner.get(f"{URL}/{r.json()['id']}").json()
    assert body["status"] == "succeeded"
    assert "url.script_scheme" in {f["rule_id"] for f in body["findings"]}


def test_page_input_shows_in_dashboard_type_label(
    owner: TestClient, db: Session, db_engine: Engine
) -> None:
    analysis_id = owner.post(URL, json={"url": PAGE_URL, "page_features": _features()}).json()["id"]
    run_worker(db_engine)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["input_type"] == "page" and body["status"] == "succeeded"
    assert body["verdict"] == "no_rule_matched" and body["verdict_summary"] == NO_RULE_MATCHED
    assert body["did_not_check"]
    assert owner.get(URL).json()["items"][0]["input_type"] == "page"
    assert db.get(AnalysisPayload, analysis_id) is None  # deleted after analysis


def test_page_rules_reach_the_result(owner: TestClient, db_engine: Engine) -> None:
    feats = _features(forms=[_form(action_same_registered_domain=False)])
    analysis_id = owner.post(URL, json={"url": PAGE_URL, "page_features": feats}).json()["id"]
    run_worker(db_engine)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "dangerous"
    assert [f["rule_id"] for f in body["findings"] if f["engine"] == "phishing"] == [
        "page.password_form_cross_domain"
    ]


def test_page_body_size_cap_before_parsing(make_client: ClientFactory, db: Session) -> None:
    client = make_client(max_upload_bytes=1000)
    register(client)
    big = _features(forms=[_form(field_types=["text"] * 4000)])  # over cap + multipart slack
    assert client.post(URL, json={"url": PAGE_URL, "page_features": big}).status_code == 413
    _nothing_stored(db)


def test_page_cross_site_origin_rejected(owner: TestClient, db: Session) -> None:
    r = owner.post(
        URL,
        json={"url": PAGE_URL, "page_features": _features()},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    _nothing_stored(db)


def test_page_counts_against_rate_limit(owner: TestClient) -> None:
    body = {"url": PAGE_URL, "page_features": _features()}
    assert [owner.post(URL, json=body).status_code for _ in range(20)] == [202] * 20
    assert owner.post(URL, json=body).status_code == 429
