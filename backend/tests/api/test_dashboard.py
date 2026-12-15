from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tervon.core.security import hash_password
from tervon.db.models import Analysis, Finding, Indicator, Organization, User
from tervon.limits import SEVERITIES

URL = "/api/v1/dashboard/summary"
PW = "correct horse battery staple"
T0 = datetime(2026, 12, 1, tzinfo=UTC)


def register(client: TestClient, email: str = "owner@example.test") -> UUID:
    r = client.post("/api/v1/auth/register", json={"email": email, "password": PW})
    assert r.status_code == 201
    return UUID(r.json()["org_id"])


def add_analysis(
    db: Session,
    org_id: UUID,
    minutes: int,
    findings: tuple[str, ...] = (),
    indicators: int = 0,
    **over: Any,
) -> Analysis:
    a = Analysis(
        org_id=org_id,
        input_type=over.pop("input_type", "text"),
        created_at=T0 + timedelta(minutes=minutes),
        **over,
    )
    db.add(a)
    db.flush()
    for severity in findings:
        db.add(
            Finding(
                org_id=org_id,
                analysis_id=a.id,
                category="c",
                severity=severity,
                evidence="e",
                explanation="x",
                remediation="r",
                engine="indicator_inventory",
                engine_version="0.1.0",
            )
        )
    for n in range(indicators):
        db.add(Indicator(org_id=org_id, analysis_id=a.id, kind="domain", value=f"{n}.test"))
    db.commit()
    return a


def test_summary_counts_match_rows(client: TestClient, db: Session) -> None:
    org_id = register(client)
    a1 = add_analysis(
        db, org_id, 1, ("INFO", "HIGH", "HIGH"), 3, filename="mail.eml", status="succeeded"
    )
    a2 = add_analysis(db, org_id, 2, ("CRITICAL",), 2, input_type="file", status="failed")
    a3 = add_analysis(db, org_id, 3)
    r = client.get(URL)
    assert r.status_code == 200
    body = r.json()
    assert body["analyses_total"] == 3
    assert body["findings_by_severity"] == {
        "INFO": 1,
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 2,
        "CRITICAL": 1,
    }
    assert body["indicators_total"] == 5
    recent = body["recent_analyses"]
    assert [x["id"] for x in recent] == [str(a3.id), str(a2.id), str(a1.id)]
    assert [x["findings_count"] for x in recent] == [0, 1, 3]
    assert recent[2]["filename"] == "mail.eml"
    assert recent[2]["status"] == "succeeded"
    assert recent[1] == {
        "id": str(a2.id),
        "status": "failed",
        "input_type": "file",
        "filename": None,
        "created_at": recent[1]["created_at"],
        "findings_count": 1,
    }
    assert datetime.fromisoformat(recent[1]["created_at"]) == T0 + timedelta(minutes=2)


def test_summary_scoped_to_org(make_client: Any, db: Session) -> None:
    alice, bob = make_client(), make_client()
    a_org, b_org = register(alice, "a@example.test"), register(bob, "b@example.test")
    a = add_analysis(db, a_org, 1, ("LOW", "LOW"), 4)
    b = add_analysis(db, b_org, 2, ("MEDIUM",), 1)
    add_analysis(db, b_org, 3)
    a_body, b_body = alice.get(URL).json(), bob.get(URL).json()
    assert a_body["analyses_total"] == 1
    assert a_body["findings_by_severity"]["LOW"] == 2
    assert a_body["findings_by_severity"]["MEDIUM"] == 0
    assert a_body["indicators_total"] == 4
    assert [x["id"] for x in a_body["recent_analyses"]] == [str(a.id)]
    assert b_body["analyses_total"] == 2
    assert b_body["findings_by_severity"]["LOW"] == 0
    assert b_body["findings_by_severity"]["MEDIUM"] == 1
    assert b_body["indicators_total"] == 1
    assert str(b.id) in [x["id"] for x in b_body["recent_analyses"]]
    assert str(a.id) not in [x["id"] for x in b_body["recent_analyses"]]


def test_summary_empty_org_all_zero(client: TestClient, db: Session) -> None:
    register(client)
    other = Organization()
    db.add(other)
    db.flush()
    add_analysis(db, other.id, 1, ("HIGH",), 2)  # another org's rows must not leak in
    assert client.get(URL).json() == {
        "analyses_total": 0,
        "findings_by_severity": dict.fromkeys(SEVERITIES, 0),
        "recent_analyses": [],
        "indicators_total": 0,
    }
    assert list(client.get(URL).json()["findings_by_severity"]) == list(SEVERITIES)


def test_summary_requires_authentication(client: TestClient) -> None:
    r = client.get(URL)
    assert r.status_code == 401


def test_summary_viewer_may_read(client: TestClient, db: Session) -> None:
    org_id = register(client)
    add_analysis(db, org_id, 1, ("INFO",))
    db.add(
        User(org_id=org_id, email="v@example.test", password_hash=hash_password(PW), role="viewer")
    )
    db.commit()
    client.cookies.clear()
    client.post("/api/v1/auth/login", json={"email": "v@example.test", "password": PW})
    r = client.get(URL)
    assert r.status_code == 200
    assert r.json()["analyses_total"] == 1


def test_summary_recent_capped_at_ten_newest_first(client: TestClient, db: Session) -> None:
    org_id = register(client)
    ids = [str(add_analysis(db, org_id, n).id) for n in range(12)]
    body = client.get(URL).json()
    assert body["analyses_total"] == 12
    assert [x["id"] for x in body["recent_analyses"]] == ids[::-1][:10]
