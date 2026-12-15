import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from tervon.db.base import Base
from tervon.db.models import AuthSession, Organization, User

COOKIE = "tervon_session"
FAST = {"pow_difficulty_bits": 8}
Solver = Callable[[str, int], str]


def start_demo(client: TestClient, solve: Solver, **headers: str) -> Response:
    ch = client.get("/api/v1/demo/challenge").json()
    nonce = solve(ch["token"], ch["difficulty_bits"])
    return client.post(
        "/api/v1/demo/session", json={"token": ch["token"], "nonce": nonce}, headers=headers
    )


def test_challenge_uses_configured_difficulty(make_client) -> None:  # type: ignore[no-untyped-def]
    ch = make_client(pow_difficulty_bits=10).get("/api/v1/demo/challenge").json()
    assert ch["difficulty_bits"] == 10 and isinstance(ch["token"], str)


def test_demo_session_created_with_one_hour_ttl(
    make_client, db: Session, solve_pow: Solver
) -> None:  # type: ignore[no-untyped-def]
    client = make_client(**FAST)
    before = datetime.now(UTC)
    r = start_demo(client, solve_pow)
    assert r.status_code == 201
    me = r.json()
    assert me["is_anonymous"] is True and me["role"] == "analyst" and me["email"] is None
    assert client.get("/api/v1/auth/me").json() == me

    org = db.get(Organization, me["org_id"])
    assert org is not None and org.kind == "demo" and org.expires_at is not None
    expected = before + timedelta(seconds=3600)
    assert expected <= org.expires_at <= expected + timedelta(seconds=30)
    assert db.scalar(select(AuthSession.expires_at)) == org.expires_at
    flags = [f.strip().lower() for f in r.headers["set-cookie"].split(";")]
    assert flags[0].startswith(f"{COOKIE}=")
    assert {"httponly", "samesite=lax", "path=/", "max-age=3600"} <= set(flags)


def test_expired_demo_session_returns_401(make_client, db: Session, solve_pow: Solver) -> None:  # type: ignore[no-untyped-def]
    client = make_client(**FAST)
    start_demo(client, solve_pow)
    assert client.get("/api/v1/auth/me").status_code == 200
    # The org expires; its session row still looks valid and purge has not run.
    past = datetime.now(UTC) - timedelta(seconds=1)
    db.execute(update(Organization).values(expires_at=past))
    db.execute(update(AuthSession).values(expires_at=past + timedelta(days=1)))
    db.commit()
    assert client.get("/api/v1/auth/me").status_code == 401


def test_demo_session_bad_pow_400(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(pow_difficulty_bits=20)
    ch = client.get("/api/v1/demo/challenge").json()
    r = client.post("/api/v1/demo/session", json={"token": ch["token"], "nonce": "0"})
    assert r.status_code == 400
    assert COOKIE not in r.cookies


def test_demo_challenge_replay_rejected(make_client, db: Session, solve_pow: Solver) -> None:  # type: ignore[no-untyped-def]
    client = make_client(**FAST)
    ch = client.get("/api/v1/demo/challenge").json()
    body = {"token": ch["token"], "nonce": solve_pow(ch["token"], 8)}
    assert client.post("/api/v1/demo/session", json=body).status_code == 201
    client.cookies.clear()
    assert client.post("/api/v1/demo/session", json=body).status_code == 400
    assert len(list(db.scalars(select(User)))) == 1


def test_demo_session_rate_limited_per_ip(make_client, solve_pow: Solver) -> None:  # type: ignore[no-untyped-def]
    client = make_client(demo_session_limit_per_hour=2, **FAST)
    assert [start_demo(client, solve_pow).status_code for _ in range(2)] == [201, 201]
    r = start_demo(client, solve_pow)
    assert r.status_code == 429
    assert 0 < int(r.headers["retry-after"]) <= 3600


def test_raw_ip_never_stored(
    make_client, db: Session, solve_pow: Solver, caplog: pytest.LogCaptureFixture
) -> None:  # type: ignore[no-untyped-def]
    ip = "203.0.113.77"
    client = make_client(trusted_proxy_count=1, **FAST)
    caplog.set_level(logging.DEBUG)
    assert start_demo(client, solve_pow, **{"X-Forwarded-For": ip}).status_code == 201
    login = {"email": "x@example.test", "password": "wrong-password"}
    client.post("/api/v1/auth/login", json=login, headers={"X-Forwarded-For": ip})
    client.post("/api/v1/auth/register", json=login, headers={"X-Forwarded-For": ip})
    for table in Base.metadata.sorted_tables:
        rows = db.execute(text(f"SELECT CAST(t AS text) FROM {table.name} t")).scalars()
        assert not any(ip in row for row in rows), table.name
    assert ip not in caplog.text


def test_non_ascii_token_rejected_cleanly(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    for body in ({"token": "v1.a.b.c.é", "nonce": "0"}, {"token": "v1.1.8.x.y", "nonce": "é"}):
        r = client.post("/api/v1/demo/session", json=body)
        assert r.status_code == 400
    assert "TypeError" not in caplog.text and "unhandled" not in caplog.text
