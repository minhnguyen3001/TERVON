from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import Engine, event, func, select, update
from sqlalchemy.orm import Session

from tervon.core.security import hash_password
from tervon.db.models import ApiKey, AuditLog, AuthSession, User

PW = "correct horse battery staple"
COOKIE = "tervon_session"
BAD_LOGIN = {"detail": "Invalid email or password"}


def register(client: TestClient, email: str = "owner@example.test") -> Response:
    r: Response = client.post("/api/v1/auth/register", json={"email": email, "password": PW})
    return r


def add_user(db: Session, org_id: object, email: str, role: str) -> None:
    db.add(User(org_id=org_id, email=email, password_hash=hash_password(PW), role=role))
    db.commit()


def test_register_login_me_roundtrip(client: TestClient) -> None:
    r = register(client)
    assert r.status_code == 201
    me = r.json()
    assert me["email"] == "owner@example.test"
    assert me["role"] == "owner"
    assert me["is_anonymous"] is False
    assert set(me) == {"user_id", "org_id", "role", "is_anonymous", "email"}

    client.cookies.clear()
    assert client.get("/api/v1/auth/me").status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": PW})
    assert r.status_code == 200
    assert client.get("/api/v1/auth/me").json() == me


def test_wrong_password_401_same_message_as_unknown_email(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    register(client)
    client.cookies.clear()
    import tervon.api.routes.auth as auth_routes

    calls: list[str] = []
    real_verify = auth_routes.verify_password  # type: ignore[attr-defined]

    def spy(pw: str, hashed: str) -> bool:
        calls.append(hashed)
        return real_verify(pw, hashed)

    monkeypatch.setattr(auth_routes, "verify_password", spy)
    login = "/api/v1/auth/login"
    wrong = client.post(login, json={"email": "owner@example.test", "password": "x"})
    unknown = client.post(login, json={"email": "nobody@example.test", "password": PW})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == BAD_LOGIN
    # Unknown email still pays for one Argon2 verification (timing parity).
    assert len(calls) == 2
    assert all(h.startswith("$argon2id$") for h in calls)
    assert COOKIE not in wrong.cookies and COOKIE not in unknown.cookies


def test_password_stored_as_argon2id(client: TestClient, db: Session) -> None:
    register(client)
    stored = db.scalar(select(User.password_hash))
    assert stored is not None and stored.startswith("$argon2id$")
    assert PW not in stored


def test_viewer_cannot_create_api_key_403(client: TestClient, db: Session) -> None:
    org_id = register(client).json()["org_id"]
    add_user(db, org_id, "viewer@example.test", "viewer")
    client.cookies.clear()
    client.post("/api/v1/auth/login", json={"email": "viewer@example.test", "password": PW})
    assert client.post("/api/v1/api-keys").status_code == 403
    assert db.scalar(select(func.count()).select_from(ApiKey)) == 0


def test_api_key_authenticates_and_revoked_key_401(client: TestClient, db: Session) -> None:
    me = register(client).json()
    r = client.post("/api/v1/api-keys")
    assert r.status_code == 201
    body = r.json()
    raw = body["key"]
    assert raw.startswith(f"tvn_{body['prefix']}_")
    stored = db.scalar(select(ApiKey.key_hash))
    assert stored is not None and raw not in stored

    client.cookies.clear()
    bearer = {"Authorization": f"Bearer {raw}"}
    assert client.get("/api/v1/auth/me", headers=bearer).json() == me
    bad = {"Authorization": "Bearer nope"}
    assert client.get("/api/v1/auth/me", headers=bad).status_code == 401

    assert client.delete(f"/api/v1/api-keys/{body['id']}", headers=bearer).status_code == 204
    assert client.get("/api/v1/auth/me", headers=bearer).status_code == 401


def test_login_and_key_creation_write_audit_rows(client: TestClient, db: Session) -> None:
    register(client)
    client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": PW})
    key_id = client.post("/api/v1/api-keys").json()["id"]
    client.delete(f"/api/v1/api-keys/{key_id}")
    rows = db.execute(select(AuditLog.action, AuditLog.target).order_by(AuditLog.at)).all()
    actions = [a for a, _ in rows]
    assert actions == ["auth.register", "auth.login", "api_key.create", "api_key.revoke"]
    assert (("api_key.create", f"api_key:{key_id}")) in rows
    assert all(PW not in t for _, t in rows)


def test_session_cookie_flags(make_client) -> None:  # type: ignore[no-untyped-def]
    header = register(make_client()).headers["set-cookie"]
    flags = [f.strip().lower() for f in header.split(";")]
    assert flags[0].startswith(f"{COOKIE}=")
    assert {"httponly", "samesite=lax", "path=/", "max-age=86400"} <= set(flags)
    assert "secure" not in flags

    header = register(
        make_client(cookie_secure=True, server_secret="s" * 32), "b@example.test"
    ).headers["set-cookie"]
    assert "secure" in [f.strip().lower() for f in header.split(";")]


def test_session_token_stored_only_as_hash(client: TestClient, db: Session) -> None:
    raw = register(client).cookies[COOKIE]
    stored = db.scalar(select(AuthSession.token_hash))
    assert stored is not None and len(stored) == 64 and raw not in stored


def test_expired_session_401(client: TestClient, db: Session) -> None:
    register(client)
    db.execute(update(AuthSession).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    db.commit()
    assert client.get("/api/v1/auth/me").status_code == 401


def test_logout_invalidates_session_row(client: TestClient, db: Session) -> None:
    raw = register(client).cookies[COOKIE]
    assert client.post("/api/v1/auth/logout").status_code == 204
    assert db.scalar(select(func.count()).select_from(AuthSession)) == 0
    client.cookies.set(COOKIE, raw)  # replaying the old cookie must not work
    assert client.get("/api/v1/auth/me").status_code == 401


def test_cross_org_key_revoke_404(make_client) -> None:  # type: ignore[no-untyped-def]
    alice, bob = make_client(), make_client()
    register(alice, "alice@example.test")
    register(bob, "bob@example.test")
    body = alice.post("/api/v1/api-keys").json()
    assert bob.delete(f"/api/v1/api-keys/{body['id']}").status_code == 404
    bearer = {"Authorization": f"Bearer {body['key']}"}
    assert alice.get("/api/v1/auth/me", headers=bearer).status_code == 200


def test_email_is_case_insensitive(client: TestClient) -> None:
    assert register(client, "  Foo@Example.test ").json()["email"] == "foo@example.test"
    assert register(client, "foo@example.test").status_code == 409
    client.cookies.clear()
    r = client.post("/api/v1/auth/login", json={"email": "FOO@example.TEST", "password": PW})
    assert r.status_code == 200


def test_duplicate_register_409_without_insert(client: TestClient, db_engine: Engine) -> None:
    # A unique-index violation makes Postgres log the email in its DETAIL line: never try it.
    assert register(client).status_code == 201
    client.cookies.clear()
    statements: list[str] = []

    def record(*args: Any) -> None:
        statements.append(args[2])

    event.listen(db_engine, "before_cursor_execute", record)
    try:
        r = register(client)
    finally:
        event.remove(db_engine, "before_cursor_execute", record)
    assert r.status_code == 409 and r.json() == {"detail": "Email already registered"}
    assert any("FROM user_account" in s for s in statements)
    inserts = ("INSERT INTO user_account", "INSERT INTO organization")
    assert not any(s.startswith(inserts) for s in statements)


@pytest.mark.parametrize("password", ["x" * 11, "x" * 129])
def test_password_length_bounds_422(client: TestClient, password: str) -> None:
    r = client.post("/api/v1/auth/register", json={"email": "a@example.test", "password": password})
    assert r.status_code == 422


def test_invalid_email_422(client: TestClient) -> None:
    r = client.post("/api/v1/auth/register", json={"email": "not-an-email", "password": PW})
    assert r.status_code == 422


def test_no_secret_in_any_response_body(client: TestClient, db: Session) -> None:
    responses = [register(client)]
    raw_cookie = responses[0].cookies[COOKIE]
    responses.append(
        client.post("/api/v1/auth/login", json={"email": "owner@example.test", "password": PW})
    )
    responses.append(client.get("/api/v1/auth/me"))
    key = client.post("/api/v1/api-keys").json()
    responses.append(client.delete(f"/api/v1/api-keys/{key['id']}"))
    responses.append(client.post("/api/v1/auth/logout"))
    secrets = [PW, raw_cookie, key["key"], "$argon2", *db.scalars(select(AuthSession.token_hash))]
    secrets += list(db.scalars(select(ApiKey.key_hash)))
    for r in responses:
        assert not any(s in r.text for s in secrets), r.request.url
