import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

import tervon.api.routes.auth as auth_routes
from tervon.db.models import RateLimit, User

LOGIN = "/api/v1/auth/login"
REGISTER = "/api/v1/auth/register"
CREDS = {"email": "nobody@example.test", "password": "wrong-password"}
PW = "correct horse battery staple"


@pytest.fixture
def fast_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth_routes, "verify_password", lambda pw, hashed: False)


def register(client: TestClient, n: int, **headers: str) -> int:
    body = {"email": f"u{n}@example.test", "password": PW}
    return client.post(REGISTER, json=body, headers=headers).status_code


def test_31st_login_attempt_in_hour_429(client: TestClient, fast_verify: None) -> None:
    codes = [client.post(LOGIN, json=CREDS).status_code for _ in range(30)]
    assert codes == [401] * 30
    r = client.post(LOGIN, json=CREDS)
    assert r.status_code == 429
    assert 0 < int(r.headers["retry-after"]) <= 3600


def test_register_limit_has_its_own_counter(make_client, fast_verify: None) -> None:  # type: ignore[no-untyped-def]
    client = make_client(register_limit_per_hour=5)
    assert [register(client, n) for n in range(5)] == [201] * 5
    assert register(client, 5) == 429
    assert client.post(LOGIN, json=CREDS).status_code == 401  # login quota untouched


def test_spoofed_forwarded_for_ignored_by_default(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(register_limit_per_hour=2)
    codes = [register(client, n, **{"X-Forwarded-For": f"198.51.100.{n}"}) for n in range(3)]
    assert codes == [201, 201, 429]


def test_forwarded_for_used_behind_trusted_proxy(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(register_limit_per_hour=1, trusted_proxy_count=1)
    # The proxy appends the real peer on the right; the left entry is client-controlled.
    assert register(client, 0, **{"X-Forwarded-For": "6.6.6.6, 198.51.100.1"}) == 201
    assert register(client, 1, **{"X-Forwarded-For": "7.7.7.7, 198.51.100.1"}) == 429
    assert register(client, 2, **{"X-Forwarded-For": "198.51.100.2"}) == 201


def test_concurrent_hashing_never_exceeds_limit(
    make_client, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    active = peak = 0
    lock = threading.Lock()

    def slow_verify(pw: str, hashed: str) -> bool:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return False

    monkeypatch.setattr(auth_routes, "verify_password", slow_verify)
    client = make_client(max_concurrent_hashes=2)
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: client.post(LOGIN, json=CREDS).status_code, range(8)))
    assert codes == [401] * 8
    assert peak == 2


# --- Origin / CSRF check ---


def test_cross_site_origin_on_login_403(client: TestClient) -> None:
    r = client.post(LOGIN, json=CREDS, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_same_origin_passes(client: TestClient) -> None:
    # TestClient sends `Host: testserver`.
    r = client.post(LOGIN, json=CREDS, headers={"Origin": "http://testserver"})
    assert r.status_code == 401


def test_no_origin_headers_passes(client: TestClient) -> None:
    assert client.post(LOGIN, json=CREDS).status_code == 401


def test_sec_fetch_site_cross_site_403(client: TestClient) -> None:
    r = client.post(LOGIN, json=CREDS, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    r = client.post(LOGIN, json=CREDS, headers={"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 401


def test_allowed_origin_passes(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(allowed_origins=["https://app.example.test"])
    r = client.post(LOGIN, json=CREDS, headers={"Origin": "https://app.example.test"})
    assert r.status_code == 401
    r = client.post(LOGIN, json=CREDS, headers={"Origin": "https://other.example.test"})
    assert r.status_code == 403


def test_origin_check_covers_demo_session_and_skips_get(client: TestClient) -> None:
    evil = {"Origin": "https://evil.example"}
    r = client.post("/api/v1/demo/session", json={"token": "t", "nonce": "n"}, headers=evil)
    assert r.status_code == 403
    assert client.get("/api/v1/health", headers=evil).status_code == 200


def test_multiple_forwarded_for_lines_form_one_chain(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(register_limit_per_hour=1, trusted_proxy_count=1)

    def reg(n: int, spoofed: str) -> int:
        body = {"email": f"m{n}@example.test", "password": PW}
        # The client's spoofed line comes first; the proxy appends its own line.
        headers = [("X-Forwarded-For", spoofed), ("X-Forwarded-For", "198.51.100.9")]
        return client.post(REGISTER, json=body, headers=headers).status_code

    assert reg(0, "1.1.1.1") == 201
    assert reg(1, "2.2.2.2") == 429  # same real IP, despite a different spoofed line


def test_multiple_forwarded_for_lines_ignored_by_default(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(register_limit_per_hour=1)
    headers = [("X-Forwarded-For", "1.1.1.1"), ("X-Forwarded-For", "198.51.100.9")]
    body = {"email": "d0@example.test", "password": PW}
    assert client.post(REGISTER, json=body, headers=headers).status_code == 201
    headers = [("X-Forwarded-For", "2.2.2.2"), ("X-Forwarded-For", "198.51.100.10")]
    body = {"email": "d1@example.test", "password": PW}
    assert client.post(REGISTER, json=body, headers=headers).status_code == 429


def test_waiting_for_hash_slot_holds_no_db_connection(
    make_client, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    samples: list[int] = []

    def slow_verify(pw: str, hashed: str) -> bool:
        time.sleep(0.1)
        samples.append(db_engine.pool.checkedout())  # type: ignore[attr-defined]
        return False

    monkeypatch.setattr(auth_routes, "verify_password", slow_verify)
    client = make_client(max_concurrent_hashes=1)
    with ThreadPoolExecutor(4) as pool:
        codes = list(pool.map(lambda _: client.post(LOGIN, json=CREDS).status_code, range(4)))
    assert codes == [401] * 4
    # Neither the hashing request nor the ones queued for the slot hold a connection.
    assert max(samples) == 0


def test_hash_slot_wait_times_out_with_503(make_client, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    def slow_verify(pw: str, hashed: str) -> bool:
        time.sleep(0.5)
        return False

    monkeypatch.setattr(auth_routes, "verify_password", slow_verify)
    client = make_client(max_concurrent_hashes=1, hash_wait_seconds=0.1)
    with ThreadPoolExecutor(2) as pool:
        responses = list(pool.map(lambda _: client.post(LOGIN, json=CREDS), range(2)))
    assert sorted(r.status_code for r in responses) == [401, 503]
    busy = next(r for r in responses if r.status_code == 503)
    assert int(busy.headers["retry-after"]) > 0


def test_hash_slot_released_on_exception(make_client, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    def boom(pw: str, hashed: str) -> bool:
        raise RuntimeError("hasher failed")

    monkeypatch.setattr(auth_routes, "verify_password", boom)
    client = make_client(max_concurrent_hashes=1, hash_wait_seconds=0.1)
    assert client.post(LOGIN, json=CREDS).status_code == 500
    monkeypatch.setattr(auth_routes, "verify_password", lambda pw, hashed: False)
    assert client.post(LOGIN, json=CREDS).status_code == 401


@pytest.mark.parametrize(
    "origin", ["HTTP://TESTSERVER", "http://testserver:80", "http://TestServer/"]
)
def test_same_origin_comparison_is_normalised(client: TestClient, origin: str) -> None:
    assert client.post(LOGIN, json=CREDS, headers={"Origin": origin}).status_code == 401


@pytest.mark.parametrize(
    "origin", ["https://testserver", "http://testserver:8080", "null", "testserver", ""]
)
def test_scheme_port_or_null_origin_mismatch_403(client: TestClient, origin: str) -> None:
    assert client.post(LOGIN, json=CREDS, headers={"Origin": origin}).status_code == 403


def test_allowed_origins_are_normalised(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(allowed_origins=["HTTPS://App.Example.test/"])
    for ok in ("https://app.example.test", "https://APP.example.test:443"):
        assert client.post(LOGIN, json=CREDS, headers={"Origin": ok}).status_code == 401
    for bad in ("http://app.example.test", "https://app.example.test:8443"):
        assert client.post(LOGIN, json=CREDS, headers={"Origin": bad}).status_code == 403


def test_listed_extension_origin_passes_and_other_extension_ids_are_refused(make_client) -> None:  # type: ignore[no-untyped-def]
    ext = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    client = make_client(allowed_origins=[ext])
    assert client.post(LOGIN, json=CREDS, headers={"Origin": ext}).status_code == 401
    other = "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba"
    assert client.post(LOGIN, json=CREDS, headers={"Origin": other}).status_code == 403
    # Not listed at all: refused, as before.
    plain = make_client(allowed_origins=[])
    assert plain.post(LOGIN, json=CREDS, headers={"Origin": ext}).status_code == 403


def test_account_deleted_during_hash_gives_plain_401(
    client: TestClient, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import delete
    from sqlalchemy.orm import Session

    from tervon.db.models import User

    assert register(client, 0) == 201
    client.cookies.clear()

    def verify_then_delete(pw: str, hashed: str) -> bool:
        with Session(db_engine) as s:
            s.execute(delete(User))
            s.commit()
        return True

    monkeypatch.setattr(auth_routes, "verify_password", verify_then_delete)
    r = client.post(LOGIN, json={"email": "u0@example.test", "password": PW})
    assert r.status_code == 401
    assert r.json() == {"detail": "Invalid email or password"}


def test_start_session_honours_zero_ttl() -> None:
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace
    from typing import Any
    from uuid import uuid4

    from fastapi import Response

    from tervon.core.config import Settings

    added: list[Any] = []
    request: Any = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=Settings())))
    db: Any = SimpleNamespace(add=added.append)
    user: Any = SimpleNamespace(id=uuid4())
    response = Response()
    before = datetime.now(UTC)
    expires = auth_routes.start_session(db, request, response, user, ttl_seconds=0)
    assert expires - before < timedelta(seconds=5)
    assert "Max-Age=0" in response.headers["set-cookie"]


def test_two_forwarded_visitors_counted_separately_behind_one_proxy(make_client) -> None:  # type: ignore[no-untyped-def]
    a, b = {"X-Forwarded-For": "198.51.100.1"}, {"X-Forwarded-For": "198.51.100.2"}
    behind_proxy = make_client(register_limit_per_hour=1, trusted_proxy_count=1)
    assert [register(behind_proxy, 0, **a), register(behind_proxy, 1, **b)] == [201, 201]
    direct = make_client(register_limit_per_hour=1, trusted_proxy_count=0)
    assert [register(direct, 2, **a), register(direct, 3, **b)] == [201, 429]


def test_registration_disabled_returns_404_fixed_body(make_client, db: Session) -> None:  # type: ignore[no-untyped-def]
    client = make_client(registration_enabled=False)
    for body in ({"email": "new@example.test", "password": PW}, {"bad": "input"}):
        r = client.post(REGISTER, json=body)
        assert r.status_code == 404
        assert r.json() == {"detail": "Not Found"}  # same as any unknown path
    assert db.scalar(select(func.count()).select_from(User)) == 0
    assert db.scalar(select(func.count()).select_from(RateLimit)) == 0
