import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

import tervon.api.routes.auth as auth_routes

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
