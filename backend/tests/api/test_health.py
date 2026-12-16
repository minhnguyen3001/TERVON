from fastapi.testclient import TestClient

from tervon.api.app import create_app
from tervon.core.config import Settings


def test_health_ok() -> None:
    settings = Settings(_env_file=None, isolation_mode="strict")  # type: ignore[call-arg]
    r = TestClient(create_app(settings)).get("/api/v1/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "service": "TERVON", "isolation": "strict"}


def test_app_title() -> None:
    assert create_app().title == "TERVON API"


def test_security_headers_present() -> None:
    r = TestClient(create_app()).get("/api/v1/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_security_headers_on_404() -> None:
    r = TestClient(create_app()).get("/nope")
    assert r.status_code == 404
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_unhandled_error_is_generic_and_headers_kept(caplog) -> None:  # type: ignore[no-untyped-def]
    app = create_app()

    @app.post("/boom")
    def boom() -> None:
        raise RuntimeError("secret-payload-xyz")

    client = TestClient(app, raise_server_exceptions=False)
    r = client.post("/boom?token=abc", content=b"secret-payload-xyz")
    assert r.status_code == 500
    assert r.json() == {"detail": "Internal Server Error"}
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "secret-payload-xyz" not in caplog.text
    assert "abc" not in caplog.text
    assert "RuntimeError" in caplog.text
    assert "/boom" in caplog.text


def test_health_reports_isolation_mode() -> None:
    r = TestClient(create_app(Settings(_env_file=None, isolation_mode="none"))).get(  # type: ignore[call-arg]
        "/api/v1/health"
    )
    assert r.json()["isolation"] == "none"


def test_referrer_policy_header_present() -> None:
    for path in ("/api/v1/health", "/nope"):
        assert TestClient(create_app()).get(path).headers["Referrer-Policy"] == "no-referrer"
