import asyncio
import io
import json
import logging
import re
import socket
import tempfile
import threading
import zipfile
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import anyio.to_thread
import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import Session
from starlette.requests import ClientDisconnect

from tervon.core.security import hash_password
from tervon.db.models import (
    Analysis,
    AnalysisEvent,
    AnalysisPayload,
    AuthSession,
    Finding,
    Indicator,
    Organization,
    User,
)
from tervon.verdict import NOTHING_ANALYSED
from tervon.workers.queue import claim_next
from tervon.workers.runner import process, run_direct

URL = "/api/v1/analyses"
PW = "correct horse battery staple"
SECRET = b"TOP-SECRET-UPLOAD-7f3a"
Solver = Callable[[str, int], str]
ClientFactory = Callable[..., TestClient]


def register(client: TestClient, email: str = "owner@example.test") -> dict[str, Any]:
    r = client.post("/api/v1/auth/register", json={"email": email, "password": PW})
    assert r.status_code == 201
    body: dict[str, Any] = r.json()
    return body


def upload(client: TestClient, data: bytes, filename: str = "sample.bin") -> Response:
    r: Response = client.post(URL, files={"file": (filename, data, "application/octet-stream")})
    return r


def run_worker(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        while (job := claim_next(session)) is not None:
            process(session, job.id, run_direct)


def make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def count(db: Session, model: type[Any]) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def sse_events(text: str) -> list[dict[str, Any]]:
    """Parse an SSE body into frames: {"id", "event", "data"} (comments dropped)."""
    frames = []
    for block in text.split("\n\n"):
        frame: dict[str, Any] = {}
        for line in block.splitlines():
            if line.startswith(":") or not line:
                continue
            key, _, value = line.partition(": ")
            frame[key] = json.loads(value) if key == "data" else value
        if frame:
            frames.append(frame)
    return frames


@pytest.fixture
def owner(client: TestClient) -> TestClient:
    register(client)
    return client


# --- brief tests ---


def test_upload_returns_202_and_result_eventually(owner: TestClient, db_engine: Engine) -> None:
    text = (
        b"From: a@example.test\nTo: b@example.test\nSubject: hi\n\nvisit http://evil.example.test/x"
    )
    r = upload(owner, text, "mail.eml")
    assert r.status_code == 202
    analysis_id = r.json()["id"]
    assert set(r.json()) == {"id"}

    queued = owner.get(f"{URL}/{analysis_id}").json()
    assert queued["status"] == "queued" and queued["progress"] == 0
    assert queued["input_type"] == "email" and queued["filename"] == "mail.eml"

    run_worker(db_engine)
    done = owner.get(f"{URL}/{analysis_id}").json()
    assert done["status"] == "succeeded" and done["progress"] == 100 and done["error"] is None
    assert {"kind": "domain", "value": "evil.example.test"} in done["indicators"]
    assert done["findings"], "the indicator inventory engine reports a finding"
    finding = done["findings"][0]
    assert finding["engine"] == "indicator_inventory"
    assert {
        "engine",
        "engine_version",
        "severity",
        "category",
        "cwe",
        "confidence",
        "evidence",
        "explanation",
        "remediation",
        "file_path",
        "line_start",
        "line_end",
        "rule_id",
        "plain",
    } <= set(finding)


def test_api_finding_includes_rule_id_and_plain_null_for_inventory(
    owner: TestClient, db_engine: Engine
) -> None:
    r = upload(owner, b"see https://evil.example.test/x", "mail.eml")
    run_worker(db_engine)
    (finding,) = owner.get(f"{URL}/{r.json()['id']}").json()["findings"]
    assert finding["rule_id"] is None and finding["plain"] is None


def test_oversize_upload_413(make_client: ClientFactory) -> None:
    client = make_client(max_upload_bytes=1000)
    register(client)
    r = upload(client, SECRET + b"x" * 1000)
    assert r.status_code == 413
    assert SECRET not in r.content


def test_oversize_upload_without_content_length_413(
    make_client: ClientFactory, db: Session
) -> None:
    client = make_client(max_upload_bytes=1000)
    register(client)

    def body() -> Iterator[bytes]:  # chunked: no Content-Length header at all
        for _ in range(1000):
            yield SECRET + b"y" * 100

    r = client.post(URL, content=body(), headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 413
    r = client.post(
        URL,
        content=body(),
        headers={"Content-Type": "multipart/form-data; boundary=xyz"},
    )
    assert r.status_code == 413
    assert count(db, Analysis) == 0


def test_lying_content_length_cannot_exceed_cap(make_client: ClientFactory) -> None:
    client = make_client(max_upload_bytes=1000)
    register(client)

    def body() -> Iterator[bytes]:
        for _ in range(100):
            yield b"z" * 1000

    r = client.post(
        URL,
        content=body(),
        headers={"Content-Type": "application/json", "Content-Length": "10"},
    )
    assert r.status_code == 413  # bytes are counted; the declared length is not trusted


def test_oversize_json_text_413(make_client: ClientFactory) -> None:
    client = make_client(max_upload_bytes=1000)
    register(client)
    assert client.post(URL, json={"text": "a" * 1001}).status_code == 413
    assert client.post(URL, json={"text": "a" * 900}).status_code == 202


def test_21st_analysis_in_hour_429(owner: TestClient) -> None:
    codes = [owner.post(URL, json={"text": f"note {n}"}).status_code for n in range(20)]
    assert codes == [202] * 20
    r = owner.post(URL, json={"text": "one more"})
    assert r.status_code == 429
    assert 0 < int(r.headers["retry-after"]) <= 3600


def test_other_org_analysis_id_is_404(make_client: ClientFactory) -> None:
    alice, bob = make_client(), make_client()
    register(alice, "alice@example.test")
    register(bob, "bob@example.test")
    analysis_id = alice.post(URL, json={"text": "hello"}).json()["id"]
    assert alice.get(f"{URL}/{analysis_id}").status_code == 200
    assert bob.get(f"{URL}/{analysis_id}").status_code == 404
    assert bob.get(f"{URL}/{analysis_id}/events").status_code == 404
    assert bob.get(f"{URL}/{uuid4()}").status_code == 404
    assert bob.get(URL).json()["items"] == []


def test_expired_demo_session_401(
    make_client: ClientFactory, db: Session, solve_pow: Solver
) -> None:
    client = make_client(pow_difficulty_bits=8)
    ch = client.get("/api/v1/demo/challenge").json()
    nonce = solve_pow(ch["token"], ch["difficulty_bits"])
    assert (
        client.post("/api/v1/demo/session", json={"token": ch["token"], "nonce": nonce}).status_code
        == 201
    )
    # A demo analyst may submit.
    analysis_id = client.post(URL, json={"text": "demo"}).json()["id"]
    assert client.get(f"{URL}/{analysis_id}").status_code == 200

    past = datetime.now(UTC) - timedelta(seconds=1)
    db.execute(update(Organization).values(expires_at=past))
    db.execute(update(AuthSession).values(expires_at=past))
    db.commit()
    assert client.get(f"{URL}/{analysis_id}").status_code == 401
    assert client.get(URL).status_code == 401
    assert client.post(URL, json={"text": "again"}).status_code == 401


def test_url_submission_makes_no_outbound_request(
    owner: TestClient, db: Session, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def refuse(*args: object, **kwargs: object) -> None:
        calls.append("network")
        raise AssertionError("outbound network use")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    r = owner.post(URL, json={"url": "https://phish.example.test/login?next=x"})
    assert r.status_code == 202
    analysis_id = r.json()["id"]
    run_worker(db_engine)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["input_type"] == "url" and body["status"] == "succeeded"
    assert {"kind": "domain", "value": "phish.example.test"} in body["indicators"]
    assert calls == []


def test_sse_streams_until_done(owner: TestClient, db_engine: Engine) -> None:
    analysis_id = owner.post(URL, json={"text": "see http://a.example.test"}).json()["id"]
    worker = threading.Timer(0.05, run_worker, args=(db_engine,))
    worker.start()
    try:
        r = owner.get(f"{URL}/{analysis_id}/events")
    finally:
        worker.join()
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-accel-buffering"] == "no"
    frames = sse_events(r.text)
    progress = [f for f in frames if f.get("event") == "progress"]
    seqs = [int(f["id"]) for f in progress]
    assert seqs == sorted(seqs) and seqs[0] == 1
    assert progress[0]["data"]["message"] == "queued"
    assert progress[-1]["data"] == {"message": "done", "progress": 100}
    assert frames[-1]["event"] == "end"
    assert frames[-1]["data"] == {"status": "succeeded", "error": None}


def test_malicious_zip_400_and_nothing_stored(owner: TestClient, db: Session) -> None:
    evil = make_zip({"../../" + SECRET.decode() + ".txt": SECRET})
    r = upload(owner, evil, "repo.zip")
    assert r.status_code == 400
    assert r.json() == {"detail": "Archive rejected: unsafe or malformed"}
    corrupt = b"PK\x03\x04" + SECRET + b"\x00" * 50
    r = upload(owner, corrupt, "broken.zip")
    assert r.status_code == 400
    assert r.json() == {"detail": "Archive rejected: unsafe or malformed"}
    assert count(db, Analysis) == 0 and count(db, AnalysisPayload) == 0


def test_junk_prefixed_malicious_zip_400_and_nothing_stored(owner: TestClient, db: Session) -> None:
    # zipfile tolerates bytes before the archive and detection opens anything starting "PK".
    evil = b"PKJUNK" + make_zip(
        {"../../etc/evil": SECRET, "proj/package.json": b"{}", "proj/a.js": b"1"}
    )
    r = upload(owner, evil, "repo.zip")
    assert r.status_code == 400
    assert r.json() == {"detail": "Archive rejected: unsafe or malformed"}
    assert count(db, Analysis) == 0 and count(db, AnalysisPayload) == 0


def test_junk_prefixed_benign_zip_validated_before_repository(
    owner: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tervon.intake.archives import read_zip_safely

    calls: list[int] = []

    def spy(data: bytes, max_files: int, max_total: int) -> dict[str, bytes]:
        calls.append(len(data))
        return read_zip_safely(data, max_files, max_total)

    monkeypatch.setattr("tervon.api.routes.analyses.read_zip_safely", spy)
    benign = b"PKJUNK" + make_zip({"proj/package.json": b"{}", "proj/a.js": b"1"})
    r = upload(owner, benign, "proj.zip")
    assert r.status_code == 202
    assert owner.get(f"{URL}/{r.json()['id']}").json()["input_type"] == "repository"
    assert calls == [len(benign)]


def test_unauthenticated_401(client: TestClient) -> None:
    assert client.post(URL, json={"text": "x"}).status_code == 401
    assert upload(client, b"data").status_code == 401
    assert client.get(URL).status_code == 401
    assert client.get(f"{URL}/{uuid4()}").status_code == 401
    assert client.get(f"{URL}/{uuid4()}/events").status_code == 401


# --- extras ---


def test_viewer_cannot_submit_but_can_read(client: TestClient, db: Session) -> None:
    org_id = register(client)["org_id"]
    analysis_id = client.post(URL, json={"text": "x"}).json()["id"]
    db.add(
        User(org_id=org_id, email="v@example.test", password_hash=hash_password(PW), role="viewer")
    )
    db.commit()
    client.cookies.clear()
    client.post("/api/v1/auth/login", json={"email": "v@example.test", "password": PW})
    assert client.post(URL, json={"text": "y"}).status_code == 403
    assert upload(client, b"data").status_code == 403
    assert client.get(f"{URL}/{analysis_id}").status_code == 200
    assert [a["id"] for a in client.get(URL).json()["items"]] == [analysis_id]
    assert count(db, Analysis) == 1


def test_api_key_can_submit(owner: TestClient) -> None:
    raw = owner.post("/api/v1/api-keys").json()["key"]
    owner.cookies.clear()
    r = owner.post(URL, json={"text": "x"}, headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 202


def test_list_is_newest_first_and_bounded(owner: TestClient) -> None:
    ids = [owner.post(URL, json={"text": f"n{n}"}).json()["id"] for n in range(5)]
    items = owner.get(URL).json()["items"]
    assert [a["id"] for a in items] == ids[::-1]
    assert set(items[0]) == {
        "id",
        "status",
        "progress",
        "input_type",
        "filename",
        "created_at",
        "error",
    }
    assert [a["id"] for a in owner.get(URL, params={"limit": 2}).json()["items"]] == ids[::-1][:2]
    page2 = owner.get(URL, params={"limit": 2, "offset": 2}).json()["items"]
    assert [a["id"] for a in page2] == ids[::-1][2:4]
    assert owner.get(URL, params={"limit": 101}).status_code == 422
    assert owner.get(URL, params={"limit": 0}).status_code == 422


def test_filename_sanitised(owner: TestClient, db: Session) -> None:
    nasty = "..\\..//etc/evil‮cod.exe\x00\x07" + "a" * 400
    analysis_id = upload(owner, b"data", nasty).json()["id"]
    stored = db.get(Analysis, UUID(analysis_id))
    assert stored is not None and stored.filename is not None
    assert "/" not in stored.filename and "\\" not in stored.filename
    assert "‮" not in stored.filename and "\x00" not in stored.filename
    assert stored.filename.startswith("evilcod.exe") and len(stored.filename) <= 255
    assert owner.get(f"{URL}/{analysis_id}").json()["filename"] == stored.filename


def test_zero_byte_upload_400(owner: TestClient, db: Session) -> None:
    r = upload(owner, b"")
    assert r.status_code == 400 and r.json() == {"detail": "Empty input"}
    assert owner.post(URL, json={"text": ""}).status_code == 400
    assert count(db, Analysis) == 0


def test_garbage_binary_accepted_as_file(owner: TestClient, db_engine: Engine) -> None:
    analysis_id = upload(owner, bytes(range(256)) * 4, "blob.bin").json()["id"]
    run_worker(db_engine)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["input_type"] == "file" and body["status"] == "succeeded"


def test_benign_zip_accepted(owner: TestClient) -> None:
    repo = make_zip({"proj/pyproject.toml": b"[project]\n", "proj/a.py": b"print(1)\n"})
    r = upload(owner, repo, "proj.zip")
    assert r.status_code == 202
    assert owner.get(f"{URL}/{r.json()['id']}").json()["input_type"] == "repository"


def test_bad_bodies_rejected_with_fixed_messages(owner: TestClient) -> None:
    cases = [
        owner.post(URL, json={"url": "x", "text": "y"}),
        owner.post(URL, json={"nope": SECRET.decode()}),
        owner.post(URL, content=b"{" + SECRET, headers={"Content-Type": "application/json"}),
        owner.post(URL, json={"text": 5}),
        owner.post(URL, files={"other": ("a.txt", SECRET, "text/plain")}),
        owner.post(URL, content=SECRET, headers={"Content-Type": "text/plain"}),
        owner.post(URL, content=SECRET, headers={"Content-Type": "multipart/form-data"}),
    ]
    assert [r.status_code for r in cases] == [400, 400, 400, 400, 400, 415, 400]
    for r in cases:
        assert SECRET not in r.content


def test_large_upload_never_spills_to_disk(
    make_client: ClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = make_client(max_upload_bytes=3_000_000)
    register(client)

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("upload written to disk")

    for name in ("TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile", "mkstemp"):
        monkeypatch.setattr(tempfile, name, refuse)
    r = upload(client, b"A" * 2_500_000, "big.txt")
    assert r.status_code == 202


def test_no_uploaded_bytes_in_error_bodies_or_logs(
    make_client: ClientFactory, db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client = make_client(max_upload_bytes=200)
    register(client)
    secret = SECRET.decode()
    responses = [
        upload(client, make_zip({f"../{secret}": SECRET}), f"{secret}.zip"),
        upload(client, b"PK\x03\x04" + SECRET, f"{secret}.zip"),
        upload(client, SECRET * 50, f"{secret}.bin"),
        client.post(URL, json={"text": secret * 50}),
        client.post(URL, json={"url": [secret]}),
        client.post(
            URL,
            content=b"--b\r\n" + SECRET,
            headers={"Content-Type": "multipart/form-data; boundary=b"},
        ),
        client.post(URL, content=SECRET, headers={"Content-Type": "application/json"}),
    ]
    assert all(r.status_code >= 400 for r in responses)
    for r in responses:
        assert SECRET not in r.content
    assert secret not in caplog.text
    assert count(db, Analysis) == 0


def test_sse_last_event_id_and_after(owner: TestClient, db_engine: Engine) -> None:
    analysis_id = owner.post(URL, json={"text": "x"}).json()["id"]
    run_worker(db_engine)
    all_frames = sse_events(owner.get(f"{URL}/{analysis_id}/events").text)
    seqs = [int(f["id"]) for f in all_frames if f.get("event") == "progress"]
    assert len(seqs) >= 4
    resumed = sse_events(
        owner.get(f"{URL}/{analysis_id}/events", headers={"Last-Event-ID": str(seqs[1])}).text
    )
    assert [int(f["id"]) for f in resumed if "id" in f] == seqs[2:]
    after = sse_events(owner.get(f"{URL}/{analysis_id}/events", params={"after": seqs[-2]}).text)
    assert [int(f["id"]) for f in after if "id" in f] == seqs[-1:]
    assert after[-1]["event"] == "end"


def test_sse_terminates_for_failed_analysis(owner: TestClient, db: Session) -> None:
    analysis_id = owner.post(URL, json={"text": "x"}).json()["id"]
    db.execute(
        update(Analysis)
        .where(Analysis.id == UUID(analysis_id))
        .values(status="failed", error="analysis failed")
    )
    db.add(AnalysisEvent(analysis_id=UUID(analysis_id), seq=2, message="failed", progress=0))
    db.commit()
    frames = sse_events(owner.get(f"{URL}/{analysis_id}/events").text)
    assert frames[-1] == {"event": "end", "data": {"status": "failed", "error": "analysis failed"}}
    assert owner.get(f"{URL}/{analysis_id}").json()["error"] == "analysis failed"


def test_sse_stops_at_lifetime_bound_and_holds_no_connection(
    make_client: ClientFactory, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tervon.api.routes.analyses as analyses_mod

    client = make_client(sse_poll_seconds=0.001, analysis_timeout_seconds=1)
    register(client)
    analysis_id = client.post(URL, json={"text": "never processed"}).json()["id"]
    clock = [0.0]
    checked_out: list[int] = []

    async def fake_sleep(seconds: float) -> None:
        checked_out.append(db_engine.pool.checkedout())  # type: ignore[attr-defined]
        clock[0] += 20.0  # each poll "takes" 20 s: keep-alives and the lifetime bound kick in

    monkeypatch.setattr(analyses_mod, "sleep", fake_sleep)
    monkeypatch.setattr(analyses_mod, "monotonic", lambda: clock[0])
    r = client.get(f"{URL}/{analysis_id}/events")
    assert r.status_code == 200
    assert ": keep-alive" in r.text
    assert sse_events(r.text)[-1] == {"event": "end", "data": {"status": "queued", "error": None}}
    assert checked_out and max(checked_out) == 0


def test_findings_ordered_by_severity_then_id(owner: TestClient, db: Session) -> None:
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None
    for sev in ("LOW", "CRITICAL", "INFO", "HIGH"):
        db.add(
            Finding(
                org_id=analysis.org_id,
                analysis_id=analysis_id,
                category="c",
                severity=sev,
                evidence="e",
                explanation="x",
                remediation="r",
                engine="t",
                engine_version="1",
                cwe="CWE-79",
                line_start=3,
                line_end=4,
                file_path="a.py",
                confidence=0.5,
            )
        )
    db.commit()
    findings = owner.get(f"{URL}/{analysis_id}").json()["findings"]
    assert [f["severity"] for f in findings] == ["CRITICAL", "HIGH", "LOW", "INFO"]
    assert findings[0]["cwe"] == "CWE-79" and findings[0]["line_start"] == 3


def test_result_lists_flag_truncation(
    owner: TestClient, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tervon.api.routes.analyses as analyses_mod

    monkeypatch.setattr(analyses_mod, "_MAX_ITEMS", 2)
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["findings_truncated"] is False and body["indicators_truncated"] is False

    def add(findings: int, indicators: int) -> None:
        for n in range(findings):
            db.add(
                Finding(
                    org_id=analysis.org_id,
                    analysis_id=analysis_id,
                    category="c",
                    severity="LOW",
                    evidence=f"e{n}",
                    explanation="x",
                    remediation="r",
                    engine="t",
                    engine_version="1",
                )
            )
        for n in range(indicators):
            db.add(
                Indicator(
                    org_id=analysis.org_id, analysis_id=analysis_id, kind="domain", value=f"d{n}"
                )
            )
        db.commit()

    add(2, 2)  # exactly at the cap: complete, not truncated
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert len(body["findings"]) == 2 and body["findings_truncated"] is False
    assert len(body["indicators"]) == 2 and body["indicators_truncated"] is False
    add(1, 0)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert len(body["findings"]) == 2 and body["findings_truncated"] is True
    assert body["indicators_truncated"] is False
    add(0, 1)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert len(body["indicators"]) == 2 and body["indicators_truncated"] is True


# --- fix round 1 ---


def _scope(path: str, cookie: str) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"testserver"), (b"cookie", f"tervon_session={cookie}".encode())],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }


async def _asgi_get(
    app: Any, path: str, cookie: str, stop: asyncio.Event, started: asyncio.Event | None = None
) -> list[dict[str, Any]]:
    """Raw ASGI GET; the client 'disconnects' once `stop` is set."""
    sent: list[dict[str, Any]] = []
    first = True

    async def receive() -> dict[str, Any]:
        nonlocal first
        if first:
            first = False
            return {"type": "http.request", "body": b"", "more_body": False}
        await stop.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        if started is not None and message["type"] == "http.response.body":
            started.set()

    await app(_scope(path, cookie), receive, send)
    return sent


def test_idle_streams_hold_no_pool_thread_and_release_slots_on_disconnect(
    make_client: ClientFactory,
) -> None:
    n = 50  # more than anyio's 40 worker threads
    client = make_client(
        sse_poll_seconds=30, max_sse_streams_per_principal=n, max_sse_streams_total=n
    )
    register(client)
    analysis_id = client.post(URL, json={"text": "never processed"}).json()["id"]
    cookie = client.cookies["tervon_session"]
    app: Any = client.app
    slots = app.state.sse_slots

    async def scenario() -> tuple[int, int, int]:
        stop = asyncio.Event()
        started = [asyncio.Event() for _ in range(n)]
        streams = [
            asyncio.create_task(_asgi_get(app, f"{URL}/{analysis_id}/events", cookie, stop, s))
            for s in started
        ]
        await asyncio.wait_for(asyncio.gather(*(s.wait() for s in started)), 10)
        await asyncio.sleep(0.2)  # let every first poll return its thread
        active = slots.active()
        borrowed = anyio.to_thread.current_default_thread_limiter().borrowed_tokens
        # Every stream now waits 30 s for its next poll; a sync route must still answer at once.
        sync = await asyncio.wait_for(_asgi_get(app, URL, cookie, asyncio.Event()), 3)
        stop.set()
        await asyncio.wait_for(asyncio.gather(*streams), 10)
        status = next(m["status"] for m in sync if m["type"] == "http.response.start")
        return active, borrowed, status

    active, borrowed, status = asyncio.run(scenario())
    assert active == n and borrowed == 0 and status == 200
    assert slots.active() == 0


def test_sse_stream_cap_429_and_release_after_finish(owner: TestClient, db_engine: Engine) -> None:
    analysis_id = owner.post(URL, json={"text": "x"}).json()["id"]
    run_worker(db_engine)
    app: Any = owner.app
    slots = app.state.sse_slots
    me = owner.get("/api/v1/auth/me").json()
    held = [slots.acquire(UUID(me["user_id"])) for _ in range(5)]  # default per-principal cap 5
    assert all(held)
    releases = [slots.releaser(UUID(me["user_id"])) for _ in held]
    r = owner.get(f"{URL}/{analysis_id}/events")
    assert r.status_code == 429 and r.json() == {"detail": "Too many open event streams"}
    for release in releases:
        release()
    assert owner.get(f"{URL}/{analysis_id}/events").status_code == 200
    assert slots.active() == 0


def test_sse_total_cap_429(make_client: ClientFactory) -> None:
    client = make_client(max_sse_streams_total=1)
    register(client)
    analysis_id = client.post(URL, json={"text": "x"}).json()["id"]
    app: Any = client.app
    assert app.state.sse_slots.acquire(uuid4())  # someone else's stream
    assert client.get(f"{URL}/{analysis_id}/events").status_code == 429


def test_body_parsing_runs_off_the_event_loop(
    owner: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tervon.api.routes.analyses as analyses_mod

    threads: list[str] = []
    real_multipart, real_json = analyses_mod._parse_multipart, analyses_mod._parse_json

    def spy_multipart(*args: Any) -> Any:
        threads.append(threading.current_thread().name)
        return real_multipart(*args)

    def spy_json(*args: Any) -> Any:
        threads.append(threading.current_thread().name)
        return real_json(*args)

    monkeypatch.setattr(analyses_mod, "_parse_multipart", spy_multipart)
    monkeypatch.setattr(analyses_mod, "_parse_json", spy_json)
    loop_thread: list[str] = []
    real_read = analyses_mod._read_capped

    async def spy_read(*args: Any) -> Any:
        loop_thread.append(threading.current_thread().name)
        return await real_read(*args)

    monkeypatch.setattr(analyses_mod, "_read_capped", spy_read)
    assert upload(owner, b"data").status_code == 202
    assert owner.post(URL, json={"text": "x"}).status_code == 202
    assert len(threads) == 2 and len(loop_thread) == 2
    assert loop_thread[0] not in threads


def test_cross_site_upload_refused(owner: TestClient, db: Session) -> None:
    files = {"file": ("a.bin", b"data", "application/octet-stream")}
    for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
        assert owner.post(URL, files=files, headers=headers).status_code == 403
    assert count(db, Analysis) == 0


def test_validation_errors_do_not_echo_input(owner: TestClient) -> None:
    marker = "ECHO-ME-1234"
    for r in (
        owner.get(f"{URL}/{marker}"),
        owner.get(URL, params={"limit": marker}),
        owner.get(f"{URL}/{uuid4()}/events", params={"after": marker}),
    ):
        assert r.status_code == 422
        assert r.json() == {"detail": "Invalid request"}
        assert marker not in r.text


@pytest.mark.parametrize("name", [".", "..", "a/..", " .. ", "‮.."])
def test_dot_filenames_fall_back_to_no_name(owner: TestClient, name: str) -> None:
    analysis_id = upload(owner, b"data", name).json()["id"]
    assert owner.get(f"{URL}/{analysis_id}").json()["filename"] is None


# --- fix round 2: stream slots never leak ---


def _raw_request(
    app: Any, method: str, path: str, cookie: str, headers: list[tuple[bytes, bytes]], body: bytes
) -> tuple[int, bytes]:
    """Raw ASGI request: header bytes reach the app exactly as a server would pass them
    (the TestClient re-encodes header values as UTF-8)."""
    scope = _scope(path, cookie)
    scope["method"], scope["headers"] = method, scope["headers"] + headers
    sent: list[dict[str, Any]] = []

    async def scenario() -> None:
        first = True

        async def receive() -> dict[str, Any]:
            nonlocal first
            if first:
                first = False
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.Event().wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        await asyncio.wait_for(app(scope, receive, send), 10)

    asyncio.run(scenario())
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


@pytest.mark.parametrize(
    "header",
    [b"\xb2", b"9" * 100, b"-1", b"\xd9\xa3"],  # superscript 2, Arabic-Indic 3
)
def test_odd_last_event_id_never_500_or_leaks_a_slot(
    owner: TestClient, db_engine: Engine, header: bytes
) -> None:
    analysis_id = owner.post(URL, json={"text": "x"}).json()["id"]
    run_worker(db_engine)
    app: Any = owner.app
    status, body = _raw_request(
        app,
        "GET",
        f"{URL}/{analysis_id}/events",
        owner.cookies["tervon_session"],
        [(b"last-event-id", header)],
        b"",
    )
    assert status == 200 and b"event: end" in body
    assert app.state.sse_slots.active() == 0


def test_odd_after_param_is_422_without_a_slot(owner: TestClient) -> None:
    analysis_id = owner.post(URL, json={"text": "x"}).json()["id"]
    app: Any = owner.app
    r = owner.get(f"{URL}/{analysis_id}/events", params={"after": "²"})
    assert r.status_code == 422
    assert app.state.sse_slots.active() == 0


@pytest.mark.parametrize("value", [b"\xb2", b"9" * 40])
def test_odd_content_length_is_a_fixed_4xx(owner: TestClient, db: Session, value: bytes) -> None:
    status, body = _raw_request(
        owner.app,
        "POST",
        URL,
        owner.cookies["tervon_session"],
        [(b"content-type", b"application/json"), (b"content-length", value)],
        b'{"text": "x"}',
    )
    assert (status, json.loads(body)) in (
        (400, {"detail": "Invalid Content-Length"}),
        (413, {"detail": "Upload too large"}),
    )
    assert count(db, Analysis) == 0


def _stream_scenario(client: TestClient, fail_on_start: bool) -> int:
    """Open one event stream through the whole app with a client that breaks before the first
    body chunk (send raises, or the task is cancelled); return the open slot count after."""
    register(client)
    analysis_id = client.post(URL, json={"text": "never processed"}).json()["id"]
    cookie = client.cookies["tervon_session"]
    app: Any = client.app

    async def scenario() -> None:
        started = asyncio.Event()
        first = True

        async def receive() -> dict[str, Any]:
            nonlocal first
            if first:
                first = False
                return {"type": "http.request", "body": b"", "more_body": False}
            await asyncio.Event().wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                if fail_on_start:
                    raise OSError("client went away")
                started.set()
                await asyncio.Event().wait()  # stuck until cancelled

        task = asyncio.create_task(
            app(_scope(f"{URL}/{analysis_id}/events", cookie), receive, send)
        )
        if fail_on_start:
            with pytest.raises((OSError, ClientDisconnect)):
                await asyncio.wait_for(task, 5)
        else:
            await asyncio.wait_for(started.wait(), 5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(scenario())
    active: int = app.state.sse_slots.active()
    return active


def test_slot_released_when_response_start_send_fails(make_client: ClientFactory) -> None:
    assert _stream_scenario(make_client(sse_poll_seconds=30), fail_on_start=True) == 0


def test_slot_released_when_cancelled_before_first_chunk(make_client: ClientFactory) -> None:
    assert _stream_scenario(make_client(sse_poll_seconds=30), fail_on_start=False) == 0


def test_stream_slots_never_go_negative() -> None:
    from tervon.api.routes.analyses import StreamSlots

    slots, key = StreamSlots(1, 1), uuid4()
    assert slots.acquire(key) and not slots.acquire(key)
    release = slots.releaser(key)
    release()
    release()  # second call is a no-op
    assert slots.active() == 0
    assert slots.acquire(key)


@pytest.mark.parametrize("fail_on_start", [True, False])
def test_slot_response_releases_even_if_body_never_starts(fail_on_start: bool) -> None:
    """Without the app's middleware in front, Starlette sends http.response.start before it
    first reads the generator; a failure there must still release the slot exactly once."""
    from tervon.api.routes.analyses import SlotStreamingResponse, StreamSlots

    slots, key = StreamSlots(1, 1), uuid4()
    assert slots.acquire(key)
    began: list[bool] = []

    async def body() -> AsyncIterator[str]:
        began.append(True)
        yield "x"

    response = SlotStreamingResponse(body(), slots.releaser(key), media_type="text/event-stream")

    async def scenario() -> None:
        started = asyncio.Event()

        async def receive() -> dict[str, Any]:
            await asyncio.Event().wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                if fail_on_start:
                    raise OSError("client went away")
                started.set()
                await asyncio.Event().wait()

        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}}
        app: Any = response
        task = asyncio.create_task(app(scope, receive, send))
        if fail_on_start:
            with pytest.raises((OSError, ClientDisconnect)):
                await task
        else:
            await started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(scenario())
    assert began == [] and slots.active() == 0


def add_finding(
    db: Session,
    analysis_id: UUID,
    engine: str,
    severity: str,
    plain: str | None,
    rule_id: str | None = None,
) -> None:
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None
    db.add(
        Finding(
            org_id=analysis.org_id,
            analysis_id=analysis_id,
            category="c",
            severity=severity,
            evidence="e",
            explanation="x",
            remediation="r",
            engine=engine,
            engine_version="1",
            plain=plain,
            rule_id=rule_id,
        )
    )
    db.commit()


def test_verdict_null_until_finished(owner: TestClient, db: Session) -> None:
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    add_finding(db, analysis_id, "phishing", "CRITICAL", "A plain sentence.")
    for status in ("queued", "running", "failed", "expired"):
        db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status=status))
        db.commit()
        body = owner.get(f"{URL}/{analysis_id}").json()
        assert body["verdict"] is None and body["verdict_summary"] is None
        assert body["did_not_check"] == []


def test_did_not_check_always_present_when_finished(owner: TestClient, db_engine: Engine) -> None:
    for data, name, extra in [
        (b"see https://evil.example.test/x", "mail.eml", False),
        (make_zip({"pyproject.toml": b"[project]\n", "a.py": b"print(1)\n"}), "repo.zip", True),
    ]:
        analysis_id = upload(owner, data, name).json()["id"]
        run_worker(db_engine)
        body = owner.get(f"{URL}/{analysis_id}").json()
        assert body["status"] == "succeeded"
        assert ("Threat-feed listings" in body["did_not_check"]) is not extra
        assert ("Logic and design flaws" in body["did_not_check"]) is extra
        assert "Phishing in this input type is not analysed yet" not in body["did_not_check"]


def test_clean_result_never_contains_the_word_safe_except_in_the_negated_sentence(
    owner: TestClient, db_engine: Engine
) -> None:
    analysis_id = upload(owner, b"see https://evil.example.test/x", "mail.eml").json()["id"]
    run_worker(db_engine)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "no_rule_matched"
    assert body["verdict_summary"] == "No rule matched. TERVON cannot prove something is safe."
    visible = [body["verdict"], body["verdict_summary"], *body["did_not_check"]]
    text = " ".join(visible).replace("cannot prove something is safe", "")
    assert "safe" not in text.lower()


def test_verdict_and_summary_from_phishing_findings(owner: TestClient, db: Session) -> None:
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status="succeeded"))
    add_finding(db, analysis_id, "phishing", "MEDIUM", "Medium one.")
    add_finding(db, analysis_id, "phishing", "HIGH", "High one.")
    add_finding(db, analysis_id, "indicator_inventory", "CRITICAL", "Ignored.")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "dangerous" and body["verdict_summary"] == "High one."


def test_repository_verdict_uses_code_values_and_codebase_plain(
    owner: TestClient, db: Session
) -> None:
    data = make_zip({"pyproject.toml": b"[project]\n", "a.py": b"print(1)\n"})
    analysis_id = UUID(upload(owner, data, "repo.zip").json()["id"])
    db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status="succeeded"))
    add_finding(db, analysis_id, "codebase", "INFO", "Counted.", "code.inventory")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "no_rule_matched"
    assert body["verdict_summary"] == "No rule matched. TERVON cannot prove something is safe."
    add_finding(db, analysis_id, "codebase", "MEDIUM", "Medium code.")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "review" and body["verdict_summary"] == "Medium code."
    add_finding(db, analysis_id, "codebase", "HIGH", "High code.")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "findings" and body["verdict_summary"] == "High code."


def test_repository_with_nothing_analysed_says_so_never_no_rule_matched(
    owner: TestClient, db_engine: Engine
) -> None:
    # A React-style folder: .tsx and a manifest only; no file in a parsed language.
    data = make_zip({"package.json": b'{"dependencies": {"react": "18.0.0"}}', "a.tsx": b"x\n"})
    analysis_id = upload(owner, data, "repo.zip").json()["id"]
    run_worker(db_engine)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["input_type"] == "repository" and body["status"] == "succeeded"
    assert body["verdict"] == "nothing_analysed"
    assert body["verdict_summary"] == NOTHING_ANALYSED
    assert "Logic and design flaws" in body["did_not_check"]
    text = " ".join([body["verdict"], body["verdict_summary"], *body["did_not_check"]])
    assert "No rule matched" not in text and not re.search(r"\bsafe\b", text, re.I)


def test_nothing_analysed_gives_way_to_a_secret_finding(owner: TestClient, db: Session) -> None:
    data = make_zip({"package.json": b"{}", "a.tsx": b"x\n"})
    analysis_id = UUID(upload(owner, data, "repo.zip").json()["id"])
    db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status="succeeded"))
    add_finding(db, analysis_id, "codebase", "INFO", "Nothing.", "code.nothing_analysed")
    assert owner.get(f"{URL}/{analysis_id}").json()["verdict"] == "nothing_analysed"
    add_finding(db, analysis_id, "codebase", "HIGH", "A key.", "secret.aws_access_key")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "findings" and body["verdict_summary"] == "A key."


def test_no_rule_matched_keeps_the_required_sentence_even_with_a_phishing_plain(
    owner: TestClient, db: Session
) -> None:
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status="succeeded"))
    add_finding(db, analysis_id, "phishing", "LOW", "A low one.")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "no_rule_matched"
    assert body["verdict_summary"] == "No rule matched. TERVON cannot prove something is safe."


def test_summary_is_null_when_a_verdict_has_no_phishing_plain(
    owner: TestClient, db: Session
) -> None:
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status="succeeded"))
    add_finding(db, analysis_id, "other_engine", "HIGH", "Not phishing.")
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict"] == "dangerous" and body["verdict_summary"] is None
    add_finding(db, analysis_id, "phishing", "MEDIUM", None)
    body = owner.get(f"{URL}/{analysis_id}").json()
    assert body["verdict_summary"] is None


@pytest.mark.parametrize("rule_id", ["email.truncated", "engine.truncated", "code.truncated"])
def test_did_not_check_says_parts_were_skipped(
    owner: TestClient, db: Session, rule_id: str
) -> None:
    line = "Parts of this input that were past a size or nesting limit"
    analysis_id = UUID(owner.post(URL, json={"text": "x"}).json()["id"])
    db.execute(update(Analysis).where(Analysis.id == analysis_id).values(status="succeeded"))
    db.commit()
    assert line not in owner.get(f"{URL}/{analysis_id}").json()["did_not_check"]
    add_finding(db, analysis_id, "phishing", "INFO", "x", rule_id)
    assert line in owner.get(f"{URL}/{analysis_id}").json()["did_not_check"]
