import io
import json
import logging
import socket
import tempfile
import threading
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import Session

from tervon.core.security import hash_password
from tervon.db.models import (
    Analysis,
    AnalysisEvent,
    AnalysisPayload,
    AuthSession,
    Finding,
    Organization,
    User,
)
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
    } <= set(finding)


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

    def fake_sleep(seconds: float) -> None:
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
