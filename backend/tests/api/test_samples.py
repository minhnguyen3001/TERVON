import ipaddress
import struct
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from tervon.core.security import hash_password
from tervon.db.models import Analysis, AnalysisPayload, User
from tervon.engines import register_builtin_engines
from tervon.engines.base import AnalysisInput, FindingData, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.rules import RULES
from tervon.intake.archives import read_zip_safely
from tervon.intake.detect import detect_input_type
from tervon.intake.indicators import IndicatorKind, extract_indicators
from tervon.intake.types import InputType
from tervon.samples import build_samples, catalog
from tervon.verdict import NO_RULE_MATCHED, verdict
from tervon.workers.queue import claim_next
from tervon.workers.runner import process, run_direct

URL = "/api/v1/samples"
PW = "correct horse battery staple"
ClientFactory = Callable[..., TestClient]


def register(client: TestClient, email: str = "owner@example.test") -> dict[str, Any]:
    r = client.post("/api/v1/auth/register", json={"email": email, "password": PW})
    assert r.status_code == 201
    body: dict[str, Any] = r.json()
    return body


@pytest.fixture
def owner(client: TestClient) -> TestClient:
    register(client)
    return client


def _count(db: Session, model: type[Any]) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


# --- manifest checks (no database) ---


def test_manifest_entries_all_marked_synthetic() -> None:
    samples = catalog.load_samples()
    assert len(samples) == 9
    for s in samples.values():
        assert s.synthetic is True
        assert "synthetic" in s.description.lower()
        assert s.title and s.filename and s.data


def test_each_sample_detects_as_declared_type() -> None:
    types = set()
    for s in catalog.load_samples().values():
        assert detect_input_type(s.filename, s.data) == InputType(s.input_type), s.id
        types.add(s.input_type)
    assert types == {"email", "file", "repository", "network_capture"}


def test_regenerated_bytes_identical() -> None:
    built = build_samples.build_all()
    assert built == build_samples.build_all()  # deterministic
    samples = catalog.load_samples().values()
    assert set(built) == {s.filename for s in samples}
    for s in samples:
        assert built[s.filename] == s.data, s.filename


def test_zip_sample_passes_the_safe_reader() -> None:
    repo = catalog.load_samples()["repo-vulnerable"]
    members = read_zip_safely(repo.data, 100, 1_000_000)
    assert any(b"EXAMPLE-NOT-REAL" in m for m in members.values())
    assert any(b"CLOUD_ACCESS_KEY" in m for m in members.values())
    assert not any(b"AWS_SECRET_KEY" in m for m in members.values())


def _codebase_findings(sample_id: str) -> list[FindingData]:
    sample = catalog.load_samples()[sample_id]
    item = AnalysisInput(InputType.REPOSITORY, sample.filename, sample.data, ())
    return list(CodebaseEngine().analyze(item).findings)


# One vulnerable line per language plus the secrets, each at full severity (no test folder).
_VULNERABLE_HITS = {
    ("secret.aws_access_key", "config.py", 2),
    ("secret.generic_assignment", "config.py", 3),
    ("py.eval_exec", "jobs.py", 5),
    ("js.eval", "render.js", 3),
    ("java.object_input_stream", "Runner.java", 4),
    ("c.gets", "readline.c", 5),
    ("go.tls_insecure_skip_verify", "fetch.go", 7),
}


def test_repo_vulnerable_hits_each_language_and_a_secret_through_the_engine() -> None:
    found = {
        (f.rule_id, f.file_path, f.line_start)
        for f in _codebase_findings("repo-vulnerable")
        if f.file_path
    }
    assert found == _VULNERABLE_HITS
    assert all(rule_id in RULES for rule_id, _, _ in found)


def test_repo_clean_has_only_summaries_and_verdict_no_rule_matched() -> None:
    findings = _codebase_findings("repo-clean")
    assert {f.rule_id for f in findings} == {"code.inventory", "code.dependencies"}
    assert all(f.severity == Severity.INFO for f in findings)
    pairs = [("codebase", f.severity.value) for f in findings]
    assert verdict(pairs, InputType.REPOSITORY) == "no_rule_matched"


def test_repository_samples_are_small_and_marked_synthetic() -> None:
    for sample_id in ("repo-vulnerable", "repo-clean"):
        members = read_zip_safely(catalog.load_samples()[sample_id].data, 100, 1_000_000)
        assert 0 < len(members) <= 10, sample_id
        for name, text in members.items():
            assert b"SYNTHETIC SAMPLE" in text, (sample_id, name)
            assert not {"test", "tests", "fixtures", "examples", "docs"} & set(name.split("/"))


def _allowed_host(host: str) -> bool:
    labels = host.lower().rstrip(".").split(".")
    return labels[-1] in ("test", "invalid", "example") or labels[-2:-1] == ["example"]


def _allowed_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return any(
        ip in ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    )


def _pcap_addresses(data: bytes) -> set[str]:
    """Source and destination of every Ethernet/IPv4 packet in a little-endian pcap."""
    found: set[str] = set()
    pos = 24
    while pos < len(data):
        (incl_len,) = struct.unpack_from("<I", data, pos + 8)
        ip = data[pos + 16 + 14 : pos + 16 + incl_len]
        found.add(str(ipaddress.ip_address(ip[12:16])))
        found.add(str(ipaddress.ip_address(ip[16:20])))
        pos += 16 + incl_len
    return found


def test_samples_still_contain_no_real_domains_and_scan_counts_hosts_above_zero() -> None:
    bad: list[str] = []
    for s in catalog.load_samples().values():
        hosts = 0
        blobs = [s.data]
        if s.data.startswith(b"PK"):
            blobs = list(read_zip_safely(s.data, 100, 1_000_000).values())
        for blob in blobs:
            for ind in extract_indicators(InputType.FILE, None, blob):
                if ind.kind in (IndicatorKind.DOMAIN, IndicatorKind.EMAIL_ADDRESS):
                    host = ind.value.rpartition("@")[2]
                    hosts += 1
                    if not _allowed_host(host):
                        bad.append(f"{s.id}: {ind.value}")
                elif ind.kind == IndicatorKind.IPV4 and not _allowed_ip(ind.value):
                    bad.append(f"{s.id}: {ind.value}")
        if s.input_type == "network_capture":
            bad += [f"{s.id}: {a}" for a in _pcap_addresses(s.data) if not _allowed_ip(a)]
        elif s.input_type == "email":  # the check must have seen hosts, not passed on none
            assert hosts > 0, s.id
    assert not bad, f"samples must only use example.* / .test / .invalid / RFC 5737: {bad}"


def test_url_list_sample_has_a_documentation_range_ip() -> None:
    sample = catalog.load_samples()["url-list"]
    ips = [
        i.value
        for i in extract_indicators(InputType.FILE, None, sample.data)
        if i.kind == IndicatorKind.IPV4
    ]
    assert ips and all(_allowed_ip(ip) for ip in ips)


# --- endpoints ---


def test_list_samples(owner: TestClient) -> None:
    r = owner.get(URL)
    assert r.status_code == 200
    items = r.json()
    assert len(items) == 9
    for item in items:
        assert set(item) == {"id", "title", "description", "input_type", "synthetic"}
        assert item["synthetic"] is True


def test_unauthenticated_401(client: TestClient) -> None:
    assert client.get(URL).status_code == 401
    assert client.post(f"{URL}/phishing-email/analyze").status_code == 401


def test_unknown_sample_404(owner: TestClient, db: Session) -> None:
    for bad in ("nope", "../etc/passwd", "%2e%2e", "..%2f..%2fetc%2fpasswd", "PHISHING-EMAIL"):
        r = owner.post(f"{URL}/{bad}/analyze")
        assert r.status_code == 404, bad
        # Slashes never reach the handler: the router's own fixed "Not Found" answers.
        assert r.json() in ({"detail": "Sample not found"}, {"detail": "Not Found"})
    assert _count(db, Analysis) == 0


def test_each_sample_analysis_completes_via_pipeline(owner: TestClient, db_engine: Engine) -> None:
    ids = {}
    for item in owner.get(URL).json():
        r = owner.post(f"{URL}/{item['id']}/analyze")
        assert r.status_code == 202 and set(r.json()) == {"id"}
        ids[item["id"]] = r.json()["id"]
    with Session(db_engine) as session:
        while (job := claim_next(session)) is not None:
            process(session, job.id, run_direct)
    for sample_id, analysis_id in ids.items():
        done = owner.get(f"/api/v1/analyses/{analysis_id}").json()
        assert done["status"] == "succeeded" and done["progress"] == 100, sample_id
        assert done["input_type"] == next(
            i["input_type"] for i in owner.get(URL).json() if i["id"] == sample_id
        )
        engines = {f["engine"] for f in done["findings"]}
        assert "indicator_inventory" in engines, sample_id
        assert engines <= {"indicator_inventory", "phishing", "codebase"}, sample_id
        assert ("codebase" in engines) == (done["input_type"] == "repository"), sample_id
    with Session(db_engine) as session:
        assert _count(session, AnalysisPayload) == 0


def _analyze(owner: TestClient, db_engine: Engine, sample_id: str) -> dict[str, Any]:
    """Run one sample through intake_and_enqueue and process with the real engines."""
    register_builtin_engines()
    r = owner.post(f"{URL}/{sample_id}/analyze")
    assert r.status_code == 202
    with Session(db_engine) as session:
        while (job := claim_next(session)) is not None:
            process(session, job.id, run_direct)
    done: dict[str, Any] = owner.get(f"/api/v1/analyses/{r.json()['id']}").json()
    assert done["status"] == "succeeded", sample_id
    return done


@pytest.mark.parametrize(
    ("sample_id", "expected"),
    [
        ("lookalike-link-email", {"url.brand_lookalike", "html.link_text_mismatch"}),
        ("mismatched-sender-email", {"email.display_name_mismatch", "email.reply_to_mismatch"}),
        ("login-form-email", {"html.form_in_email"}),
    ],
)
def test_phishing_sample_triggers_expected_rule_ids(
    owner: TestClient, db_engine: Engine, sample_id: str, expected: set[str]
) -> None:
    done = _analyze(owner, db_engine, sample_id)
    found = {f["rule_id"] for f in done["findings"] if f["engine"] == "phishing"}
    assert expected <= found, (sample_id, found)


def test_clean_sample_has_no_phishing_findings_and_verdict_no_rule_matched(
    owner: TestClient, db_engine: Engine
) -> None:
    done = _analyze(owner, db_engine, "clean-email")
    assert [f for f in done["findings"] if f["engine"] == "phishing"] == []
    assert done["verdict"] == "no_rule_matched"
    assert NO_RULE_MATCHED in done["verdict_summary"]
    assert done["did_not_check"]


def test_repository_sample_finds_its_synthetic_secrets_and_code(
    owner: TestClient, db_engine: Engine
) -> None:
    done = _analyze(owner, db_engine, "repo-vulnerable")
    codebase = [f for f in done["findings"] if f["engine"] == "codebase" and f["file_path"]]
    assert {(f["rule_id"], f["file_path"], f["line_start"]) for f in codebase} == _VULNERABLE_HITS
    evidence = {f["rule_id"]: f["evidence"] for f in codebase}
    assert evidence["secret.aws_access_key"] == "AKIA... (20 chars)"
    assert evidence["secret.generic_assignment"] == "not-... (19 chars)"
    assert done["verdict"] == "findings"


def test_clean_repository_sample_verdict_no_rule_matched(
    owner: TestClient, db_engine: Engine
) -> None:
    done = _analyze(owner, db_engine, "repo-clean")
    assert done["verdict"] == "no_rule_matched"
    assert NO_RULE_MATCHED in done["verdict_summary"]


def test_viewer_cannot_analyze_a_sample(client: TestClient, db: Session) -> None:
    org_id = register(client)["org_id"]
    db.add(
        User(org_id=org_id, email="v@example.test", password_hash=hash_password(PW), role="viewer")
    )
    db.commit()
    client.cookies.clear()
    client.post("/api/v1/auth/login", json={"email": "v@example.test", "password": PW})
    assert client.get(URL).status_code == 200
    assert client.post(f"{URL}/phishing-email/analyze").status_code == 403
    assert _count(db, Analysis) == 0


def test_samples_and_uploads_share_the_hourly_limit(owner: TestClient) -> None:
    codes = [owner.post("/api/v1/analyses", json={"text": f"n{n}"}).status_code for n in range(19)]
    assert codes == [202] * 19
    assert owner.post(f"{URL}/phishing-email/analyze").status_code == 202  # the 20th
    r = owner.post(f"{URL}/phishing-email/analyze")
    assert r.status_code == 429 and "retry-after" in r.headers
    assert owner.post("/api/v1/analyses", json={"text": "x"}).status_code == 429


def test_demo_session_can_analyze_a_sample(
    make_client: ClientFactory, solve_pow: Callable[[str, int], str]
) -> None:
    client = make_client(pow_difficulty_bits=8)
    ch = client.get("/api/v1/demo/challenge").json()
    nonce = solve_pow(ch["token"], ch["difficulty_bits"])
    r = client.post("/api/v1/demo/session", json={"token": ch["token"], "nonce": nonce})
    assert r.status_code == 201
    assert client.post(f"{URL}/url-list/analyze").status_code == 202


def test_sample_too_big_for_the_upload_limit_is_refused_at_load(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(catalog, "_cache", None)
    with pytest.raises(ValueError, match="max_upload_bytes"):
        catalog.load_samples(max_bytes=10)
