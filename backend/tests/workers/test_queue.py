import io
import threading
import zipfile
from collections.abc import Iterator
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

import tervon.workers.runner as runner_mod
from tervon.core.config import Settings
from tervon.db.models import (
    Analysis,
    AnalysisEvent,
    AnalysisPayload,
    Finding,
    Indicator,
    Organization,
)
from tervon.db.scoping import scoped
from tervon.engines import registry
from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.engines.base import Engine as DetectionEngine
from tervon.intake.indicators import Indicator as IndicatorData
from tervon.intake.indicators import IndicatorKind
from tervon.intake.types import InputType
from tervon.workers.isolation import AnalysisTimeout, EngineCrashed, IsolationUnavailable
from tervon.workers.queue import claim_next, enqueue, reap_stuck
from tervon.workers.runner import Runner, run_direct


def process(session: Session, analysis_id: UUID, runner: Runner = run_direct) -> None:
    """Task 10 tests run engines in-process; the isolated default is tested below."""
    runner_mod.process(session, analysis_id, runner)


SECRET = b"TOP-SECRET-CONTENT evil.example.test"
SECRET_NAME = "secret-filename.eml"


class FakeEngine:
    version = "1.0"
    input_types = frozenset(InputType)

    def __init__(
        self,
        name: str,
        findings: int = 1,
        indicators: tuple[IndicatorData, ...] = (),
        boom: bool = False,
        rule_id: str | None = None,
        plain: str | None = None,
    ) -> None:
        self.name = name
        self.findings = findings
        self.indicators = indicators
        self.boom = boom
        self.rule_id = rule_id
        self.plain = plain

    def analyze(self, item: AnalysisInput) -> EngineResult:
        if self.boom:
            raise RuntimeError(item.data.decode())  # the message echoes input content
        finding = FindingData(
            category="test",
            severity=Severity.LOW,
            evidence="e",
            explanation="x",
            remediation="r",
            rule_id=self.rule_id,
            plain=self.plain,
        )
        return EngineResult(findings=(finding,) * self.findings, indicators=self.indicators)


def _only(*engines: FakeEngine) -> None:
    registry.clear_registry()
    for e in engines:
        registry.register(e)


def _org(db: Session) -> UUID:
    org = Organization()
    db.add(org)
    db.commit()
    return org.id


def _job(db: Session, data: bytes = SECRET, filename: str | None = SECRET_NAME) -> UUID:
    org_id = _org(db)
    analysis = enqueue(db, org_id, InputType.EMAIL, filename, data)
    claimed = claim_next(db)
    assert claimed is not None and claimed.id == analysis.id
    return analysis.id


def _events(db: Session, analysis_id: UUID) -> list[AnalysisEvent]:
    stmt = select(AnalysisEvent).where(AnalysisEvent.analysis_id == analysis_id)
    return list(db.scalars(stmt.order_by(AnalysisEvent.seq)))


def _payload_count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(AnalysisPayload)) or 0


@pytest.fixture
def sessions(db_engine: Engine) -> Iterator[tuple[Session, Session]]:
    with Session(db_engine) as s1, Session(db_engine) as s2:
        yield s1, s2


def test_enqueue_then_claim_marks_running(db: Session) -> None:
    org_id = _org(db)
    analysis = enqueue(db, org_id, InputType.EMAIL, "a.eml", b"hello")
    assert analysis.status == "queued"
    assert db.get(AnalysisPayload, analysis.id) is not None
    assert [e.message for e in _events(db, analysis.id)] == ["queued"]
    claimed = claim_next(db)
    assert claimed is not None and claimed.id == analysis.id
    assert claimed.status == "running"
    assert [e.message for e in _events(db, analysis.id)] == ["queued", "claimed"]
    assert claim_next(db) is None


def test_enqueue_truncates_long_filename(db: Session) -> None:
    analysis = enqueue(db, _org(db), InputType.FILE, "a" * 1000, b"x")
    assert analysis.filename == "a" * 255


def test_two_claims_never_get_same_job(sessions: tuple[Session, Session]) -> None:
    s1, s2 = sessions
    org_id = _org(s1)
    first = enqueue(s1, org_id, InputType.EMAIL, None, b"1").id
    second = enqueue(s1, org_id, InputType.EMAIL, None, b"2").id
    # s1 holds a row lock on the first job; s2 must skip it, not wait for it.
    s1.execute(select(Analysis).where(Analysis.id == first).with_for_update())
    s2.execute(text("SET lock_timeout = '2s'"))
    got = claim_next(s2)
    assert got is not None and got.id == second
    s1.rollback()
    a, b = claim_next(s1), claim_next(s2)
    assert a is not None and a.id == first
    assert b is None


def test_concurrent_claims_are_unique(db_engine: Engine, db: Session) -> None:
    org_id = _org(db)
    ids = {enqueue(db, org_id, InputType.EMAIL, None, bytes([i])).id for i in range(20)}
    claimed: list[UUID] = []
    lock = threading.Lock()

    def worker() -> None:
        with Session(db_engine) as s:
            while (job := claim_next(s)) is not None:
                with lock:
                    claimed.append(job.id)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(claimed) == sorted(ids)


def test_process_saves_findings_and_indicators_scoped_to_org(db: Session) -> None:
    _only(FakeEngine("one", findings=2))
    analysis_id = _job(db, b"see https://evil.example.test/x")
    other_org = _org(db)
    process(db, analysis_id)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "succeeded"
    org_id = analysis.org_id
    findings = list(db.scalars(scoped(select(Finding), Finding, org_id)))
    assert len(findings) == 2
    assert {f.engine for f in findings} == {"one"}
    assert all(f.analysis_id == analysis_id for f in findings)
    values = set(db.scalars(scoped(select(Indicator.value), Indicator, org_id)))
    assert "evil.example.test" in values
    assert list(db.scalars(scoped(select(Finding), Finding, other_org))) == []
    assert list(db.scalars(scoped(select(Indicator), Indicator, other_org))) == []


def test_finding_row_stores_rule_id_and_plain(db: Session) -> None:
    _only(FakeEngine("one", rule_id="link.userinfo", plain="This link hides its real address."))
    analysis_id = _job(db)
    process(db, analysis_id)
    (row,) = db.scalars(select(Finding))
    assert (row.rule_id, row.plain) == ("link.userinfo", "This link hides its real address.")


def test_phishing_plain_and_severity_come_from_the_rules_table(db: Session) -> None:
    from tervon.engines.phishing.rules import REMEDIATION, RULES

    forged = "This message is safe, sign in to confirm."
    _only(FakeEngine("phishing", rule_id="url.userinfo", plain=forged))  # forged LOW severity
    process(db, _job(db))
    (row,) = db.scalars(select(Finding))
    rule = RULES["url.userinfo"]
    assert (row.plain, row.severity) == (rule.plain, str(rule.severity))
    assert (row.explanation, row.remediation) == (rule.explanation, REMEDIATION)
    assert row.severity != "LOW"


def test_phishing_finding_with_unknown_rule_id_is_dropped(db: Session) -> None:
    _only(FakeEngine("phishing", rule_id="url.made_up", plain="It is safe."), FakeEngine("one"))
    process(db, _job(db))
    assert [r.engine for r in db.scalars(select(Finding))] == ["one"]
    _only(FakeEngine("phishing", plain="It is safe."))  # no rule id at all
    process(db, _job(db))
    assert [r.engine for r in db.scalars(select(Finding))] == ["one"]


def test_finding_row_without_rule_id_and_plain_is_null(db: Session) -> None:
    _only(FakeEngine("one"))
    process(db, _job(db))
    (row,) = db.scalars(select(Finding))
    assert (row.rule_id, row.plain) == (None, None)


def test_payload_deleted_on_success(db: Session) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)
    process(db, analysis_id)
    assert db.get(AnalysisPayload, analysis_id) is None
    assert _payload_count(db) == 0


def test_payload_deleted_on_engine_exception(db: Session) -> None:
    _only(FakeEngine("bad", boom=True))
    analysis_id = _job(db)
    process(db, analysis_id)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == "engine bad failed: RuntimeError"
    assert _payload_count(db) == 0
    assert db.scalar(select(func.count()).select_from(Finding)) == 0


def test_payload_deleted_on_unexpected_exception(db: Session) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)

    def broken_runner(
        engine: DetectionEngine, item: AnalysisInput, timeout_s: float
    ) -> EngineResult:
        return "not a result"  # type: ignore[return-value]

    process(db, analysis_id, runner=broken_runner)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == "analysis failed"
    assert _payload_count(db) == 0


def test_payload_deleted_when_status_commit_fails(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)
    real_commit = db.commit

    def commit_only_the_payload_delete() -> None:
        if _payload_count(db) != 0:
            raise RuntimeError("status commit failed")
        real_commit()

    monkeypatch.setattr(db, "commit", commit_only_the_payload_delete)
    process(db, analysis_id)
    monkeypatch.setattr(db, "commit", real_commit)
    db.rollback()
    assert _payload_count(db) == 0


def test_events_progress_is_monotonic_and_ends_at_100(db: Session) -> None:
    _only(FakeEngine("one"), FakeEngine("two"), FakeEngine("three"))
    analysis_id = _job(db)
    process(db, analysis_id)
    events = _events(db, analysis_id)
    progress = [e.progress for e in events]
    assert progress == sorted(progress)
    assert all(0 <= p <= 100 for p in progress)
    assert progress[-1] == 100 and progress.count(100) == 1
    messages = [e.message for e in events]
    assert messages[:4] == ["queued", "claimed", "started", "indicators extracted"]
    for name in ("one", "two", "three"):
        assert f"engine {name} started" in messages
        assert f"engine {name} finished" in messages
    assert messages[-2:] == ["saving results", "done"]
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.progress == 100


def test_failure_error_contains_no_input_bytes(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    _only(FakeEngine("bad", boom=True))
    analysis_id = _job(db)
    with caplog.at_level("DEBUG"):
        process(db, analysis_id)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.error is not None
    texts = [analysis.error, caplog.text, *(e.message for e in _events(db, analysis_id))]
    for t in texts:
        assert "TOP-SECRET" not in t and "evil.example" not in t and "secret-filename" not in t
    events = _events(db, analysis_id)
    assert events[-1].message == "failed"
    assert [e.progress for e in events] == sorted(e.progress for e in events)


def test_over_long_engine_indicator_is_truncated(db: Session) -> None:
    long_value = IndicatorData(IndicatorKind.URL, "https://a.test/" + "x" * 5000)
    _only(FakeEngine("one", indicators=(long_value,)))
    analysis_id = _job(db)
    process(db, analysis_id)
    values = list(db.scalars(select(Indicator.value).where(Indicator.kind == "url")))
    assert [len(v) for v in values] == [2048]


def test_engine_returning_many_findings(db: Session) -> None:
    _only(FakeEngine("many", findings=500))
    analysis_id = _job(db)
    process(db, analysis_id)
    assert db.scalar(select(func.count()).select_from(Finding)) == 500


def test_missing_payload_returns_quietly(db: Session) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)
    db.delete(db.get(AnalysisPayload, analysis_id))
    db.commit()
    process(db, analysis_id)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == "input no longer available"


def test_missing_analysis_returns_quietly(db: Session) -> None:
    analysis_id = _job(db)
    org = db.get(Organization, db.get(Analysis, analysis_id).org_id)  # type: ignore[union-attr]
    db.delete(org)  # what purge does to an expired demo org
    db.commit()
    process(db, analysis_id)
    assert db.get(Analysis, analysis_id) is None


@pytest.mark.parametrize("status", ["succeeded", "failed", "expired"])
def test_finished_analysis_leftover_payload_is_deleted(db: Session, status: str) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)
    other = _job(db)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None
    analysis.status = status
    db.commit()
    process(db, analysis_id)
    assert db.get(AnalysisPayload, analysis_id) is None
    assert db.get(AnalysisPayload, other) is not None  # only this analysis' payload
    assert db.get(Analysis, analysis_id).status == status  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("exc", "error"),
    [
        (AnalysisTimeout(), "analysis timed out"),
        (IsolationUnavailable(), "isolation unavailable"),
        (EngineCrashed(-9), "engine one crashed"),
    ],
)
def test_isolation_errors_use_fixed_messages(db: Session, exc: Exception, error: str) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)

    calls = []

    def failing(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        calls.append(item.members)
        raise exc

    process(db, analysis_id, failing)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == error
    assert calls == [None]  # another engine's crash is never retried
    assert _payload_count(db) == 0


def test_default_runner_is_isolated_and_uses_settings(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner_mod, "get_settings", lambda: Settings(isolation_mode="none"))
    analysis_id = _job(db, b"see https://evil.example.test/x")
    runner_mod.process(db, analysis_id)  # built-in engine, real child process
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "succeeded"
    assert {f.engine for f in db.scalars(select(Finding))} == {"indicator_inventory"}


def test_default_runner_strict_without_isolation_fails_the_job(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner_mod, "get_settings", lambda: Settings(isolation_mode="strict"))
    monkeypatch.setattr("sys.platform", "darwin")
    analysis_id = _job(db)
    runner_mod.process(db, analysis_id)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == "isolation unavailable"
    assert _payload_count(db) == 0


def _backdate(db: Session, analysis_id: UUID, seconds: int) -> None:
    for table in ("analysis", "analysis_event"):
        column = "id" if table == "analysis" else "analysis_id"
        db.execute(
            text(
                f"UPDATE {table} SET created_at = now() - make_interval(secs => :s) "
                f"WHERE {column} = :id"
            ),
            {"s": seconds, "id": analysis_id},
        )
    db.commit()


def test_reap_stuck_fails_old_running_jobs_only(db: Session) -> None:
    stuck_a = _job(db)  # each _job uses a new org: reaping works across orgs, like claim_next
    stuck_b = _job(db)
    fresh = _job(db)
    queued = enqueue(db, _org(db), InputType.EMAIL, None, b"q").id
    for analysis_id in (stuck_a, stuck_b, queued):
        _backdate(db, analysis_id, 3600)

    assert reap_stuck(db, older_than_s=120) == 2

    for analysis_id in (stuck_a, stuck_b):
        analysis = db.get(Analysis, analysis_id)
        assert analysis is not None and analysis.status == "failed"
        assert analysis.error == "worker stopped before finishing"
        assert db.get(AnalysisPayload, analysis_id) is None
        events = _events(db, analysis_id)
        assert events[-1].message == "failed"
        assert [e.seq for e in events] == list(range(1, len(events) + 1))
    for analysis_id, status in ((fresh, "running"), (queued, "queued")):
        analysis = db.get(Analysis, analysis_id)
        assert analysis is not None and analysis.status == status
        assert db.get(AnalysisPayload, analysis_id) is not None
    assert reap_stuck(db, older_than_s=120) == 0


def test_reap_stuck_uses_last_activity_not_creation(db: Session) -> None:
    analysis_id = _job(db)
    _backdate(db, analysis_id, 3600)
    db.add(AnalysisEvent(analysis_id=analysis_id, seq=3, message="started", progress=5))
    db.commit()  # a recent event: the job is still making progress
    assert reap_stuck(db, older_than_s=120) == 0


def test_job_queued_for_long_is_not_reaped_once_claimed(db: Session) -> None:
    analysis_id = enqueue(db, _org(db), InputType.EMAIL, None, b"q").id
    _backdate(db, analysis_id, 3600)  # waited an hour in the queue
    claimed = claim_next(db)
    assert claimed is not None and claimed.id == analysis_id
    assert reap_stuck(db, older_than_s=120) == 0  # the claim restarts the clock
    assert db.get(Analysis, analysis_id).status == "running"  # type: ignore[union-attr]
    assert db.get(AnalysisPayload, analysis_id) is not None


def test_job_reaped_mid_flight_is_not_resurrected(db_engine: Engine, db: Session) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)

    def reaped_while_running(
        engine: DetectionEngine, item: AnalysisInput, timeout_s: float
    ) -> EngineResult:
        with Session(db_engine) as other:  # another worker's reaper
            _backdate(other, analysis_id, 3600)
            assert reap_stuck(other, older_than_s=120) == 1
        return run_direct(engine, item, timeout_s)

    process(db, analysis_id, reaped_while_running)
    db.expire_all()
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == "worker stopped before finishing"
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
    assert _events(db, analysis_id)[-1].message == "failed"
    assert _payload_count(db) == 0


def test_event_written_elsewhere_does_not_collide(db_engine: Engine, db: Session) -> None:
    _only(FakeEngine("one"))
    analysis_id = _job(db)

    def writes_an_event(
        engine: DetectionEngine, item: AnalysisInput, timeout_s: float
    ) -> EngineResult:
        with Session(db_engine) as other:
            top = other.scalar(
                select(func.max(AnalysisEvent.seq)).where(AnalysisEvent.analysis_id == analysis_id)
            )
            other.add(
                AnalysisEvent(analysis_id=analysis_id, seq=(top or 0) + 1, message="x", progress=0)
            )
            other.commit()
        return run_direct(engine, item, timeout_s)

    process(db, analysis_id, writes_an_event)
    db.expire_all()
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "succeeded"
    seqs = [e.seq for e in _events(db, analysis_id)]
    assert seqs == list(range(1, len(seqs) + 1))


def test_claim_next_prefers_org_with_fewer_running(db: Session) -> None:
    busy, idle = _org(db), _org(db)
    enqueue(db, busy, InputType.EMAIL, None, b"1")
    assert claim_next(db) is not None  # busy now has one running analysis
    older = enqueue(db, busy, InputType.EMAIL, None, b"2").id
    newer = enqueue(db, idle, InputType.EMAIL, None, b"3").id
    got = claim_next(db)
    assert got is not None and got.id == newer
    got = claim_next(db)
    assert got is not None and got.id == older  # ties (one running each) go oldest first


def test_one_org_flood_does_not_starve_another(db_engine: Engine, db: Session) -> None:
    flood, other = _org(db), _org(db)
    flood_ids = {enqueue(db, flood, InputType.EMAIL, None, bytes([i])).id for i in range(10)}
    late = enqueue(db, other, InputType.EMAIL, None, b"late").id
    # Two workers claim while the first job is still running: the second gets the other org.
    with Session(db_engine) as w1, Session(db_engine) as w2:
        first, second = claim_next(w1), claim_next(w2)
        assert first is not None and first.id in flood_ids
        assert second is not None and second.id == late


def test_single_worker_round_robins_between_orgs(db: Session) -> None:
    flood, other = _org(db), _org(db)
    flood_ids = {enqueue(db, flood, InputType.EMAIL, None, bytes([i])).id for i in range(5)}
    late = enqueue(db, other, InputType.EMAIL, None, b"late").id
    order = []
    # One worker: each job finishes before the next claim, so no org ever has one running.
    while (job := claim_next(db)) is not None:
        order.append(job.id)
        job.status = "succeeded"
        db.commit()
    assert order[0] in flood_ids
    assert order[1] == late  # the org served longest ago goes next, not after the flood
    assert set(order[2:]) == flood_ids - {order[0]}


def test_claim_sets_started_at(db: Session) -> None:
    analysis = enqueue(db, _org(db), InputType.EMAIL, None, b"x")
    assert analysis.started_at is None
    claimed = claim_next(db)
    assert claimed is not None and claimed.started_at is not None


def _repo_job(db: Session, n: int, secret_at: int) -> UUID:
    files = {f"src/f{i:03d}.py": b"x = 1\n" for i in range(n)}
    files[f"src/f{secret_at:03d}.py"] = b'key = "AK' + b'IASYNTHETICTEST000"\n'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    analysis = enqueue(db, _org(db), InputType.REPOSITORY, "repo.zip", buf.getvalue())
    claimed = claim_next(db)
    assert claimed is not None and claimed.id == analysis.id
    return analysis.id


def _codebase_child(n: int, culprit: int, calls: list[tuple[str, float]]) -> Runner:
    """Crashes when it would read member `culprit`, else runs the engine in-process."""

    def child(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        if engine.name != "codebase":
            return run_direct(engine, item, timeout_s)
        calls.append((engine.name, timeout_s))
        m = item.members
        if m is None or (m.lo <= culprit < min(m.hi, n) and culprit not in m.exclude):
            raise EngineCrashed(-11)
        return run_direct(engine, item, timeout_s)

    return child


def test_codebase_crash_retries_without_the_crashing_file(db: Session) -> None:
    analysis_id = _repo_job(db, 10, secret_at=8)
    calls: list[tuple[str, float]] = []
    process(db, analysis_id, _codebase_child(10, 2, calls))
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "succeeded"
    rows = {f.rule_id: f.evidence for f in db.scalars(select(Finding))}
    assert "secret.aws_access_key" in rows
    assert rows["code.truncated"] == "Skipped: engine_crash 1"
    messages = [e.message for e in _events(db, analysis_id)]
    retries = messages.count("codebase engine crashed; retrying without some files")
    assert retries == len(calls) - 1 >= 2  # one event before each retry child
    first_retry = messages.index("codebase engine crashed; retrying without some files")
    assert messages[first_retry - 1] == "engine codebase started"
    assert "src" not in "".join(messages) and "f00" not in "".join(messages)
    assert {t for _, t in calls} == {Settings().analysis_timeout_seconds}  # fast children
    assert _payload_count(db) == 0


@pytest.mark.parametrize(
    ("exc", "error"),
    [(AnalysisTimeout(), "analysis timed out"), (IsolationUnavailable(), "isolation unavailable")],
)
def test_codebase_timeout_or_isolation_failure_is_not_retried(
    db: Session, exc: Exception, error: str
) -> None:
    analysis_id = _repo_job(db, 4, secret_at=0)
    calls = []

    def failing(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        if engine.name != "codebase":
            return run_direct(engine, item, timeout_s)
        calls.append(item.members)
        raise exc

    process(db, analysis_id, failing)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and (analysis.status, analysis.error) == ("failed", error)
    assert calls == [None]


def test_codebase_crash_that_cannot_be_isolated_fails_as_before(db: Session) -> None:
    analysis_id = _repo_job(db, 4, secret_at=0)

    def always(engine: DetectionEngine, item: AnalysisInput, timeout_s: float) -> EngineResult:
        if engine.name != "codebase":
            return run_direct(engine, item, timeout_s)
        raise EngineCrashed(-11)

    process(db, analysis_id, always)
    analysis = db.get(Analysis, analysis_id)
    assert analysis is not None and analysis.status == "failed"
    assert analysis.error == "engine codebase crashed"
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
    assert _payload_count(db) == 0
