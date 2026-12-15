import threading
from collections.abc import Iterator
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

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
from tervon.workers.queue import claim_next, enqueue
from tervon.workers.runner import process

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
    ) -> None:
        self.name = name
        self.findings = findings
        self.indicators = indicators
        self.boom = boom

    def analyze(self, item: AnalysisInput) -> EngineResult:
        if self.boom:
            raise RuntimeError(item.data.decode())  # the message echoes input content
        finding = FindingData(
            category="test", severity=Severity.LOW, evidence="e", explanation="x", remediation="r"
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

    def broken_runner(engine: DetectionEngine, item: AnalysisInput) -> EngineResult:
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
    assert messages[:3] == ["queued", "started", "indicators extracted"]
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
