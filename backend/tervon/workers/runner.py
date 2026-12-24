"""Run one claimed analysis: extract indicators, run the engines, save results, delete the input.

The input is untrusted: nothing derived from it (bytes, filename, exception messages, which may
echo it) goes into logs, events or Analysis.error. Those only get fixed phrases, engine names
and exception type names.

When the codebase child crashes (a file the parse sampling let through can take more memory
than the child has), without_crashing_files finds members that make it stop and runs it once
more without them, skipped and counted; see there.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from tervon.core.config import get_settings
from tervon.db.models import Analysis, AnalysisEvent, AnalysisPayload, Finding
from tervon.db.models import Indicator as IndicatorRow
from tervon.engines.base import (
    MAX_EXCLUDED,
    AnalysisInput,
    Engine,
    EngineResult,
    FindingData,
    MemberSelection,
)
from tervon.engines.codebase.files import clean_text, display_path
from tervon.engines.codebase.rules import RULES as CODE_RULES
from tervon.engines.phishing.rules import REMEDIATION, RULES
from tervon.engines.registry import engines_for
from tervon.intake.indicators import Indicator, extract_indicators
from tervon.intake.types import InputType
from tervon.limits import FINDING_LIMITS as LIMITS
from tervon.limits import MAX_PLAIN_CHARS
from tervon.workers.isolation import (
    AnalysisTimeout,
    EngineCrashed,
    IsolationUnavailable,
    run_isolated,
)

log = logging.getLogger(__name__)

# Runs one engine on one input; the third argument is the child's timeout in seconds.
Runner = Callable[[Engine, AnalysisInput, float], EngineResult]

RETRY_MESSAGE = "codebase engine crashed; retrying without some files"  # the event, fixed
MAX_RETRY_RUNS = 16  # extra child runs after a crash: count probe, probes, final run
MAX_CULPRITS = MAX_EXCLUDED  # members skipped because the child stopped on them

_FINAL = ("succeeded", "failed", "expired")
_TEXT_LEN = 500  # Analysis.error and AnalysisEvent.message
_KIND_LEN, _VALUE_LEN = 32, 2048  # Indicator.kind and Indicator.value


def run_direct(engine: Engine, item: AnalysisInput, timeout_s: float) -> EngineResult:
    """In-process, no isolation, no timeout: tests only."""
    return engine.analyze(item)


def run_configured(engine: Engine, item: AnalysisInput, timeout_s: float) -> EngineResult:
    """The worker's runner: the engine in a locked-down child, memory and mode from Settings."""
    s = get_settings()
    return run_isolated(engine.name, item, timeout_s, s.engine_memory_bytes, s.isolation_mode)


def without_crashing_files(
    engine: Engine,
    item: AnalysisInput,
    runner: Runner,
    on_retry: Callable[[], None],
    timeout_s: float,
) -> EngineResult:
    """After the codebase child crashed on `item`: find members that make it stop and return
    one normal run over all the others (the skipped ones are counted as engine_crash).

    Probe runs only answer "does this selection crash?"; nothing from them is kept. A count
    probe (an empty selection) gets the member count n. Then an adaptive binary search over a
    range known to crash: probe its first half; if that crashes, search it, else search the
    second half without probing it (it is taken to crash). The single member this ends on is a
    culprit. The final run over all members but the culprits is also the check: if it crashes
    too, the search starts again over [0, n) without the culprits found so far. One culprit in
    1,000 members costs 12 runs (count probe, 10 probes, final run). Gives up with
    EngineCrashed (the failure without this search) after MAX_RETRY_RUNS child runs, after
    2 x `timeout_s` seconds (each child gets at most what is left), when a child times out or
    isolation fails, or past MAX_CULPRITS culprits. `on_retry` runs before each child (the
    runner emits an AnalysisEvent, so the reaper sees activity)."""
    end = time.monotonic() + 2 * timeout_s
    runs = 0

    def run(selection: MemberSelection) -> EngineResult | None:
        """The run's result, or None when the child crashed."""
        nonlocal runs
        if runs >= MAX_RETRY_RUNS:
            raise EngineCrashed(None)
        runs += 1
        on_retry()
        left = end - time.monotonic()
        if left <= 0:
            raise EngineCrashed(None)
        try:
            return runner(engine, replace(item, members=selection), min(timeout_s, left))
        except EngineCrashed:  # also InvalidReply
            return None
        except (AnalysisTimeout, IsolationUnavailable):
            raise EngineCrashed(None) from None  # not a crash: do not guess, fail as before

    counted = run(MemberSelection(0, 0))
    if counted is None or not counted.members:
        raise EngineCrashed(None)
    n = counted.members
    culprits: list[int] = []
    while True:  # [0, n) without the culprits crashes
        lo, hi = 0, n
        while hi - lo > 1:
            mid = (lo + hi) // 2
            inside = tuple(c for c in culprits if lo <= c < mid)
            if run(MemberSelection(lo, mid, inside)) is None:
                hi = mid
            else:
                lo = mid  # taken to crash: the final run checks it
        if lo in culprits or len(culprits) >= MAX_CULPRITS:
            raise EngineCrashed(None)  # nothing new to skip, or too many
        culprits.append(lo)
        final = run(MemberSelection(0, n, tuple(sorted(culprits))))
        if final is not None:
            return final


class _EngineFailed(Exception):
    """Its message is fixed vocabulary plus the engine name; it goes into Analysis.error."""

    def __init__(self, name: str, exc: Exception) -> None:
        if isinstance(exc, AnalysisTimeout):
            message = "analysis timed out"
        elif isinstance(exc, IsolationUnavailable):
            message = "isolation unavailable"
        elif isinstance(exc, EngineCrashed):
            message = f"engine {name} crashed"
        else:
            message = f"engine {name} failed: {type(exc).__name__}"
        super().__init__(message)


class _NoLongerRunning(Exception):
    pass


_CODE_EVIDENCE = 200  # characters of a code excerpt kept (a finding on a file)
_SUMMARY_EVIDENCE = 400  # a code.* summary (no file): fixed words and counts, never cut short


def _cut(value: str | None, limit: int) -> str | None:
    return None if value is None else value[:limit]


def _trusted(engine_name: str, f: FindingData) -> FindingData | None:
    """The isolated child only picks which phishing or codebase rule fired, the evidence and
    (for code) the location; severity and wording come from the rules table here, and an
    unknown rule id is dropped."""
    if engine_name == "codebase":
        code_rule = CODE_RULES.get(f.rule_id or "")
        if code_rule is None:
            return None
        return replace(
            f,
            severity=code_rule.severity,
            cwe=code_rule.cwe,
            category=code_rule.category,
            explanation=code_rule.explanation,
            remediation=code_rule.remediation,
            plain=code_rule.plain,
            confidence=None,
            prediction=None,
            file_path=None if f.file_path is None else display_path(f.file_path),
            evidence=clean_text(  # the engine does this too
                f.evidence, _SUMMARY_EVIDENCE if f.file_path is None else _CODE_EVIDENCE
            ),
        )
    if engine_name != "phishing":
        return f
    rule = RULES.get(f.rule_id or "")
    if rule is None:
        return None
    return replace(
        f,
        category="phishing",
        severity=rule.severity,
        explanation=rule.explanation,
        remediation=REMEDIATION,
        plain=rule.plain,
        confidence=None,
    )


def _delete_payload(session: Session, analysis_id: UUID) -> None:
    session.rollback()
    session.execute(delete(AnalysisPayload).where(AnalysisPayload.analysis_id == analysis_id))
    session.commit()


def process(session: Session, analysis_id: UUID, runner: Runner = run_configured) -> None:
    """Never raises for a bad input or a bad engine: the analysis ends `failed` instead.
    The payload is deleted whatever happens."""
    analysis = session.get(Analysis, analysis_id)
    if analysis is None:  # purged with its org; the payload went with it (cascade)
        return
    if analysis.status in _FINAL:  # already done; drop any leftover input
        _delete_payload(session, analysis_id)
        return
    org_id = analysis.org_id

    def emit(
        message: str, progress: int, status: str | None = None, error: str | None = None
    ) -> None:
        # Lock and re-read the row: the reaper (which locks it too) may have finished this job
        # meanwhile. Under the lock the next seq cannot collide with the reaper's event.
        session.execute(
            select(Analysis)
            .where(Analysis.id == analysis_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if analysis.status != "running":
            raise _NoLongerRunning()
        seq = session.scalar(
            select(func.max(AnalysisEvent.seq)).where(AnalysisEvent.analysis_id == analysis_id)
        )
        progress = max(progress, analysis.progress)  # never goes backwards
        session.add(
            AnalysisEvent(
                analysis_id=analysis_id,
                seq=(seq or 0) + 1,
                message=message[:_TEXT_LEN],
                progress=progress,
            )
        )
        analysis.progress = progress
        if status is not None:
            analysis.status = status
            analysis.error = _cut(error, _TEXT_LEN)
        session.commit()

    try:
        payload = session.get(AnalysisPayload, analysis_id)
        if payload is None:
            emit("failed", 0, "failed", "input no longer available")
            return
        emit("started", 5)
        input_type = InputType(analysis.input_type)
        found = extract_indicators(input_type, analysis.filename, payload.data)
        item = AnalysisInput(input_type, analysis.filename, payload.data, tuple(found))
        emit("indicators extracted", 10)

        engines = engines_for(input_type)
        timeout = get_settings().analysis_timeout_seconds
        results: list[tuple[Engine, EngineResult]] = []
        indicators: dict[Indicator, None] = dict.fromkeys(found)
        for i, engine in enumerate(engines):
            progress = 10 + 80 * i // len(engines)
            emit(f"engine {engine.name} started", progress)
            try:
                try:
                    result = runner(engine, item, timeout)
                except EngineCrashed:
                    if engine.name != "codebase":
                        raise
                    log.warning("analysis %s: engine codebase crashed, retrying", analysis_id)
                    result = without_crashing_files(
                        engine, item, runner, partial(emit, RETRY_MESSAGE, progress), timeout
                    )
            except _NoLongerRunning:
                raise
            except Exception as exc:
                raise _EngineFailed(engine.name, exc) from None
            results.append((engine, result))
            indicators.update(dict.fromkeys(result.indicators))
            emit(f"engine {engine.name} finished", 10 + 80 * (i + 1) // len(engines))

        emit("saving results", 95)
        session.add_all(
            Finding(
                org_id=org_id,
                analysis_id=analysis_id,
                file_path=_cut(f.file_path, LIMITS["file_path"]),
                line_start=f.line_start,
                line_end=f.line_end,
                category=f.category[: LIMITS["category"]],
                cwe=_cut(f.cwe, LIMITS["cwe"]),
                severity=str(f.severity),
                prediction=_cut(f.prediction, LIMITS["prediction"]),
                confidence=f.confidence,
                evidence=f.evidence,
                explanation=f.explanation,
                remediation=f.remediation,
                rule_id=_cut(f.rule_id, LIMITS["rule_id"]),
                plain=_cut(f.plain, MAX_PLAIN_CHARS),
                engine=engine.name[: LIMITS["engine"]],
                engine_version=engine.version[: LIMITS["engine_version"]],
            )
            for engine, result in results
            for f in (_trusted(engine.name, raw) for raw in result.findings)
            if f is not None
        )
        session.add_all(
            IndicatorRow(
                org_id=org_id,
                analysis_id=analysis_id,
                kind=str(i.kind)[:_KIND_LEN],
                value=i.value[:_VALUE_LEN],
            )
            for i in indicators
        )
        emit("done", 100, "succeeded")
    except _NoLongerRunning:  # reaped or purged meanwhile: leave its final state alone
        log.warning("analysis %s: no longer running, results dropped", analysis_id)
    except Exception as exc:
        error = str(exc) if isinstance(exc, _EngineFailed) else "analysis failed"
        log.warning("analysis %s failed: %s", analysis_id, type(exc).__name__)
        try:
            session.rollback()
            emit("failed", 0, "failed", error)
        except Exception as record_exc:  # e.g. the org was purged meanwhile
            session.rollback()
            log.warning(
                "analysis %s: could not record failure: %s",
                analysis_id,
                type(record_exc).__name__,
            )
    finally:
        _delete_payload(session, analysis_id)
