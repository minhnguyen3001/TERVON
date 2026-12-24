"""Submit analyses and read their results and live progress.

Uploads are untrusted: they are held in memory only (never spooled to disk), never executed,
fetched or logged, and no error body echoes them. URLs are analysed as text, never fetched.
"""

import json
import logging
import posixpath
import threading
import unicodedata
from asyncio import sleep
from collections import Counter
from collections.abc import AsyncIterator, Callable
from datetime import datetime
from time import monotonic
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError, model_validator
from python_multipart.multipart import File, create_form_parser
from sqlalchemy import case, select
from sqlalchemy.orm import Session
from starlette.types import Receive, Scope, Send

from tervon.api.deps import CurrentPrincipal, DbSession, Principal, require_role
from tervon.api.visitor import enforce_limit
from tervon.core.config import Settings
from tervon.db.models import Analysis, AnalysisEvent, Finding, Indicator
from tervon.db.scoping import scoped
from tervon.intake.archives import UnsafeArchive, UploadTooLarge, read_zip_safely
from tervon.intake.detect import detect_input_type, looks_like_zip
from tervon.intake.types import InputType
from tervon.limits import SEVERITIES
from tervon.services.audit import audit
from tervon.verdict import (
    NO_RULE_MATCHED,
    NOTHING_ANALYSED,
    NOTHING_ANALYSED_RULE,
    SKIP_RULES,
    did_not_check,
    verdict,
)
from tervon.workers.queue import enqueue

router = APIRouter(prefix="/analyses", tags=["analyses"])

# The parser logs single bytes of malformed input in its warnings: keep them out of our logs.
logging.getLogger("python_multipart").setLevel(logging.CRITICAL)

Submitter = Annotated[Principal, Depends(require_role("owner", "admin", "analyst"))]

_MULTIPART_SLACK = 16 * 1024  # boundaries and part headers around the file
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_FINAL = ("succeeded", "failed", "expired")
_MAX_ITEMS = 1000  # findings / indicators returned per analysis
_EVENT_BATCH = 100
_KEEPALIVE_SECONDS = 15.0
_FILENAME_LEN = 255

_TOO_LARGE = "Upload too large"
_BAD_ARCHIVE = "Archive rejected: unsafe or malformed"
_BAD_BODY = "Expected a multipart field 'file' or a JSON body with one of 'url' or 'text'"
_BAD_PAGE = "Invalid page features"
_MAX_PAGE_FEATURES = 32 * 1024  # bytes of the page_features JSON as sent (compact)
_MAX_PAGE_URL = 2048  # longer tokens are never extracted as indicators
_MAX_LINKS = 1_000_000


class AnalysisCreated(BaseModel):
    id: UUID


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    engine: str
    engine_version: str
    severity: str
    category: str
    cwe: str | None
    prediction: str | None
    confidence: float | None
    evidence: str
    explanation: str
    remediation: str
    rule_id: str | None
    plain: str | None
    file_path: str | None
    line_start: int | None
    line_end: int | None


class IndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    kind: str
    value: str


class AnalysisSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    status: str
    progress: int
    input_type: str
    filename: str | None
    created_at: datetime
    error: str | None


class AnalysisOut(AnalysisSummary):
    findings: list[FindingOut]
    indicators: list[IndicatorOut]
    # True when there were more than _MAX_ITEMS rows and only the first ones are listed.
    findings_truncated: bool
    indicators_truncated: bool
    # Null until the analysis succeeded. See tervon.verdict and the README.
    verdict: str | None
    verdict_summary: str | None
    did_not_check: list[str]


class AnalysisList(BaseModel):
    items: list[AnalysisSummary]


class _PageForm(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    method: Literal["get", "post"]
    action_same_registered_domain: bool
    action_scheme: Literal["http", "https", "other"]
    has_password_field: bool
    field_types: list[
        Literal["text", "password", "email", "tel", "hidden", "search", "number", "other"]
    ] = Field(max_length=20)


class PageFeatures(BaseModel):
    """Derived page metadata from the Chrome plug-in: no title, text or URLs, by schema."""

    model_config = ConfigDict(extra="forbid", strict=True)

    forms: list[_PageForm] = Field(max_length=20)
    link_count: int = Field(ge=0, le=_MAX_LINKS)
    external_link_count: int = Field(ge=0, le=_MAX_LINKS)
    has_hidden_frame: bool

    @model_validator(mode="before")
    @classmethod
    def _size_cap(cls, data: Any) -> Any:
        if len(json.dumps(data, separators=(",", ":"))) > _MAX_PAGE_FEATURES:
            raise ValueError("page features too large")
        return data

    @model_validator(mode="after")
    def _external_within_total(self) -> Self:
        if self.external_link_count > self.link_count:
            raise ValueError("more external links than links")
        return self


class _TextIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: StrictStr | None = None
    text: StrictStr | None = None
    page_features: PageFeatures | None = None


def _clean_filename(raw: bytes | None) -> str | None:
    """Base name only, no control/format (bidi) characters, at most 255 chars. Never a path."""
    if raw is None:
        return None
    name = raw.decode("utf-8", errors="replace").replace("\\", "/")
    name = posixpath.basename(name)
    name = "".join(c for c in name if unicodedata.category(c) not in ("Cc", "Cf"))
    name = name.strip()[:_FILENAME_LEN]
    return None if name in ("", ".", "..") else name


async def _read_capped(request: Request, cap: int) -> bytes:
    """The request body, refusing (413) anything over `cap` bytes whatever Content-Length says."""
    declared = request.headers.get("content-length")
    if declared is not None:
        # isascii: str.isdigit() accepts "²", which int() rejects.
        if not (declared.isascii() and declared.isdigit()) or len(declared) > 18:
            raise HTTPException(400, "Invalid Content-Length")
        if int(declared) > cap:
            raise HTTPException(413, _TOO_LARGE)
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > cap:
            raise HTTPException(413, _TOO_LARGE)
    return bytes(body)


def _parse_multipart(content_type: str, body: bytes) -> tuple[str | None, bytes]:
    files: list[File] = []
    # Every part fits in memory (the body is already capped): nothing is spooled to disk.
    config = {"MAX_MEMORY_FILE_SIZE": len(body) + 1, "MAX_BODY_SIZE": len(body)}
    try:
        parser = create_form_parser(
            {"Content-Type": content_type.encode("latin-1")}, None, files.append, config
        )
        parser.write(body)
        parser.finalize()
    except Exception:  # parser messages may quote the input: fixed message only
        raise HTTPException(400, "Malformed multipart body") from None
    upload = next((f for f in files if f.field_name == b"file"), None)
    if upload is None:
        raise HTTPException(400, _BAD_BODY)
    upload.file_object.seek(0)
    return _clean_filename(upload.file_name), upload.file_object.read()


def _parse_json(body: bytes) -> tuple[InputType | None, bytes]:
    """(forced type, data) from {"url": ...}, {"text": ...} or {"url": ..., "page_features": ...}.
    A page is stored as canonical JSON {"features", "url"}; the URL is never fetched."""
    try:
        parsed = _TextIn.model_validate_json(body)
    except ValidationError as exc:  # its message echoes the input: fixed messages only
        if any(e["loc"][:1] == ("page_features",) for e in exc.errors(include_input=False)):
            raise HTTPException(400, _BAD_PAGE) from None
        raise HTTPException(400, _BAD_BODY) from None
    if (parsed.url is None) == (parsed.text is None):
        raise HTTPException(400, _BAD_BODY)
    if "page_features" in parsed.model_fields_set:
        url = (parsed.url or "").strip()
        if parsed.page_features is None:
            raise HTTPException(400, _BAD_PAGE)
        if not url or len(url) > _MAX_PAGE_URL:
            raise HTTPException(400, _BAD_BODY)
        page = {"features": parsed.page_features.model_dump(), "url": url}
        canonical = json.dumps(page, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return InputType.PAGE, canonical.encode()
    if parsed.url is not None:
        return InputType.URL, parsed.url.strip().encode()
    assert parsed.text is not None
    return None, parsed.text.encode()


def _classify(
    filename: str | None, data: bytes, forced: InputType | None, settings: Settings
) -> InputType:
    """Detect the type and validate archives. Caller enforced the size limit first."""
    # Magic bytes catch corrupt zips; looks_like_zip catches what detection itself would open
    # (zipfile accepts junk before the archive), so nothing is typed by an unchecked archive.
    if data.startswith(_ZIP_MAGICS) or looks_like_zip(data):
        try:
            read_zip_safely(
                data, settings.max_archive_files, settings.max_archive_uncompressed_bytes
            )
        except (UnsafeArchive, UploadTooLarge):  # never log or return its cause: names inside
            raise HTTPException(400, _BAD_ARCHIVE) from None
    return forced or detect_input_type(filename, data)


def intake_and_enqueue(
    db: Session,
    principal: Principal,
    settings: Settings,
    filename: str | None,
    data: bytes,
    forced: InputType | None = None,
) -> UUID:
    """The one intake path (uploads and samples): size limit, archive check, type detection,
    queue, audit. CPU-bound: call it from the thread pool, never on the event loop."""
    if not data:
        raise HTTPException(400, "Empty input")
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, _TOO_LARGE)
    input_type = _classify(filename, data, forced, settings)
    analysis = enqueue(db, principal.org_id, input_type, filename, data)
    audit(db, principal, "analysis.create", f"analysis:{analysis.id}")
    db.commit()
    return analysis.id


def _store(
    db: Session, principal: Principal, settings: Settings, content_type: str, body: bytes
) -> UUID:
    """Parse an upload body, then intake it. Runs in the thread pool."""
    media_type = content_type.partition(";")[0].strip().lower()
    filename, forced = None, None
    if media_type == "multipart/form-data":
        filename, data = _parse_multipart(content_type, body)
    elif media_type == "application/json":
        forced, data = _parse_json(body)
    else:
        raise HTTPException(415, _BAD_BODY)
    del body
    return intake_and_enqueue(db, principal, settings, filename, data, forced)


@router.post("", status_code=202)
async def submit_analysis(request: Request, principal: Submitter, db: DbSession) -> AnalysisCreated:
    settings: Settings = request.app.state.settings
    await run_in_threadpool(enforce_limit, request, db, "analysis", settings.hourly_analysis_limit)
    # Size cap before any parsing: a zip central directory can be a CPU/memory bomb.
    body = await _read_capped(request, settings.max_upload_bytes + _MULTIPART_SLACK)
    content_type = request.headers.get("content-type", "")
    analysis_id = await run_in_threadpool(_store, db, principal, settings, content_type, body)
    return AnalysisCreated(id=analysis_id)


@router.get("")
def list_analyses(
    principal: CurrentPrincipal,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> AnalysisList:
    stmt = select(Analysis).order_by(Analysis.created_at.desc(), Analysis.id.desc())
    rows = db.scalars(scoped(stmt, Analysis, principal.org_id).limit(limit).offset(offset))
    return AnalysisList(items=[AnalysisSummary.model_validate(a) for a in rows])


def _get_owned(db: Session, principal: Principal, analysis_id: UUID) -> Analysis:
    stmt = scoped(select(Analysis).where(Analysis.id == analysis_id), Analysis, principal.org_id)
    analysis = db.scalar(stmt)
    if analysis is None:  # another org's id looks exactly like a missing one
        raise HTTPException(404, "Analysis not found")
    return analysis


@router.get("/{analysis_id}")
def get_analysis(analysis_id: UUID, principal: CurrentPrincipal, db: DbSession) -> AnalysisOut:
    analysis = _get_owned(db, principal, analysis_id)
    rank = case({s: i for i, s in enumerate(SEVERITIES)}, value=Finding.severity)
    # One extra row probes whether the list was cut at the cap.
    findings = db.scalars(
        scoped(select(Finding), Finding, principal.org_id)
        .where(Finding.analysis_id == analysis_id)
        .order_by(rank.desc(), Finding.id)
        .limit(_MAX_ITEMS + 1)
    ).all()
    indicators = db.scalars(
        scoped(select(Indicator), Indicator, principal.org_id)
        .where(Indicator.analysis_id == analysis_id)
        .order_by(Indicator.kind, Indicator.value)
        .limit(_MAX_ITEMS + 1)
    ).all()
    done = analysis.status == "succeeded"
    result, summary, skipped = None, None, False
    if done:
        # Over every finding, not just the capped list above.
        pairs = db.execute(
            scoped(select(Finding.engine, Finding.severity), Finding, principal.org_id).where(
                Finding.analysis_id == analysis_id
            )
        )
        marks = set(
            db.scalars(
                scoped(select(Finding.rule_id), Finding, principal.org_id)
                .where(
                    Finding.analysis_id == analysis_id,
                    Finding.rule_id.in_((*SKIP_RULES, NOTHING_ANALYSED_RULE)),
                )
                .distinct()
            )
        )
        skipped = bool(marks - {NOTHING_ANALYSED_RULE})
        result = verdict(
            [(engine, sev) for engine, sev in pairs],
            analysis.input_type,
            nothing_analysed=NOTHING_ANALYSED_RULE in marks,
        )
        top_plain = db.scalar(
            scoped(select(Finding.plain), Finding, principal.org_id)
            .where(
                Finding.analysis_id == analysis_id,
                Finding.engine.in_(("phishing", "codebase")),  # plain pinned to a rules table
                Finding.plain.is_not(None),
            )
            .order_by(rank.desc(), Finding.id)
            .limit(1)
        )
        # The clean result always carries the required sentence, never a finding's text.
        if result == "no_rule_matched":
            summary = NO_RULE_MATCHED
        elif result == "nothing_analysed":
            summary = NOTHING_ANALYSED
        else:
            summary = top_plain
    return AnalysisOut(
        **AnalysisSummary.model_validate(analysis).model_dump(),
        verdict=result,
        verdict_summary=summary,
        did_not_check=list(did_not_check(analysis.input_type, skipped)) if done else [],
        findings=[FindingOut.model_validate(f) for f in findings[:_MAX_ITEMS]],
        indicators=[IndicatorOut.model_validate(i) for i in indicators[:_MAX_ITEMS]],
        findings_truncated=len(findings) > _MAX_ITEMS,
        indicators_truncated=len(indicators) > _MAX_ITEMS,
    )


def _frame(event: Literal["progress", "end"], data: dict[str, Any], seq: int | None = None) -> str:
    # json.dumps escapes newlines, so data can never break out of its frame.
    head = f"id: {seq}\n" if seq is not None else ""
    return f"{head}event: {event}\ndata: {json.dumps(data)}\n\n"


def _start_seq(request: Request, after: int | None) -> int:
    if after is not None:
        return after
    last = request.headers.get("last-event-id", "")
    if last.isascii() and last.isdigit() and len(last) <= 18:  # "²" is a digit to isdigit()
        return int(last)
    return 0


class StreamSlots:
    """Counts open event streams per principal and in total (process memory)."""

    def __init__(self, per_principal: int, total: int) -> None:
        self._per_principal, self._total = per_principal, total
        self._open: Counter[UUID] = Counter()
        self._lock = threading.Lock()

    def acquire(self, key: UUID) -> bool:
        with self._lock:
            if self._open[key] >= self._per_principal or self._open.total() >= self._total:
                return False
            self._open[key] += 1
            return True

    def releaser(self, key: UUID) -> Callable[[], None]:
        """A release for one acquired slot that is safe to call any number of times."""
        done = False

        def release() -> None:
            nonlocal done
            with self._lock:
                if done:
                    return
                done = True
                self._open[key] -= 1
                if self._open[key] <= 0:
                    del self._open[key]

        return release

    def active(self) -> int:
        with self._lock:
            return self._open.total()


class SlotStreamingResponse(StreamingResponse):
    """Releases its stream slot when the ASGI call ends for any reason. The generator's own
    `finally` is not enough: Starlette sends the response start before first reading the
    generator, and closing a never-started async generator skips its `finally`."""

    def __init__(
        self, content: AsyncIterator[str], release: Callable[[], None], **kwargs: Any
    ) -> None:
        super().__init__(content, **kwargs)
        self._release = release

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._release()


def _poll(
    db: Session, org_id: UUID, analysis_id: UUID, last: int
) -> tuple[tuple[str, str | None] | None, list[tuple[int, str, int]]]:
    """One short DB visit: (status, error) or None if gone, then events after `last`."""
    try:
        # Status first: once final, every event it wrote is already committed.
        analysis = db.scalar(
            scoped(select(Analysis).where(Analysis.id == analysis_id), Analysis, org_id)
        )
        state = None if analysis is None else (analysis.status, analysis.error)
        events = [
            (e.seq, e.message, e.progress)
            for e in db.scalars(
                select(AnalysisEvent)
                .where(AnalysisEvent.analysis_id == analysis_id, AnalysisEvent.seq > last)
                .order_by(AnalysisEvent.seq)
                .limit(_EVENT_BATCH)
            )
        ]
        return state, events
    finally:
        db.close()  # back to the pool between polls


def _open_stream(db: Session, principal: Principal, analysis_id: UUID) -> None:
    try:
        _get_owned(db, principal, analysis_id)
    finally:
        db.close()  # no connection held while streaming


@router.get("/{analysis_id}/events")
async def analysis_events(
    analysis_id: UUID,
    request: Request,
    principal: CurrentPrincipal,
    db: DbSession,
    after: Annotated[int | None, Query(ge=0, le=1_000_000)] = None,
) -> StreamingResponse:
    """Server-Sent Events: one `progress` event per AnalysisEvent (id = seq), then `end`.
    Waits between polls on the event loop, so an idle stream holds no worker thread."""
    await run_in_threadpool(_open_stream, db, principal, analysis_id)
    settings: Settings = request.app.state.settings
    slots: StreamSlots = request.app.state.sse_slots
    org_id, last = principal.org_id, _start_seq(request, after)
    # Last step before handing over: from here SlotStreamingResponse owns the release.
    if not slots.acquire(principal.user_id):
        raise HTTPException(429, "Too many open event streams", headers={"Retry-After": "5"})
    release = slots.releaser(principal.user_id)

    async def stream() -> AsyncIterator[str]:
        nonlocal last
        try:
            now = monotonic()
            deadline = now + 2 * settings.analysis_timeout_seconds + 60
            last_sent = now
            while True:
                state, events = await run_in_threadpool(_poll, db, org_id, analysis_id, last)
                for seq, message, progress in events:
                    yield _frame("progress", {"message": message, "progress": progress}, seq)
                    last = seq
                now = monotonic()
                if events:
                    last_sent = now
                if state is None:  # purged with its org
                    return
                status, error = state
                if len(events) < _EVENT_BATCH and (status in _FINAL or now >= deadline):
                    yield _frame("end", {"status": status, "error": error})
                    return
                if now - last_sent >= _KEEPALIVE_SECONDS:
                    yield ": keep-alive\n\n"
                    last_sent = now
                await sleep(settings.sse_poll_seconds)
        finally:  # free the slot as soon as the stream ends (the response's release is a no-op)
            release()

    headers = {"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
    return SlotStreamingResponse(stream(), release, media_type="text/event-stream", headers=headers)
