"""Submit analyses and read their results and live progress.

Uploads are untrusted: they are held in memory only (never spooled to disk), never executed,
fetched or logged, and no error body echoes them. URLs are analysed as text, never fetched.
"""

import json
import logging
import posixpath
import unicodedata
from collections.abc import Iterator
from datetime import datetime
from time import monotonic, sleep
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, StrictStr, ValidationError
from python_multipart.multipart import File, create_form_parser
from sqlalchemy import case, select
from sqlalchemy.orm import Session

from tervon.api.deps import CurrentPrincipal, DbSession, Principal, require_role
from tervon.api.visitor import enforce_limit
from tervon.core.config import Settings
from tervon.db.models import Analysis, AnalysisEvent, Finding, Indicator
from tervon.db.scoping import scoped
from tervon.intake.archives import UnsafeArchive, UploadTooLarge, read_zip_safely
from tervon.intake.detect import detect_input_type
from tervon.intake.types import InputType
from tervon.limits import SEVERITIES
from tervon.services.audit import audit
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


class AnalysisList(BaseModel):
    items: list[AnalysisSummary]


class _TextIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: StrictStr | None = None
    text: StrictStr | None = None


def _clean_filename(raw: bytes | None) -> str | None:
    """Base name only, no control/format (bidi) characters, at most 255 chars. Never a path."""
    if raw is None:
        return None
    name = raw.decode("utf-8", errors="replace").replace("\\", "/")
    name = posixpath.basename(name)
    name = "".join(c for c in name if unicodedata.category(c) not in ("Cc", "Cf"))
    return name.strip()[:_FILENAME_LEN] or None


async def _read_capped(request: Request, cap: int) -> bytes:
    """The request body, refusing (413) anything over `cap` bytes whatever Content-Length says."""
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > cap):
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


def _parse_json(body: bytes) -> tuple[bool, bytes]:
    """(is_url, data) from {"url": ...} or {"text": ...}."""
    try:
        parsed = _TextIn.model_validate_json(body)
    except ValidationError:  # its message echoes the input
        raise HTTPException(400, _BAD_BODY) from None
    if (parsed.url is None) == (parsed.text is None):
        raise HTTPException(400, _BAD_BODY)
    value = parsed.url.strip() if parsed.url is not None else parsed.text
    assert value is not None
    return parsed.url is not None, value.encode()


def _classify(filename: str | None, data: bytes, is_url: bool, settings: Settings) -> InputType:
    """Detect the type and validate archives. Caller enforced the size limit first."""
    if data.startswith(_ZIP_MAGICS):
        try:
            read_zip_safely(
                data, settings.max_archive_files, settings.max_archive_uncompressed_bytes
            )
        except (UnsafeArchive, UploadTooLarge):  # never log or return its cause: names inside
            raise HTTPException(400, _BAD_ARCHIVE) from None
    return InputType.URL if is_url else detect_input_type(filename, data)


def _store(
    db: Session,
    principal: Principal,
    settings: Settings,
    filename: str | None,
    data: bytes,
    is_url: bool,
) -> UUID:
    input_type = _classify(filename, data, is_url, settings)
    analysis = enqueue(db, principal.org_id, input_type, filename, data)
    audit(db, principal, "analysis.create", f"analysis:{analysis.id}")
    db.commit()
    return analysis.id


@router.post("", status_code=202)
async def submit_analysis(request: Request, principal: Submitter, db: DbSession) -> AnalysisCreated:
    settings: Settings = request.app.state.settings
    await run_in_threadpool(enforce_limit, request, db, "analysis", settings.hourly_analysis_limit)
    # Size cap before any parsing: a zip central directory can be a CPU/memory bomb.
    body = await _read_capped(request, settings.max_upload_bytes + _MULTIPART_SLACK)
    content_type = request.headers.get("content-type", "")
    media_type = content_type.partition(";")[0].strip().lower()
    filename, is_url = None, False
    if media_type == "multipart/form-data":
        filename, data = _parse_multipart(content_type, body)
    elif media_type == "application/json":
        is_url, data = _parse_json(body)
    else:
        raise HTTPException(415, _BAD_BODY)
    del body
    if not data:
        raise HTTPException(400, "Empty input")
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, _TOO_LARGE)
    analysis_id = await run_in_threadpool(_store, db, principal, settings, filename, data, is_url)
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
    findings = db.scalars(
        scoped(select(Finding), Finding, principal.org_id)
        .where(Finding.analysis_id == analysis_id)
        .order_by(rank.desc(), Finding.id)
        .limit(_MAX_ITEMS)
    )
    indicators = db.scalars(
        scoped(select(Indicator), Indicator, principal.org_id)
        .where(Indicator.analysis_id == analysis_id)
        .order_by(Indicator.kind, Indicator.value)
        .limit(_MAX_ITEMS)
    )
    return AnalysisOut(
        **AnalysisSummary.model_validate(analysis).model_dump(),
        findings=[FindingOut.model_validate(f) for f in findings],
        indicators=[IndicatorOut.model_validate(i) for i in indicators],
    )


def _frame(event: Literal["progress", "end"], data: dict[str, Any], seq: int | None = None) -> str:
    # json.dumps escapes newlines, so data can never break out of its frame.
    head = f"id: {seq}\n" if seq is not None else ""
    return f"{head}event: {event}\ndata: {json.dumps(data)}\n\n"


def _start_seq(request: Request, after: int | None) -> int:
    if after is not None:
        return after
    last = request.headers.get("last-event-id", "")
    return int(last) if last.isdigit() and len(last) < 10 else 0


@router.get("/{analysis_id}/events")
def analysis_events(
    analysis_id: UUID,
    request: Request,
    principal: CurrentPrincipal,
    db: DbSession,
    after: Annotated[int | None, Query(ge=0, le=1_000_000)] = None,
) -> StreamingResponse:
    """Server-Sent Events: one `progress` event per AnalysisEvent (id = seq), then `end`."""
    _get_owned(db, principal, analysis_id)
    db.close()  # no connection held while streaming; each poll below checks one out briefly
    settings: Settings = request.app.state.settings
    org_id, last = principal.org_id, _start_seq(request, after)

    def stream() -> Iterator[str]:
        nonlocal last
        now = monotonic()
        deadline = now + 2 * settings.analysis_timeout_seconds + 60
        last_sent = now
        while True:
            try:
                # Status first: once final, every event it wrote is already committed.
                row = db.scalar(
                    scoped(select(Analysis).where(Analysis.id == analysis_id), Analysis, org_id)
                )
                events = list(
                    db.scalars(
                        select(AnalysisEvent)
                        .where(AnalysisEvent.analysis_id == analysis_id, AnalysisEvent.seq > last)
                        .order_by(AnalysisEvent.seq)
                        .limit(_EVENT_BATCH)
                    )
                )
            finally:
                db.close()  # back to the pool between polls
            for e in events:
                yield _frame("progress", {"message": e.message, "progress": e.progress}, e.seq)
                last = e.seq
            now = monotonic()
            if events:
                last_sent = now
            if row is None:  # purged with its org
                return
            if len(events) < _EVENT_BATCH and (row.status in _FINAL or now >= deadline):
                yield _frame("end", {"status": row.status, "error": row.error})
                return
            if now - last_sent >= _KEEPALIVE_SECONDS:
                yield ": keep-alive\n\n"
                last_sent = now
            sleep(settings.sse_poll_seconds)

    headers = {"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
    return StreamingResponse(stream(), media_type="text/event-stream", headers=headers)
