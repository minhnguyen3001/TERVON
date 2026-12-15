"""The sample gallery: synthetic inputs a visitor can analyse with one click.

A sample goes through the same intake path as an upload (role check, hourly limit, archive
check, type detection, queue). Ids are looked up in the loaded manifest, never used in paths.
"""

from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from tervon.api.deps import CurrentPrincipal, DbSession
from tervon.api.routes.analyses import AnalysisCreated, Submitter, intake_and_enqueue
from tervon.api.visitor import enforce_limit
from tervon.core.config import Settings
from tervon.samples.catalog import load_samples

router = APIRouter(prefix="/samples", tags=["samples"])


class SampleOut(BaseModel):
    id: str
    title: str
    description: str
    input_type: str
    synthetic: Literal[True] = True


@router.get("")
async def list_samples(principal: CurrentPrincipal, request: Request) -> list[SampleOut]:
    settings: Settings = request.app.state.settings
    samples = await run_in_threadpool(load_samples, settings.max_upload_bytes)
    return [
        SampleOut(**{k: getattr(s, k) for k in SampleOut.model_fields}) for s in samples.values()
    ]


@router.post("/{sample_id}/analyze", status_code=202)
async def analyze_sample(
    sample_id: str, request: Request, principal: Submitter, db: DbSession
) -> AnalysisCreated:
    settings: Settings = request.app.state.settings
    await run_in_threadpool(enforce_limit, request, db, "analysis", settings.hourly_analysis_limit)
    samples = await run_in_threadpool(load_samples, settings.max_upload_bytes)
    sample = samples.get(sample_id)
    if sample is None:  # fixed text: the id is never echoed
        raise HTTPException(404, "Sample not found")
    analysis_id = await run_in_threadpool(
        intake_and_enqueue, db, principal, settings, sample.filename, sample.data
    )
    return AnalysisCreated(id=analysis_id)
