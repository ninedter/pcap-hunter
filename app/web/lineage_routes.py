"""Copy-ready lineage filters and bounded supporting-capture download."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from app.api.deps import get_repo, get_settings
from app.services.export_download import supporting_download
from app.services.lineage import (
    LineageError,
    LineageFilterResponse,
    LineageQuery,
    build_lineage_filters,
)

router = APIRouter(prefix="/api/ui", tags=["lineage"])


CaptureHash = Annotated[str | None, Query(pattern=r"^[0-9a-fA-F]{64}$")]


def _analysis_or_404(repo, analysis_id: str, capture_sha256: str | None):
    analysis = repo.get_analysis(analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="analysis_not_found")
    if capture_sha256 and capture_sha256.lower() != (analysis.pcap_hash or "").lower():
        raise HTTPException(status_code=409, detail="This analysis now refers to a different capture.")
    return analysis


@router.post("/analyses/{analysis_id}/lineage-filters", response_model=LineageFilterResponse)
def lineage_filters(
    analysis_id: str, query: LineageQuery, repo=Depends(get_repo), capture_sha256: CaptureHash = None
) -> LineageFilterResponse:
    """Build a tshark display filter and Zeek one-liners from validated fields."""
    analysis = _analysis_or_404(repo, analysis_id, capture_sha256)
    try:
        return build_lineage_filters(analysis, query)
    except LineageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/analyses/{analysis_id}/supporting.zip")
async def supporting_capture(
    request: Request, analysis_id: str, query: LineageQuery, repo=Depends(get_repo), capture_sha256: CaptureHash = None
) -> FileResponse:
    """Download the packets named by a validated filter, plus a manifest."""
    analysis = await run_in_threadpool(_analysis_or_404, repo, analysis_id, capture_sha256)

    def recheck() -> str:
        if not request.state.ui_session_valid():
            raise HTTPException(401, detail="ui_auth_required")
        return "ui"

    try:
        return await supporting_download(request, repo, analysis, query, "ui", recheck, get_settings().queue_depth)
    except LineageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
