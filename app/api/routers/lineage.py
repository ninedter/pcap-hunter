"""Integrations API: copy-ready lineage filters and supporting-capture export."""

from __future__ import annotations

import shutil

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from app.api.deps import get_repo, require_full_scope
from app.services.lineage import (
    LineageError,
    LineageFilterResponse,
    LineageQuery,
    build_lineage_filters,
    export_supporting_zip,
)

router = APIRouter(prefix="/api/v1", tags=["ingress"])


def _analysis_or_404(repo, analysis_id: str):
    analysis = repo.get_analysis(analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="analysis_not_found")
    return analysis


@router.post("/analyses/{analysis_id}/lineage-filters", response_model=LineageFilterResponse)
def lineage_filters(
    analysis_id: str,
    query: LineageQuery,
    _scope=Depends(require_full_scope),
    repo=Depends(get_repo),
) -> LineageFilterResponse:
    """Build a tshark display filter and Zeek one-liners from validated fields."""
    analysis = _analysis_or_404(repo, analysis_id)
    try:
        return build_lineage_filters(analysis, query)
    except LineageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/analyses/{analysis_id}/supporting.zip")
def supporting_capture(
    analysis_id: str,
    query: LineageQuery,
    _scope=Depends(require_full_scope),
    repo=Depends(get_repo),
) -> FileResponse:
    """Download the packets named by a validated filter, plus a manifest."""
    analysis = _analysis_or_404(repo, analysis_id)
    try:
        zip_path = export_supporting_zip(analysis, query)
    except LineageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return FileResponse(
        zip_path,
        media_type="application/zip",
        filename="supporting.zip",
        background=BackgroundTask(shutil.rmtree, zip_path.parent, ignore_errors=True),
    )
