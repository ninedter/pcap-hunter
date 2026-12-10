"""Integrations API: copy-ready lineage filters and supporting-capture export."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from app.api.auth import Scope
from app.api.deps import get_key_repo, get_repo, get_settings, require_full_scope
from app.api.key_auth import verify_credential
from app.services.export_download import supporting_download
from app.services.lineage import (
    LineageError,
    LineageFilterResponse,
    LineageQuery,
    build_lineage_filters,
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
async def supporting_capture(
    request: Request,
    analysis_id: str,
    query: LineageQuery,
    _scope=Depends(require_full_scope),
    repo=Depends(get_repo),
) -> FileResponse:
    """Download the packets named by a validated filter, plus a manifest."""
    analysis = await run_in_threadpool(_analysis_or_404, repo, analysis_id)

    def recheck() -> str:
        try:
            credential = verify_credential(
                request.headers.get("authorization"), get_settings(), get_key_repo(), Scope.FULL
            )
        except ValueError as exc:
            raise HTTPException(401, detail=str(exc), headers={"WWW-Authenticate": "Bearer"}) from exc
        except PermissionError as exc:
            raise HTTPException(403, detail="insufficient_scope") from exc
        return credential.api_key.id if credential.api_key else credential.source

    try:
        return await supporting_download(
            request, repo, analysis, query, request.state.key_id, recheck, get_settings().queue_depth
        )
    except LineageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
