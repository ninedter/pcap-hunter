"""Authenticated finding review and analyst benign dispositions."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.analysis.process_correlation import correlate_finding_processes
from app.api.deps import get_repo, require_full_scope
from app.contracts.ui import UiFindingsResponse, UiSuppressionCreated
from app.database.evidence_store import EvidenceStore

router = APIRouter(prefix="/api/v1/analyses", tags=["findings"])


class SuppressionRequest(BaseModel):
    """Mark a finding, entity, or detector+entity benign with a reason."""

    scope: Literal["finding", "entity", "detector_entity"]
    reason: str = Field(min_length=1, max_length=2000)
    entity_type: str | None = None
    entity_value: str | None = None
    expires_at: datetime | None = None


def finding_payload(repo, analysis_id: str, suppressed: bool | None = None, *, include_processes: bool = False) -> dict:
    """Read current dispositions without mutating the saved verdict blob."""
    analysis, snapshot_id = (
        EvidenceStore(repo).finding_analysis(analysis_id)
        if include_processes
        else (repo.get_analysis(analysis_id), None)
    )
    if analysis is None:
        raise HTTPException(status_code=404, detail="analysis_not_found")
    findings = [f for f in analysis.findings if suppressed is None or f.suppressed == suppressed]
    payload = {
        "analysis_id": analysis.id,
        "findings": [f.to_dict() for f in findings],
        "detector_versions": analysis.detector_versions,
        "detection_profile_hash": analysis.detection_profile_hash,
    }
    if include_processes:
        correlations = correlate_finding_processes(analysis.features or {}, findings, include_instances=True)
        if correlations["instances"] and snapshot_id is None:
            snapshot_id = EvidenceStore(repo).capture(
                analysis, provenance=(analysis.session_artifacts or {}).get("evidence_provenance")
            )["snapshot_id"]
        correlations["snapshot_id"] = snapshot_id
        payload["process_correlations"] = correlations
    return payload


def create_suppression(repo, analysis_id: str, finding_id: str, body: SuppressionRequest, actor: str) -> dict:
    """Validate target, then atomically save disposition and its audit receipt."""
    try:
        return repo.mark_finding_benign(
            analysis_id=analysis_id,
            finding_id=finding_id,
            scope=body.scope,
            reason=body.reason,
            actor=actor,
            entity_type=body.entity_type,
            entity_value=body.entity_value,
            expires_at=body.expires_at,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/{analysis_id}/findings", response_model=UiFindingsResponse)
def list_findings(
    analysis_id: str, suppressed: bool | None = None, _scope=Depends(require_full_scope), repo=Depends(get_repo)
):
    return finding_payload(repo, analysis_id, suppressed)


@router.post("/{analysis_id}/findings/{finding_id}/suppress", status_code=201, response_model=UiSuppressionCreated)
def suppress_finding(
    analysis_id: str,
    finding_id: str,
    body: SuppressionRequest,
    request: Request,
    _scope=Depends(require_full_scope),
    repo=Depends(get_repo),
):
    return create_suppression(repo, analysis_id, finding_id, body, getattr(request.state, "key_id", "api"))
