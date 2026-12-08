"""Local analyst controls for explicit agent grants and evidence inspection."""

from ipaddress import IPv4Address

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.agents.evidence import EvidenceService, analysis_ref
from app.agents.registry import AgentRegistry
from app.agents.routes import CreateAgent, create_agent
from app.api.deps import get_repo
from app.contracts.ui import (
    UiAgentCreated,
    UiAgentGrantsResponse,
    UiDestinationProcesses,
    UiEvidenceDetail,
    UiEvidencePage,
)
from app.database.evidence_store import EvidenceStore

router = APIRouter(prefix="/api/ui", tags=["local agent settings"])


@router.get("/agents", response_model=UiAgentGrantsResponse)
def agents(repo=Depends(get_repo)):
    return {"items": AgentRegistry(repo).list()}


@router.post("/agents", status_code=201, response_model=UiAgentCreated)
def new_agent(body: CreateAgent, repo=Depends(get_repo)):
    registry = AgentRegistry(repo)
    result = create_agent(body, repo)
    registry.audit("local-analyst", "create_agent", None, 201, "local-ui")
    return result


@router.delete("/agents/{actor_id}", status_code=204)
def revoke_agent(actor_id: str, repo=Depends(get_repo)):
    registry = AgentRegistry(repo)
    registry.revoke(actor_id)
    registry.audit("local-analyst", "revoke_agent", None, 204, "local-ui")


@router.get("/analyses/{analysis_id}/destination-processes", response_model=UiDestinationProcesses)
def map_destination_processes(
    analysis_id: str, endpoint: IPv4Address, protocol: str = Query("", max_length=64), repo=Depends(get_repo)
):
    store = EvidenceStore(repo)
    result = store.destination_processes(analysis_id, str(endpoint), protocol.upper())
    if result is None:
        analysis = repo.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(404, "analysis_not_found")
        store.capture(analysis, provenance=(analysis.session_artifacts or {}).get("evidence_provenance"))
        result = store.destination_processes(analysis_id, str(endpoint), protocol.upper())
        if result is None:
            raise HTTPException(404, "snapshot_not_found")
    return result


@router.get("/analyses/{analysis_id}/evidence", response_model=UiEvidencePage, response_model_exclude_unset=True)
def evidence(analysis_id: str, request: Request, repo=Depends(get_repo)):
    analysis = analysis_ref(repo, analysis_id)
    if not analysis:
        raise HTTPException(404, "analysis_not_found")
    params = dict(request.query_params)
    kind = params.pop("kind", "evidence")
    limit = params.pop("limit", "100")
    if "include_processes" in params:
        raise HTTPException(422, "unknown_evidence_filter")
    if not limit.isdigit():
        raise HTTPException(422, "invalid_evidence_limit")
    return UiEvidencePage.validate_kind(
        EvidenceService(repo).query(
            analysis, "local-analyst", kind=kind, limit=int(limit), include_processes=True, **params
        ),
        kind,
    )


@router.get(
    "/analyses/{analysis_id}/evidence/{evidence_id}", response_model=UiEvidenceDetail, response_model_exclude_unset=True
)
def detail(analysis_id: str, evidence_id: str, snapshot_id: str = Query(max_length=64), repo=Depends(get_repo)):
    analysis = analysis_ref(repo, analysis_id)
    if not analysis:
        raise HTTPException(404, "analysis_not_found")
    return UiEvidenceDetail.model_validate(
        EvidenceService(repo).record(analysis, evidence_id, snapshot_id, include_processes=True)
    )
