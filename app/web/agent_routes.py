"""Local analyst controls for explicit agent grants and evidence inspection."""

from ipaddress import IPv4Address
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import Field

from app.agents.evidence import EvidenceService, analysis_ref
from app.agents.registry import AgentRegistry
from app.agents.routes import CreateAgent, EvidenceQuery, create_agent
from app.api.deps import get_repo
from app.contracts.ui import (
    UiAgentCreated,
    UiAgentGrantsResponse,
    UiDestinationProcesses,
    UiEvidenceDetail,
    UiEvidencePage,
    UiFrameCandidate,
    UiProcessDestinations,
)
from app.database.evidence_store import EvidenceStore
from app.web.state import process_map_rows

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


@router.get("/analyses/{analysis_id}/process-destinations", response_model=UiProcessDestinations)
def map_process_destinations(
    analysis_id: str,
    instance_key: str = Query(pattern=r"^[0-9a-f]{32}$"),
    protocol: str = Query("", max_length=64),
    snapshot_id: str = Query(pattern=r"^[0-9a-f]{64}$"),
    repo=Depends(get_repo),
):
    result = EvidenceStore(repo).process_destinations(analysis_id, snapshot_id, instance_key, protocol.upper())
    if result is None:
        raise HTTPException(404, "snapshot_not_found")
    evidence, osint = result
    return {**evidence, "mapped": process_map_rows(evidence["endpoints"], osint)}


@router.get(
    "/analyses/{analysis_id}/flows/{flow_id}/frames/{frame}/candidates/{index}", response_model=UiFrameCandidate
)
def frame_candidate(
    analysis_id: str,
    flow_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
    frame: Annotated[int, Path(ge=1, le=2**32 - 1)],
    index: Annotated[int, Path(ge=0)],
    snapshot_id: str = Query(pattern=r"^[0-9a-f]{64}$"),
    repo=Depends(get_repo),
):
    result = EvidenceStore(repo).frame_candidate(analysis_id, snapshot_id, flow_id, frame, index)
    if result is None:
        raise HTTPException(404, "frame_candidate_not_found")
    return result


class WorkbenchEvidenceQuery(EvidenceQuery):
    protocol: str | None = Field(default=None, max_length=64)
    kind: Literal["evidence", "flows"] = "evidence"
    endpoint: str | None = Field(default=None, max_length=512)
    process_key: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    instance_key: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


@router.get("/analyses/{analysis_id}/evidence", response_model=UiEvidencePage, response_model_exclude_unset=True)
def evidence(
    analysis_id: str, request: Request, query: Annotated[WorkbenchEvidenceQuery, Query()], repo=Depends(get_repo)
):
    analysis = analysis_ref(repo, analysis_id)
    if not analysis:
        raise HTTPException(404, "analysis_not_found")
    if len(request.query_params) != len(request.query_params.multi_items()):
        raise HTTPException(422, "duplicate_evidence_parameter")
    return UiEvidencePage.validate_kind(
        EvidenceService(repo).query(
            analysis, "local-analyst", include_processes=True, **query.model_dump(exclude_none=True)
        ),
        query.kind,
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
