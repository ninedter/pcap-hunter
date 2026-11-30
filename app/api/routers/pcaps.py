"""POST /api/v1/pcaps — submit a PCAP for analysis."""

from __future__ import annotations

import logging
import os
import pathlib
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError

from app.api.deps import get_queue, get_repo, get_settings, require_full_scope
from app.api.models import JobLinks, PcapSubmissionForm, PcapSubmissionResponse
from app.api.queue import JobSubmission, QueueFullError
from app.api.upload_stream import stream_capture_multipart
from app.database.models import Case, CaseStatus, Severity
from app.security.egress import EgressPolicy
from app.services.paths import DataPaths
from app.services.settings import RunSettings, effective_option_snapshot
from app.utils.config_manager import get_config_manager

router = APIRouter(prefix="/api/v1/pcaps", tags=["ingress"])
_UPLOAD_REQUEST_BODY = {
    "required": True,
    "content": {
        "multipart/form-data": {
            "schema": {
                "type": "object",
                "required": ["pcap"],
                "properties": {
                    "pcap": {"type": "string", "format": "binary"},
                    "name": {"type": "string"},
                    "tags": {"type": "string"},
                    "severity_hint": {"type": "string"},
                    "osint_enabled": {"type": "boolean", "default": False},
                    "egress_policy": {"type": "string", "enum": [policy.value for policy in EgressPolicy]},
                    "pyshark_packet_limit": {"type": "integer"},
                    "detection_profile": {"type": "string", "default": "default"},
                },
            }
        }
    },
}

UPLOADS_DIR_DEFAULT = DataPaths.resolve(environ={}).uploads
logger = logging.getLogger(__name__)


def _uploads_dir() -> pathlib.Path:
    """Upload root also used by the agent submission route."""
    path = DataPaths.resolve().uploads
    path.mkdir(parents=True, exist_ok=True)
    return path


def _cleanup_failed_submission(repo, case_id: str, out_path: pathlib.Path, *, case_created: bool) -> None:
    try:
        out_path.unlink(missing_ok=True)
    except Exception:
        logger.warning("Failed to remove rejected API upload %s", out_path, exc_info=True)
    if case_created:
        try:
            repo.delete_case(case_id)
        except Exception:
            logger.warning("Failed to remove rejected API case %s", case_id, exc_info=True)


@router.post(
    "", status_code=202, response_model=PcapSubmissionResponse, openapi_extra={"requestBody": _UPLOAD_REQUEST_BODY}
)
async def submit_pcap(
    request: Request,
    _scope=Depends(require_full_scope),
    repo=Depends(get_repo),
    settings=Depends(get_settings),
) -> PcapSubmissionResponse:
    case_id = uuid.uuid4().hex[:8]
    # The streaming parser creates this directory only after its request-size
    # preflight passes. Agent submission still uses _uploads_dir() to create it.
    out_path = DataPaths.resolve().uploads / f"{case_id}.pcap"
    try:
        captures, fields = await stream_capture_multipart(
            request,
            field_name="pcap",
            destination=lambda _index, _filename: out_path,
            max_files=1,
            max_file_bytes=settings.max_pcap_bytes,
            max_total_bytes=settings.max_pcap_bytes,
        )
    except HTTPException as exc:
        if exc.status_code == 413:
            raise HTTPException(
                status_code=413,
                detail={"code": "pcap_too_large", "detail": str(exc.detail)},
                headers=exc.headers,
            ) from exc
        if exc.status_code == 415 and exc.detail != "multipart_form_data_required":
            raise HTTPException(
                status_code=415,
                detail={"code": "pcap_invalid_format", "detail": str(exc.detail)},
                headers=exc.headers,
            ) from exc
        raise

    try:
        form = PcapSubmissionForm.model_validate(fields)
    except ValidationError as exc:
        out_path.unlink(missing_ok=True)
        raise HTTPException(status_code=422, detail=exc.errors()) from exc
    # API ingress defaults offline. The legacy osint_enabled=true field opts
    # into intelligence-only egress unless a policy was explicitly supplied.
    selected_policy = (
        form.egress_policy
        if "egress_policy" in form.model_fields_set
        else EgressPolicy.INTEL_ONLY
        if form.osint_enabled
        else EgressPolicy.OFFLINE
    )
    # The Integrations API has no LLM opt-in field. Preserve its existing
    # detector-only contract even if saved workbench settings enable LLMs.
    explicit: dict[str, object] = {"egress_policy": selected_policy.value, "llm_enabled": False}
    if "osint_enabled" in form.model_fields_set:
        explicit["osint_enabled"] = form.osint_enabled
    if form.pyshark_packet_limit is not None:
        explicit["pyshark_packet_limit"] = form.pyshark_packet_limit
    explicit["detection_profile"] = form.detection_profile
    try:
        saved = get_config_manager().load_saved()
    except (OSError, ValueError):
        logger.warning("Saved run settings unavailable; using environment and submission values")
        saved = {}
    try:
        run_settings = RunSettings.resolve(explicit=explicit, saved=saved, environ=os.environ)
    except ValueError as exc:
        out_path.unlink(missing_ok=True)
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    case = Case(
        id=case_id,
        title=form.name or captures[0].filename or f"api-{case_id}",
        status=CaseStatus.IN_PROGRESS,
        severity=Severity.from_str(form.severity_hint or "medium"),
        tags=form.parsed_tags(),
    )
    options = effective_option_snapshot(run_settings)
    case_created = False
    try:
        repo.create_case(case)
        case_created = True

        # Mark source as 'api'
        conn = repo._get_conn()
        try:
            conn.execute("UPDATE cases SET source='api' WHERE id=?", (case_id,))
            conn.commit()
        finally:
            conn.close()

        # Enqueue
        queue = get_queue()
        job_id = queue.enqueue(
            JobSubmission(
                case_id=case_id,
                pcap_path=str(out_path),
                options=options,
            )
        )
    except QueueFullError as exc:
        _cleanup_failed_submission(repo, case_id, out_path, case_created=case_created)
        raise HTTPException(status_code=503, detail="queue_full", headers={"Retry-After": "60"}) from exc
    except Exception:
        _cleanup_failed_submission(repo, case_id, out_path, case_created=case_created)
        raise

    return PcapSubmissionResponse(
        job_id=job_id,
        case_id=case_id,
        status="queued",
        links=JobLinks(
            status=f"/api/v1/jobs/{job_id}",
            result=f"/api/v1/jobs/{job_id}/result",
            case=f"/api/v1/cases/{case_id}",
        ),
    )
