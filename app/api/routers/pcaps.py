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
from app.security.egress import EgressKind, EgressPolicy, allows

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
                },
            }
        }
    },
}

UPLOADS_DIR_DEFAULT = pathlib.Path("data/api_uploads")
logger = logging.getLogger(__name__)


def _uploads_dir() -> pathlib.Path:
    """Upload root also used by the agent submission route."""
    path = pathlib.Path(os.environ.get("PCAP_HUNTER_API_UPLOADS_DIR", str(UPLOADS_DIR_DEFAULT)))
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
    out_path = pathlib.Path(os.environ.get("PCAP_HUNTER_API_UPLOADS_DIR", str(UPLOADS_DIR_DEFAULT))) / f"{case_id}.pcap"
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
    # Legacy osint_enabled=true opts into intelligence egress when no policy is
    # supplied. An explicit policy is always the upper bound.
    policy = (
        form.egress_policy
        if "egress_policy" in form.model_fields_set
        else EgressPolicy.INTEL_ONLY
        if form.osint_enabled
        else EgressPolicy.OFFLINE
    )
    effective_osint = ("osint_enabled" not in form.model_fields_set or form.osint_enabled) and allows(
        policy, EgressKind.OSINT
    )
    case = Case(
        id=case_id,
        title=form.name or captures[0].filename or f"api-{case_id}",
        status=CaseStatus.IN_PROGRESS,
        severity=Severity.from_str(form.severity_hint or "medium"),
        tags=form.parsed_tags(),
    )
    options = {
        "osint_enabled": effective_osint,
        "egress_policy": policy.value,
        "do_yara": True,
        "do_carve": True,
        "do_pyshark": True,
        "do_zeek": True,
        "pre_count": True,
        "pyshark_packet_limit": form.pyshark_packet_limit,
    }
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
