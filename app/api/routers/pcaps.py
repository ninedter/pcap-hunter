"""POST /api/v1/pcaps — submit a PCAP for analysis."""

from __future__ import annotations

import logging
import os
import pathlib
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile

from app.api.deps import get_queue, get_repo, get_settings, require_full_scope
from app.api.models import JobLinks, PcapSubmissionForm, PcapSubmissionResponse
from app.api.queue import JobSubmission, QueueFullError
from app.api.validation import is_valid_pcap_magic
from app.database.models import Case, CaseStatus, Severity
from app.security.egress import EgressPolicy
from app.services.paths import DataPaths
from app.services.settings import RunSettings, effective_option_snapshot
from app.utils.config_manager import get_config_manager

router = APIRouter(prefix="/api/v1/pcaps", tags=["ingress"])

UPLOADS_DIR_DEFAULT = DataPaths.resolve(environ={}).uploads
logger = logging.getLogger(__name__)


def _uploads_dir() -> pathlib.Path:
    p = DataPaths.resolve().uploads
    p.mkdir(parents=True, exist_ok=True)
    return p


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


@router.post("", status_code=202, response_model=PcapSubmissionResponse)
async def submit_pcap(
    pcap: UploadFile = File(...),
    name: str | None = Form(default=None),
    tags: str | None = Form(default=None),
    severity_hint: str | None = Form(default=None),
    osint_enabled: bool | None = Form(default=None),
    egress_policy: EgressPolicy | None = Form(default=None),
    pyshark_packet_limit: int | None = Form(default=None),
    _scope=Depends(require_full_scope),
    repo=Depends(get_repo),
    settings=Depends(get_settings),
) -> PcapSubmissionResponse:
    # API ingress defaults to offline. The legacy osint_enabled=true form field
    # remains an explicit opt-in to intelligence-only egress.
    selected_policy = egress_policy or (EgressPolicy.INTEL_ONLY if osint_enabled is True else EgressPolicy.OFFLINE)
    # The Integrations API has no LLM opt-in field. Preserve its existing
    # detector-only contract even if a saved workbench setting enables LLMs.
    explicit: dict[str, object] = {"egress_policy": selected_policy.value, "llm_enabled": False}
    if osint_enabled is not None:
        explicit["osint_enabled"] = osint_enabled
    if pyshark_packet_limit is not None:
        explicit["pyshark_packet_limit"] = pyshark_packet_limit
    try:
        saved = get_config_manager().load_saved()
    except (OSError, ValueError):
        # An unreadable settings file must not make a local capture fail to
        # enter the queue. The worker will still report unavailable secrets.
        logger.warning("Saved run settings unavailable; using environment and submission values")
        saved = {}
    try:
        run_settings = RunSettings.resolve(
            explicit=explicit,
            saved=saved,
            environ=os.environ,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    case_id = uuid.uuid4().hex[:8]
    out_path = _uploads_dir() / f"{case_id}.pcap"

    # Stream to disk; check size + magic afterwards
    bytes_written = 0
    head = b""
    with out_path.open("wb") as f:
        while True:
            chunk = await pcap.read(1024 * 1024)
            if not chunk:
                break
            if not head:
                head = chunk[:8]
            bytes_written += len(chunk)
            if bytes_written > settings.max_pcap_bytes:
                f.close()
                out_path.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail="pcap_too_large")
            f.write(chunk)

    if not is_valid_pcap_magic(head):
        out_path.unlink(missing_ok=True)
        raise HTTPException(status_code=415, detail="pcap_invalid_format")

    # Create case
    # Explicit legacy osint_enabled=true still opts into intelligence egress
    # when no policy is supplied. An explicit policy is always the upper bound.
    policy = run_settings.options.egress_policy
    effective_osint = run_settings.options.osint_enabled
    form = PcapSubmissionForm(
        name=name,
        tags=tags,
        severity_hint=severity_hint,
        osint_enabled=effective_osint,
        egress_policy=policy,
        pyshark_packet_limit=pyshark_packet_limit,
    )
    case = Case(
        id=case_id,
        title=form.name or pcap.filename or f"api-{case_id}",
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
