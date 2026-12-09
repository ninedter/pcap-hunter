"""Idempotent offline capture submission under persisted agent quotas."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import uuid

from fastapi import Depends, HTTPException, Request

from app.agents.registry import AgentRegistry, canonical, digest, utcnow
from app.agents.routes import actor, idempotency_key, receipt, router
from app.api.deps import get_queue, get_repo, get_settings
from app.api.routers.pcaps import _uploads_dir
from app.api.upload_stream import stream_capture_multipart
from app.database.models import JobKind
from app.detectors.profiles import load_detection_profile
from app.utils.config_manager import get_config_manager

logger = logging.getLogger(__name__)
_upload_slot = asyncio.Semaphore(1)


_CAPTURE_BODY = {
    "required": True,
    "content": {
        "multipart/form-data": {
            "schema": {
                "type": "object",
                "required": ["pcap"],
                "additionalProperties": False,
                "properties": {"pcap": {"type": "string", "format": "binary"}},
            }
        }
    },
}


def _check_capacity(conn, principal, bucket):
    used = conn.execute(
        "SELECT count FROM agent_usage WHERE actor=? AND bucket=?", (principal["id"], bucket)
    ).fetchone()
    if used and used[0] >= principal["daily_submissions"]:
        raise HTTPException(429, "agent_submission_budget_exhausted")
    active = conn.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
    if active >= get_settings().queue_depth:
        raise HTTPException(503, "queue_full", headers={"Retry-After": "60"})


@router.post("/agent/captures", status_code=202, openapi_extra={"requestBody": _CAPTURE_BODY})
async def submit(request: Request, principal=Depends(actor), repo=Depends(get_repo)):
    AgentRegistry.require(principal, "captures:submit")
    if set(request.query_params):
        raise HTTPException(422, "agent_submissions_are_offline")
    key = idempotency_key(request)
    registry = AgentRegistry(repo)
    if _upload_slot.locked():
        raise HTTPException(503, "upload_busy", headers={"Retry-After": "1"})
    async with _upload_slot:
        with registry.connection() as conn:
            if not conn.execute(
                "SELECT 1 FROM agent_retries WHERE actor=? AND key=?", (principal["id"], key)
            ).fetchone():
                _check_capacity(conn, principal, "captures:" + utcnow().date().isoformat())
        maximum = min(get_settings().max_pcap_bytes, 100 * 1024 * 1024)
        filename = _uploads_dir() / ("agent_" + uuid.uuid4().hex + ".pcap")
        try:
            async with asyncio.timeout(get_settings().upload_timeout_seconds):
                captures, _ = await stream_capture_multipart(
                    request,
                    field_name="pcap",
                    destination=lambda *_: filename,
                    max_files=1,
                    max_total_bytes=maximum,
                    max_file_bytes=maximum,
                    allow_fields=False,
                )
        except TimeoutError as exc:
            raise HTTPException(408, "upload_timeout") from exc
        except HTTPException as exc:
            if exc.status_code == 413:
                raise HTTPException(413, "pcap_too_large") from exc
            if exc.status_code == 415 and exc.detail != "multipart_form_data_required":
                raise HTTPException(415, "pcap_invalid_format") from exc
            raise
        retained = False
        try:
            with filename.open("rb") as capture:
                file_hash = await asyncio.to_thread(hashlib.file_digest, capture, "sha256")
            result, retained = _admit_capture(
                registry, principal, key, filename, captures[0].size, file_hash.hexdigest()
            )
        finally:
            if not retained:
                try:
                    filename.unlink(missing_ok=True)
                except OSError:
                    # Admission has decided the response (a replay, a conflict or an error). A spare
                    # upload left behind is removed by upload retention, so cleanup cannot change it.
                    logger.warning("Could not remove an unadmitted agent upload %s", filename.name, exc_info=True)
    try:
        job = repo.get_job(result["job_id"])
        if job and job.status.value == "queued":
            get_queue().dispatch(job.id)
    except Exception:
        # Admission committed the job and its receipt, so this request was accepted. Staging here is
        # only a head start: the broker stages every queued agent job on its next pass.
        logger.warning("Agent job %s is queued; the broker will stage it", result["job_id"], exc_info=True)
    return receipt(request, result)


def _admit_capture(registry, principal, key, filename, size, file_digest):
    fingerprint = digest([file_digest, size])
    retained = False
    now = utcnow().isoformat()
    options = {
        "schema_version": 1,
        "osint_enabled": False,
        "llm_enabled": False,
        "do_yara": True,
        "do_carve": True,
        "do_pyshark": True,
        "do_zeek": True,
        "pre_count": True,
        "pyshark_packet_limit": 200000,
        "_agent_id": principal["id"],
        "_max_wall_seconds": 600,
    }
    with registry.connection(write=True) as conn:
        result = registry.retry(conn, principal["id"], key, "capture", fingerprint)
        if result is None:
            try:
                saved = get_config_manager().load_saved()
                profile_name = saved.get("cfg_detection_profile") or os.getenv(
                    "PCAP_HUNTER_DETECTION_PROFILE", "default"
                )
                options["detection_profile"] = load_detection_profile(str(profile_name)).name
            except (OSError, ValueError) as exc:
                raise HTTPException(422, "invalid_detection_profile") from exc
            bucket = "captures:" + now[:10]
            _check_capacity(conn, principal, bucket)
            case_id, job_id = uuid.uuid4().hex[:12], "j_" + uuid.uuid4().hex[:16]
            conn.execute(
                "INSERT INTO cases(id,title,status,severity,source) VALUES (?,?,'in_progress','medium','agent')",
                (case_id, "Agent capture " + case_id),
            )
            conn.execute(
                "INSERT INTO jobs(id,case_id,pcap_path,options_json,kind,status,submitted_at) "
                "VALUES (?,?,?,?,?,'queued',?)",
                (job_id, case_id, str(filename), canonical(options), JobKind.AGENT_ANALYSIS.value, now),
            )
            current = conn.execute(
                "SELECT cases,revoked,expires_at FROM agent_keys WHERE id=?", (principal["id"],)
            ).fetchone()
            if current["revoked"] or current["expires_at"] <= utcnow().isoformat():
                raise HTTPException(401, "invalid_agent_key")
            grants = sorted(set(json.loads(current["cases"])) | {case_id})
            conn.execute("UPDATE agent_keys SET cases=? WHERE id=?", (canonical(grants), principal["id"]))
            result = {
                "case_id": case_id,
                "job_id": job_id,
                "status": "queued",
                "offline": True,
                "input_sha256": file_digest,
                "input_bytes": size,
            }
            conn.execute(
                "INSERT INTO agent_capture_inputs(job_id,case_id,pcap_path) VALUES (?,?,?)",
                (job_id, case_id, str(filename)),
            )
            conn.execute(
                "INSERT INTO agent_usage(actor,bucket,count) VALUES (?,?,1) "
                "ON CONFLICT(actor,bucket) DO UPDATE SET count=count+1",
                (principal["id"], bucket),
            )
            registry.remember(conn, principal["id"], key, "capture", fingerprint, result)
            retained = True
    return result, retained
