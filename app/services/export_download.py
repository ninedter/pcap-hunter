"""Request-side admission, authorization and delivery for supporting captures."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from anyio import CancelScope
from fastapi import Request
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from app.database import export_store
from app.database.job_store import JobCapacityError
from app.database.models import Analysis, Job, JobKind, JobStatus
from app.database.repository import CaseRepository
from app.security.capture_guard import guarded_parser_commands
from app.services.capture_job import capture_execution
from app.services.export_job import ERRORS, REQUEST_SECONDS, ZIP_LIMIT
from app.services.lineage import (
    LineageError,
    LineageQuery,
    build_lineage_filters,
    export_storage,
    export_supporting_zip,
    open_contained_capture,
)

QUEUE_WAIT_SECONDS = 10

# Legacy records lack a source digest. Bound that pre-admission I/O in each serving process too.
_legacy_hash_slots = threading.BoundedSemaphore(export_store.MAX_OUTSTANDING)


def _source_digest(analysis: Analysis, deadline: float) -> str:
    digest = (analysis.pcap_hash or "").lower()
    with os.fdopen(open_contained_capture(analysis.pcap_path), "rb") as source:
        if len(digest) == 64 and all(char in "0123456789abcdef" for char in digest):
            return digest
        if not _legacy_hash_slots.acquire(blocking=False):
            raise LineageError(503, "supporting_export_busy")
        try:
            remaining = os.fstat(source.fileno()).st_size
            sha = hashlib.sha256()
            while remaining:
                if time.monotonic() >= deadline:
                    raise LineageError(422, "supporting_export_failed")
                block = source.read(min(1024**2, remaining))
                if not block:
                    raise LineageError(422, "capture_changed_during_export")
                remaining -= len(block)
                sha.update(block)
            return sha.hexdigest()
        finally:
            _legacy_hash_slots.release()


class SupportingDownload(FileResponse):
    """Release the private response directory on normal completion or a broken connection."""

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            shutil.rmtree(Path(self.path).parent, ignore_errors=True)


def _submit(repo, analysis, query, principal, depth):
    if not build_lineage_filters(analysis, query).filter:
        raise LineageError(422, "display_filter_required")
    query_json = query.model_dump_json(exclude_none=True)
    if len(query_json.encode()) > 120 * 1024:
        raise LineageError(422, "filter_too_large")
    expires = time.time() + REQUEST_SECONDS
    digest = _source_digest(analysis, time.monotonic() + REQUEST_SECONDS)
    options = dict(analysis_id=analysis.id, capture_sha256=digest, query=json.loads(query_json), expires=expires)
    job = Job(
        case_id=analysis.case_id,
        pcap_path=analysis.pcap_path,
        kind=JobKind.SUPPORTING_EXPORT,
        options_json=json.dumps(options),
    )
    try:
        return export_store.admit(repo, job, analysis, principal, depth, expires)
    except JobCapacityError as exc:
        raise LineageError(503, "supporting_export_busy") from exc


def _local_download(repo, analysis, query, recheck, principal):
    with guarded_parser_commands(allow_host_socket=True):
        path = export_supporting_zip(analysis, query)
    try:
        current = repo.get_analysis(analysis.id)
        if (
            recheck() != principal
            or current is None
            or current.case_id != analysis.case_id
            or current.pcap_path != analysis.pcap_path
            or current.pcap_hash != analysis.pcap_hash
        ):
            raise LineageError(403, "supporting_export_scope_changed")
        return path
    except BaseException:
        shutil.rmtree(path.parent, ignore_errors=True)
        raise


@export_storage()
def _receive(repo, ticket, analysis, principal):
    payload = export_store.redeem(repo, ticket, analysis, principal, ZIP_LIMIT)
    if payload is None:
        raise LineageError(403, "supporting_export_scope_changed")
    directory = Path(tempfile.mkdtemp(prefix="pcap-hunter-lineage-"))
    try:
        path = directory / "supporting.zip"
        path.write_bytes(payload)
        return path
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise


async def supporting_download(
    request: Request,
    repo: CaseRepository,
    analysis: Analysis,
    query: LineageQuery,
    principal: str,
    recheck: Callable[[], str],
    depth: int,
) -> FileResponse:
    try:
        mode = capture_execution()
    except ValueError as exc:
        raise LineageError(503, "capture_execution_unavailable") from exc
    if mode == "in-process":
        path = await run_in_threadpool(_local_download, repo, analysis, query, recheck, principal)
    else:
        deadline = time.monotonic() + REQUEST_SECONDS
        ticket = await run_in_threadpool(_submit, repo, analysis, query, principal, depth)
        queue_deadline = time.monotonic() + QUEUE_WAIT_SECONDS
        try:
            while time.monotonic() < deadline:
                if await request.is_disconnected():
                    raise LineageError(422, "supporting_export_failed")
                job = await run_in_threadpool(repo.get_job, ticket.job_id)
                if job is None or job.status == JobStatus.CANCELLED:
                    raise LineageError(422, "supporting_export_failed")
                if job.status == JobStatus.QUEUED and time.monotonic() >= queue_deadline:
                    raise LineageError(503, "supporting_export_busy")
                if job.status == JobStatus.DONE:
                    current_principal = await run_in_threadpool(recheck)
                    path = await run_in_threadpool(_receive, repo, ticket, analysis, current_principal)
                    break
                if job.status == JobStatus.FAILED:
                    for status, detail in ERRORS:
                        if (job.error_code, job.error_detail) == (detail, str(status)):
                            raise LineageError(status, detail)
                    raise LineageError(503, "supporting_export_failed")
                await asyncio.sleep(0.15)
            else:
                raise LineageError(503, "supporting_export_busy")
        finally:
            with CancelScope(shield=True):
                await run_in_threadpool(export_store.abandon, repo, ticket)
    return SupportingDownload(path, media_type="application/zip", filename="supporting.zip")
