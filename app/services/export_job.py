"""Supporting-capture parsing inside one leased, network-disabled worker container."""

from __future__ import annotations

import json
import signal
import sys
import time
from pathlib import Path

from app.database.export_store import publish_export
from app.database.models import Analysis, Job
from app.database.repository import CaseRepository
from app.pipeline.progress import JobDeadline
from app.security.capture_guard import guard_worker_parser_commands, validate_socket_free_host
from app.services.capture_job import POLL_SECONDS, parser_attempt
from app.services.job_container import MAX_RESULT, read_job_result
from app.services.lineage import (
    LineageError,
    LineageQuery,
    build_lineage_filters,
    copy_export_snapshot,
    export_snapshot_zip,
)

# The existing 32 MiB PCAP cap plus bounded manifest and deflate overhead.
ZIP_LIMIT = MAX_RESULT + 1024**2
# Preserve three 120-second native phases, registry probes, snapshot and queue time.
REQUEST_SECONDS = 600
ERRORS = {
    (413, "supporting_pcap_too_large"),
    (422, "supporting_export_failed"),
    (422, "capture_hash_mismatch"),
    (422, "capture_not_exportable"),
    (422, "capture_changed_during_export"),
    (503, "supporting_export_failed"),
    (503, "tshark_not_found"),
    (503, "process_redaction_unavailable"),
    (507, "supporting_capture_storage_unavailable"),
}


def parser_main(capture: str, display_name: str, digest: str, query_json: str, seconds: str) -> None:
    validate_socket_free_host()
    guard_worker_parser_commands()
    signal.setitimer(signal.ITIMER_REAL, max(0.001, float(seconds)))
    for name in ("home", "tmp", "work"):
        Path("/job", name).mkdir(exist_ok=True)
    render_export(Path(capture), display_name, digest, query_json, Path("/job/results"))


def render_export(capture: Path, display_name: str, digest: str, query_json: str, output: Path) -> None:
    try:
        query = LineageQuery.model_validate_json(query_json)
        commands = build_lineage_filters(Analysis(pcap_path=display_name), query)
        with open(capture, "rb") as source:
            export_snapshot_zip(source.fileno(), digest, commands, output)
    except LineageError as error:
        (output / "error.json").write_text(json.dumps([error.status_code, error.detail]))


def run_export_job(repo: CaseRepository, job: Job, options: dict) -> None:
    """Only the trusted dispatcher calls Docker. Collect opaque bytes after confirmed removal."""
    deadline = JobDeadline.after(min(REQUEST_SECONDS, options["expires"] - time.time()))
    next_check = 0.0

    def check() -> None:
        nonlocal next_check
        if deadline.expired():
            raise LineageError(422, "supporting_export_failed")
        if time.monotonic() >= next_check:
            if not repo.touch_job_heartbeat(job.id):
                raise LineageError(422, "supporting_export_failed")
            next_check = time.monotonic() + 0.5

    try:
        check()
        analysis = repo.get_analysis(options["analysis_id"])
        if analysis is None or analysis.case_id != job.case_id or analysis.pcap_path != job.pcap_path:
            raise LineageError(422, "capture_not_exportable")
        query = LineageQuery.model_validate(options["query"])
        with parser_attempt() as attempt:
            capture = attempt.inputs / "capture.pcap"
            digest = options["capture_sha256"]
            copy_export_snapshot(analysis.pcap_path, capture, expected_hash=digest, check=check)
            capture.chmod(0o444)
            check()
            args = [
                Path(analysis.pcap_path).name,
                digest,
                query.model_dump_json(exclude_none=True),
                str(deadline.remaining_seconds()),
            ]
            with attempt.container(capture, "app.services.export_job", args) as container:
                attempt.docker.request("POST", f"/containers/{container}/start")
                while True:
                    check()
                    state = attempt.docker.json("GET", f"/containers/{container}/json")["State"]
                    if not state["Running"]:
                        if state["ExitCode"] != 0:
                            raise LineageError(422, "supporting_export_failed")
                        break
                    time.sleep(min(POLL_SECONDS, deadline.remaining_seconds()))
            error = read_job_result(attempt.output / "error.json", 256)
            if error:
                failure = tuple(json.loads(error))
                if failure in ERRORS:
                    raise LineageError(*failure)
                raise LineageError(422, "supporting_export_failed")
            try:
                payload = read_job_result(attempt.output / "supporting.zip", ZIP_LIMIT)
            except ValueError as exc:
                raise LineageError(413, "supporting_pcap_too_large") from exc
            if not payload:
                raise LineageError(422, "supporting_export_failed")
            check()
            publish_export(repo, job.id, payload, ZIP_LIMIT)
    except LineageError as exc:
        repo.fail_job_if_active(job.id, exc.detail, str(exc.status_code))


if __name__ == "__main__":
    parser_main(*sys.argv[1:])
