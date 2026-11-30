"""Offline worker entry point. Mount only agent spool, never app data or secrets."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from app.agents.registry import canonical
from app.agents.spool import atomic_json, input_root, output_root

MAX_WORKER_RESULT_BYTES = 32 * 1024 * 1024


class AgentResultTooLarge(ValueError):
    """Complete worker evidence cannot fit in the bounded result protocol."""


def _finite(value):
    """Return ``value`` with non-finite floats replaced by ``None``, recursively."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: _finite(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(child) for child in value]
    return value


def process(job_id):
    from app.agents.provenance import capture_provenance
    from app.pipeline.ja3 import WARNING_JA3_UNAVAILABLE, derive_ja3_evidence
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from app.pipeline.yara_scan import scan_carved_files, scan_was_truncated
    from app.security.egress import EgressPolicy, new_egress_receipt

    inbox = input_root() / job_id
    request = json.loads((inbox / "request.json").read_text())
    if request["job_id"] != job_id or not re.fullmatch(r"[a-f0-9]{12}", request["case_id"]):
        raise ValueError("invalid job")
    capture = inbox / "capture.pcap"
    if capture.is_symlink() or not capture.is_file() or capture.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("invalid capture")
    options = {
        "osint_enabled": False,
        "llm_enabled": False,
        "pyshark_packet_limit": 200000,
        "detection_profile": request.get("detection_profile") or "default",
    }

    # Stage progress stays inside the container: the trusted launcher publishes only
    # its own heartbeat, so a parser cannot influence what the job status reports.
    progress = CallbackProgress(lambda event: None)
    result = run_pipeline(str(capture), request["case_id"], PipelineOptions(**options), progress)
    result.capture_metrics = dict(result.capture_metrics or {})
    result.capture_metrics["egress"] = new_egress_receipt(EgressPolicy.OFFLINE)
    ja3 = derive_ja3_evidence(result.zeek_log_paths)
    if ja3.coverage == "unavailable" and WARNING_JA3_UNAVAILABLE not in result.warnings:
        result.warnings.append(WARNING_JA3_UNAVAILABLE)
    yara_results = None
    if result.carved_items:
        with result.timing.stage("yara_scan") as sample:
            yara_results = scan_carved_files(result.carved_items)
            if scan_was_truncated(yara_results):
                sample.mark_partial()
        result.refresh_perf()
    data = result.to_dict() | {"features": result.features}
    data["ja3"] = {"records": ja3.records, "summary": ja3.summary, "coverage": ja3.coverage}
    from app.pipeline.zeek import redact_zeek_tables

    data["zeek_tables"] = redact_zeek_tables(
        {
            name: json.loads(table.to_json(orient="records", date_format="iso"))
            for name, table in result.zeek_tables.items()
        }
    )
    data["carved_items"] = list(result.carved_items)
    if yara_results is not None:
        data["yara_results"] = yara_results
    provenance = capture_provenance(SimpleNamespace(id=job_id, pcap_path=str(capture)), options)
    provenance["completed_at"] = datetime.now(timezone.utc).isoformat()
    with capture.open("rb") as source:
        input_hash = hashlib.file_digest(source, "sha256").hexdigest()
    # Strict JSON has no NaN/Infinity; a stray non-finite metric must not fail the whole job.
    payload = _finite({"ok": True, "input_sha256": input_hash, "provenance": provenance, "result": data})
    output = output_root() / (job_id + ".json")
    if len(canonical(payload).encode("utf-8")) > MAX_WORKER_RESULT_BYTES:
        raise AgentResultTooLarge("complete worker result exceeds the 32 MiB protocol limit")
    atomic_json(output, payload)


def main():
    from app.security.capture_guard import guard_worker_parser_commands, validate_socket_free_host

    parser = argparse.ArgumentParser()
    parser.add_argument("--job", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"j_[a-f0-9]{16}", args.job):
        raise ValueError("invalid job id")
    if input_root() != Path("/job/inbox") or output_root() != Path("/job/results"):
        raise ValueError("Worker requires a private job container; start the supervisor instead")
    if os.getenv("PCAP_HUNTER_DATA_DIR") != "/job/work":
        raise ValueError("Worker requires private scratch storage")
    validate_socket_free_host()
    guard_worker_parser_commands()
    for name in ("tmp", "home", "work", "results"):
        Path("/job", name).mkdir(exist_ok=True)
    try:
        process(args.job)
    except AgentResultTooLarge:
        atomic_json(output_root() / (args.job + ".json"), {"ok": False, "error_code": "agent_result_too_large"})
    except Exception:
        atomic_json(output_root() / (args.job + ".json"), {"ok": False, "error_code": "offline_worker_failed"})
    # Keep tmpfs mounted until the trusted supervisor collects the bounded result.
    # The supervisor then removes the entire container, including any parser children.
    time.sleep(120)


if __name__ == "__main__":
    main()
