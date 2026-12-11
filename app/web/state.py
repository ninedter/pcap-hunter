"""Build the compact, UI-oriented state consumed by the production React workbench."""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import shutil
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Callable
from copy import deepcopy
from datetime import UTC, datetime
from itertools import chain, islice
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Any

from app import __version__
from app.analysis.narrator import displayed_attack_timeline
from app.contracts.bootstrap import as_number as _as_number
from app.contracts.bootstrap import read_packet_sample_charts
from app.contracts.bootstrap import sample_sequence as _sample_sequence
from app.contracts.ja3 import ja3_artifact_contexts
from app.contracts.ui import PUBLIC_CONFIG_KEYS
from app.database.connection import connect_sqlite
from app.database.job_store import STAGE_DONE, STAGE_SKIP_REASONS
from app.database.models import Analysis, AnalysisSummary, Case
from app.database.repository import CaseRepository
from app.pipeline import runner as _runner
from app.pipeline.geoip import GeoIP
from app.pipeline.progress import WARNING_JOB_DEADLINE
from app.pipeline.rdns_cache import get_rdns_cache
from app.security.egress import EgressKind, EgressPolicy, allows
from app.services import job_worker as _worker
from app.utils.common import is_public_ipv4
from app.utils.config_manager import SENSITIVE_KEYS, get_config_manager

_SERIES_COLORS = ["#2b8de0", "#7d46c8", "#2fac55", "#f3aa35", "#5f6f89"]
_TRAFFIC_REPLAY_MAX_EVENTS = 2_000
# OSINT record keys that annotate an IP without assessing its reputation.
_NON_ASSESSMENT_KEYS = frozenset({"ptr", "city", "country"})


def _flow_weight(flow: dict[str, Any]) -> int:
    return max(1, int(_as_number(flow.get("count"), 1)))


def _flow_bytes(flow: dict[str, Any]) -> int:
    scalar_bytes = _nonnegative_int(flow.get("bytes"))
    if scalar_bytes is not None:
        return scalar_bytes
    packet_lengths = _sample_sequence(flow.get("pkt_lens"))
    if packet_lengths:
        return max(0, int(sum(_as_number(value) for value in packet_lengths)))
    return _flow_weight(flow)


def _nonnegative_int(value: Any) -> int | None:
    number = _as_number(value, default=float("nan"))
    if not math.isfinite(number) or number < 0:
        return None
    return int(number)


def _finite_timestamp(value: Any) -> float | None:
    number = _as_number(value, default=float("nan"))
    return number if math.isfinite(number) else None


def _metric_timestamp(value: Any) -> float | None:
    timestamp = _finite_timestamp(value)
    if timestamp is not None:
        return timestamp
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
    return timestamp if math.isfinite(timestamp) else None


def _flow_packet_count(flow: dict[str, Any]) -> int:
    return _nonnegative_int(flow.get("count")) or 0


def _flow_stat_bytes(flow: dict[str, Any]) -> tuple[int | None, bool]:
    """Return bytes for analyst statistics and whether the flow is complete."""
    scalar_bytes = _nonnegative_int(flow.get("bytes"))
    if scalar_bytes is not None:
        return scalar_bytes, True
    lengths = _sample_sequence(flow.get("pkt_lens"))
    valid_lengths = [_nonnegative_int(value) for value in lengths]
    if lengths and all(value is not None for value in valid_lengths):
        measured = sum(value for value in valid_lengths if value is not None)
        # Packet samples are useful measurements but do not establish that the
        # persisted flow-byte total is complete, even when their count matches.
        return measured, False
    return None, False


def _ip_scope(value: Any) -> str:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return "special"
    if address.is_multicast or address.is_unspecified:
        return "special"
    if address.is_loopback or address.is_link_local:
        return "internal"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("10.0.0.0/8"):
        return "internal"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("172.16.0.0/12"):
        return "internal"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("192.168.0.0/16"):
        return "internal"
    if isinstance(address, ipaddress.IPv6Address) and address in ipaddress.ip_network("fc00::/7"):
        return "internal"
    if address.is_reserved:
        return "special"
    return "external" if address.is_global else "special"


def _canonical_ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _capture_file_bytes(path: str) -> int | None:
    try:
        capture_path = Path(path)
        if not path or not capture_path.is_file():
            return None
        return capture_path.stat().st_size
    except (OSError, TypeError, ValueError):
        return None


def _capture_summary(analysis: Analysis, flows: list[dict[str, Any]]) -> dict[str, Any]:
    metrics = analysis.capture_metrics or {}
    analysis_packet_count = _nonnegative_int(analysis.packet_count) or 0
    metrics_packet_count = _nonnegative_int(metrics.get("packet_count")) or 0
    packet_count = analysis_packet_count if analysis_packet_count > 0 else metrics_packet_count
    parsed_packet_count = sum(_flow_packet_count(flow) for flow in flows)
    byte_rows = [_flow_stat_bytes(flow) for flow in flows]
    measured_bytes = [value for value, _ in byte_rows if value is not None]
    parsed_traffic_bytes = sum(measured_bytes)
    all_flow_bytes_complete = bool(flows) and all(complete for _, complete in byte_rows)
    packets_complete = packet_count > 0 and parsed_packet_count == packet_count
    if measured_bytes and all_flow_bytes_complete and packets_complete:
        byte_coverage = "complete"
    elif measured_bytes:
        byte_coverage = "partial"
    else:
        byte_coverage = "unknown"
    first_seen = _metric_timestamp(metrics.get("first_seen"))
    last_seen = _metric_timestamp(metrics.get("last_seen"))
    sample_timestamps = [
        timestamp
        for flow in flows
        for timestamp in (_finite_timestamp(value) for value in _sample_sequence(flow.get("pkt_times")))
        if timestamp is not None
    ]
    if first_seen is None or last_seen is None:
        first_candidates = [_finite_timestamp(flow.get("first_ts")) for flow in flows]
        last_candidates = [_finite_timestamp(flow.get("last_ts")) for flow in flows]
        first_seen = (
            first_seen
            if first_seen is not None
            else min((value for value in first_candidates if value is not None), default=None)
        )
        last_seen = (
            last_seen
            if last_seen is not None
            else max((value for value in last_candidates if value is not None), default=None)
        )
    if (first_seen is None or last_seen is None) and sample_timestamps:
        first_seen = first_seen if first_seen is not None else min(sample_timestamps)
        last_seen = last_seen if last_seen is not None else max(sample_timestamps)
    return {
        "packet_count": packet_count,
        "flow_count": len(flows),
        "endpoint_count": len(
            {
                canonical
                for flow in flows
                for field in ("src", "dst")
                if (canonical := _canonical_ip(flow.get(field))) is not None
            }
        ),
        "parsed_traffic_bytes": parsed_traffic_bytes,
        "parsed_packet_count": parsed_packet_count,
        "capture_file_bytes": _capture_file_bytes(analysis.pcap_path),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "duration_seconds": (
            round(max(0, last_seen - first_seen), 3) if first_seen is not None and last_seen is not None else None
        ),
        "byte_coverage": byte_coverage,
    }


def _protocol_distribution(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, int]] = defaultdict(lambda: {"bytes": 0, "packets": 0, "flow_count": 0})
    for flow in flows:
        row = rows[str(flow.get("proto") or "Unknown").upper()]
        byte_count, _ = _flow_stat_bytes(flow)
        row["bytes"] += byte_count or 0
        row["packets"] += _flow_packet_count(flow)
        row["flow_count"] += 1
    total_bytes = sum(row["bytes"] for row in rows.values())
    return [
        {"name": name, **row, "percent": round(row["bytes"] / total_bytes * 100, 2) if total_bytes else 0}
        for name, row in sorted(rows.items(), key=lambda item: (-item[1]["bytes"], item[0]))
    ]


def _endpoint_ranking(flows: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, int]] = defaultdict(
        lambda: {"bytes": 0, "packets": 0, "flow_count": 0, "sent_bytes": 0, "received_bytes": 0}
    )
    for flow in flows:
        byte_count, _ = _flow_stat_bytes(flow)
        packets = _flow_packet_count(flow)
        for field, direction in (("src", "sent_bytes"), ("dst", "received_bytes")):
            ip = _canonical_ip(flow.get(field))
            if ip is None:
                continue
            row = rows[ip]
            row["bytes"] += byte_count or 0
            row["packets"] += packets
            row["flow_count"] += 1
            row[direction] += byte_count or 0
    return [
        {"ip": ip, **row} for ip, row in sorted(rows.items(), key=lambda item: (-item[1]["bytes"], item[0]))[:limit]
    ]


def _traffic_replay(flows: list[dict[str, Any]], summary: dict[str, Any]) -> dict[str, Any]:
    sampled: list[tuple[float, int, int]] = []
    represented_packet_count = 0
    sampled_flow_ids: set[int] = set()
    for flow_index, flow in enumerate(flows):
        timestamps = _sample_sequence(flow.get("pkt_times"))
        has_valid_timestamp = False
        for packet_index, timestamp_value in enumerate(timestamps):
            timestamp = _finite_timestamp(timestamp_value)
            if timestamp is None:
                continue
            has_valid_timestamp = True
            sampled_flow_ids.add(flow_index)
            sampled.append((timestamp, flow_index, packet_index))
        if has_valid_timestamp:
            represented_packet_count += _flow_packet_count(flow)
    sampled.sort()
    sampled_event_count = len(sampled)
    truncated = sampled_event_count > _TRAFFIC_REPLAY_MAX_EVENTS
    if truncated:
        first_timestamp, last_timestamp = sampled[0][0], sampled[-1][0]
        span = last_timestamp - first_timestamp
        bucket_representatives: dict[int, int] = {}
        for index, (timestamp, _, _) in enumerate(sampled):
            bucket = (
                min(
                    _TRAFFIC_REPLAY_MAX_EVENTS - 1,
                    int((timestamp - first_timestamp) / span * _TRAFFIC_REPLAY_MAX_EVENTS),
                )
                if span > 0
                else 0
            )
            if bucket == 0:
                bucket_representatives.setdefault(bucket, index)
            else:
                # Keep the final event for each later bucket so the final
                # capture event remains visible when its bucket is occupied.
                bucket_representatives[bucket] = index
        selected_indices = set(bucket_representatives.values())
        for rank in range(_TRAFFIC_REPLAY_MAX_EVENTS):
            if len(selected_indices) >= _TRAFFIC_REPLAY_MAX_EVENTS:
                break
            selected_indices.add(rank * (sampled_event_count - 1) // (_TRAFFIC_REPLAY_MAX_EVENTS - 1))
        if len(selected_indices) < _TRAFFIC_REPLAY_MAX_EVENTS:
            for index in range(sampled_event_count):
                if len(selected_indices) >= _TRAFFIC_REPLAY_MAX_EVENTS:
                    break
                selected_indices.add(index)
        returned = [sampled[index] for index in sorted(selected_indices)]
    else:
        returned = sampled
    first_seen = sampled[0][0] if sampled else None
    events: list[dict[str, Any]] = []
    if first_seen is not None:
        for timestamp, flow_index, packet_index in returned:
            flow = flows[flow_index]
            lengths = _sample_sequence(flow.get("pkt_lens"))
            # A timestamp sample is evidence of an observed packet even when
            # the corresponding packet length was not retained.
            events.append(
                {
                    "timestamp": timestamp,
                    "offset_seconds": round(timestamp - first_seen, 6),
                    "flow_id": f"flow-{flow_index + 1}",
                    "src": str(flow.get("src") or ""),
                    "dst": str(flow.get("dst") or ""),
                    "sport": flow.get("sport"),
                    "dport": flow.get("dport"),
                    "protocol": str(flow.get("proto") or "Unknown").upper(),
                    "sampled_length": _nonnegative_int(lengths[packet_index]) if packet_index < len(lengths) else None,
                    "src_scope": _ip_scope(flow.get("src")),
                    "dst_scope": _ip_scope(flow.get("dst")),
                }
            )
    complete = (
        bool(sampled)
        and not truncated
        and represented_packet_count == sampled_event_count
        and summary["packet_count"] > 0
        and represented_packet_count == summary["packet_count"]
    )
    return {
        "events": events,
        "sampled_event_count": sampled_event_count,
        "returned_event_count": len(events),
        "max_events": _TRAFFIC_REPLAY_MAX_EVENTS,
        "truncated": truncated,
        "sampled_flow_count": len(sampled_flow_ids),
        "total_flow_count": len(flows),
        "represented_packet_count": represented_packet_count,
        "total_packet_count": summary["packet_count"],
        "first_seen": first_seen,
        "last_seen": sampled[-1][0] if sampled else None,
        "coverage": "complete" if complete else "sampled" if sampled else "unavailable",
    }


CaseSummaries = list[tuple[Case, list[AnalysisSummary]]]


def _latest_case_and_analysis(summaries: CaseSummaries) -> tuple[Case | None, AnalysisSummary | None]:
    """Pick the newest analysis across the listed cases (first case when none has one)."""
    latest_case: Case | None = None
    latest_analysis: AnalysisSummary | None = None
    for case, analyses in summaries:
        if latest_case is None:
            latest_case = case
        for analysis in analyses:
            if latest_analysis is None or analysis.sort_timestamp > latest_analysis.sort_timestamp:
                latest_case = case
                latest_analysis = analysis
    return latest_case, latest_analysis


def ui_time(value: datetime | str | None) -> str | None:
    """A stored time for the workbench UI: naive text gains its UTC instant, anything else is kept.

    Case, note and job times are written with naive ``datetime.now()``: wall-clock time in the
    server's zone, which is UTC in the Docker image. Sent without an offset, a browser in another
    zone reads that text as its own local time, so a naive value is read here in the server's
    zone and sent as UTC with ``+00:00``. A value that already carries an offset (new
    ``analyzed_at`` values) is returned exactly as stored, and one this function cannot convert
    (text it cannot parse, or a year the conversion cannot represent) is returned unchanged
    instead of raising. A stored case or note time the database reader cannot parse at all fails
    before it reaches this function and is outside that guarantee. Limit: a host install in a
    zone with daylight saving time stores the repeated autumn hour twice as the same naive text;
    that hour is read as its first occurrence and the second cannot be recovered. The Docker
    image runs in UTC, so its naive values are unambiguous.
    """
    if value is None:
        return None
    text = value if isinstance(value, str) else value.isoformat()
    try:
        moment = datetime.fromisoformat(value) if isinstance(value, str) else value
        if moment.tzinfo is not None:
            return text
        return moment.astimezone().astimezone(UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        return text


_UI_CASE_TIMES = ("created_at", "updated_at", "closed_at")
_UI_NOTE_TIMES = ("created_at", "updated_at")
_UI_ANALYSIS_TIMES = ("analyzed_at", "report_updated_at")


def _with_ui_times(row: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return row | {key: ui_time(row[key]) for key in keys if key in row}


def ui_case_times(payload: dict[str, Any]) -> dict[str, Any]:
    """A ``Case.to_dict()``-shaped payload with its case, note and analysis times as ``ui_time`` gives them.

    For the workbench's case detail route; the Integrations API keeps the stored text.
    """
    return _with_ui_times(payload, _UI_CASE_TIMES) | {
        "notes": [_with_ui_times(note, _UI_NOTE_TIMES) for note in payload.get("notes") or []],
        "analyses": [_with_ui_times(analysis, _UI_ANALYSIS_TIMES) for analysis in payload.get("analyses") or []],
    }


def _serialize_note(note) -> dict[str, Any]:
    return _with_ui_times(note.to_dict(), _UI_NOTE_TIMES)


def _serialize_cases(summaries: CaseSummaries, upload_names: dict) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for case, analyses in summaries:
        rows.append(
            {
                "id": case.id,
                "title": case.title,
                "description": case.description,
                "status": case.status.value,
                "severity": case.severity.value,
                "tags": case.tags,
                "created_at": ui_time(case.created_at),
                "updated_at": ui_time(case.updated_at),
                "analysis_count": len(analyses),
                "ioc_count": sum(analysis.ioc_count for analysis in analyses),
                "note_count": len(case.notes),
                "analyses": [
                    {
                        "id": analysis.id,
                        "name": upload_names.get((case.id, analysis.pcap_path), Path(analysis.pcap_path).name),
                        "packet_count": analysis.packet_count,
                        "flow_count": analysis.flow_count,
                        "ioc_count": analysis.ioc_count,
                        "analyzed_at": ui_time(analysis.analyzed_at),
                    }
                    for analysis in analyses
                ],
                "notes": [_serialize_note(note) for note in case.notes],
            }
        )
    return rows


def serialize_jobs(repo: CaseRepository) -> list[dict[str, Any]]:
    """Job list in the bootstrap payload's ``jobs`` shape, without building the rest of the state."""
    return _serialize_jobs(repo, {case.id: case.title for case in repo.list_cases(limit=100)})


# Run options that turn stages off. The AI report is opt-in instead, so it is handled
# on its own below.
_STAGE_OPTIONS = _worker.PIPELINE_STAGE_OPTIONS | {"do_yara": ("yara_scan",), "osint_enabled": ("osint",)}
# Every stage key, in pipeline order; all but the AI report come before the analysis is saved.
_STAGE_KEYS = (
    "pcap_count",
    "pyshark_pass",
    "zeek",
    "dns_analysis",
    "tls_certs",
    "beacon",
    "carve",
    "yara_scan",
    "osint",
    "llm",
)
# Warnings that say why a stage recorded no result: (stage key, reason).
_STAGE_WARNINGS = {
    _runner.WARNING_PCAP_COUNT_UNAVAILABLE: ("pcap_count", "failed"),
    _runner.WARNING_PYSHARK_FAILED: ("pyshark_pass", "failed"),
    _runner.WARNING_ZEEK_FAILED: ("zeek", "failed"),
    _runner.WARNING_DNS_ANALYSIS_FAILED: ("dns_analysis", "failed"),
    _runner.WARNING_TLS_CERTS_FAILED: ("tls_certs", "failed"),
    _runner.WARNING_BEACON_FAILED: ("beacon", "failed"),
    _runner.WARNING_CARVE_FAILED: ("carve", "failed"),
    _worker.WARNING_YARA_FAILED: ("yara_scan", "failed"),
    _worker.WARNING_OSINT_NOT_CONFIGURED: ("osint", "not_configured"),
    _worker.WARNING_OSINT_FAILED: ("osint", "failed"),
    _worker.WARNING_CLOUD_LLM_BLOCKED: ("llm", "egress_policy"),
    # A missing model, a missing API key or a missing LM Studio endpoint: the worker does not say which.
    _worker.WARNING_LLM_NOT_CONFIGURED: ("llm", "not_configured"),
    # The queued settings snapshot is missing or incomplete, or the trusted endpoint changed after queueing.
    _worker.WARNING_LLM_SNAPSHOT_MISMATCH: ("llm", "settings_unavailable"),
    _worker.WARNING_LLM_FAILED: ("llm", "failed"),
}


def _stage_skip_reasons(record: dict[str, Any] | None, options: dict[str, Any]) -> dict[str, str]:
    """Why each stage did not run, or will not run, where the run settings or the run's record prove it.

    ``record`` is one entry of ``CaseRepository.job_stage_records`` or
    ``CaseRepository.stopped_run_stage_records``, or None when there is no
    saved record to read: then only the run settings count. A stage the run
    recorded never gets a reason; a stage with no proven cause is left out.
    A record can name stages whose outcome is ``undetermined``, which get no
    reason from its warnings, and a ``deadline_uncertain`` receipt, from which
    neither a deadline nor its absence is concluded.
    """
    record = record or {"stages": [], "warnings": [], "egress_policy": None}
    recorded = {stage.strip().lower() for stage in record["stages"]}
    warnings = set(record["warnings"])
    undetermined = set(record.get("undetermined") or ())
    # The run's egress receipt holds the effective policy. A submitted policy
    # is only lowered by the saved ceiling, so it still proves a block.
    policy = record["egress_policy"] or options.get("egress_policy")
    offline = policy == EgressPolicy.OFFLINE.value
    reasons: dict[str, str] = {}
    try:
        osint_allowed = not isinstance(policy, str) or allows(policy, EgressKind.OSINT)
    except ValueError:
        osint_allowed = True
    # The policy comes first: run settings store osint_enabled as "requested
    # and allowed by the policy", so a blocked run also reads osint_enabled=False.
    if not osint_allowed:
        reasons["osint"] = "offline" if offline else "egress_policy"
    for option, stages in _STAGE_OPTIONS.items():
        if options.get(option) is False:
            for stage in stages:
                reasons.setdefault(stage, "disabled")
    # The worker writes an AI report only when the run asked for one.
    if not options.get("llm_enabled"):
        reasons["llm"] = "disabled"
    for warning, (stage, reason) in _STAGE_WARNINGS.items():
        if warning in warnings and stage not in undetermined:
            reasons.setdefault(stage, "offline" if reason == "egress_policy" and offline else reason)
    if WARNING_JOB_DEADLINE in warnings:
        # An enabled OSINT or AI report stage ends in a result or a warning
        # unless the job deadline stopped it first.
        for stage in ("osint", "llm"):
            if stage not in undetermined:
                reasons.setdefault(stage, "deadline")
    elif "yara_scan_skipped" in recorded and not record.get("deadline_uncertain"):
        # Without a deadline, the worker skips an enabled scan only when there is nothing carved to scan.
        reasons.setdefault("yara_scan", "nothing_to_scan")
    return {stage: reason for stage, reason in reasons.items() if stage not in recorded}


def _attempt_outcome(outcomes: dict[str, str], options: dict[str, Any]) -> tuple[list[str] | None, dict[str, str]]:
    """``(stages, skip_reasons)`` of an unfinished or stopped job, from its current attempt's own record.

    The worker records how each stage ended as it completes it, so a stage is
    listed as run only when this attempt ran it, and a skip carries the reason
    code the worker gave. A stage the attempt has not completed has no entry;
    its skip is known beforehand only where the run settings prove it.
    """
    known = {stage: outcome for stage, outcome in outcomes.items() if stage in _STAGE_KEYS}
    stages = [stage if known[stage] == STAGE_DONE else f"{stage}_skipped" for stage in _STAGE_KEYS if stage in known]
    reasons = {
        stage: reason for stage, reason in _stage_skip_reasons(None, options).items() if known.get(stage) != STAGE_DONE
    }
    reasons.update({stage: outcome for stage, outcome in known.items() if outcome in STAGE_SKIP_REASONS})
    return (stages or None), reasons


def _stopped_run_outcome(record: dict[str, Any], options: dict[str, Any]) -> tuple[list[str], dict[str, str]]:
    """``(stages, skip_reasons)`` of a job that stopped before attempts recorded their own outcomes.

    Its run's saved analysis is the only record. That record was saved after
    the enrichment stage, so every stage before the AI report that it does not
    list as run did not run: each is listed as skipped. The reasons are the
    ones the saved record proves; nothing is added for a stage it leaves
    unexplained.
    """
    recorded = {stage.strip().lower() for stage in record["stages"]}
    stages = list(record["stages"]) + [
        f"{stage}_skipped" for stage in _STAGE_KEYS[:-1] if stage not in recorded and f"{stage}_skipped" not in recorded
    ]
    return stages, _stage_skip_reasons(record, options)


_JOB_STAGE_CACHE: OrderedDict[tuple[str, str, str], tuple[list[str] | None, dict[str, str]]] = OrderedDict()
_JOB_STAGE_CACHE_SIZE = 512
_JOB_STAGE_CACHE_LOCK = Lock()
_TERMINAL_JOB_STATUSES = frozenset({"done", "failed", "cancelled"})


def _job_stage_outcomes(repo: CaseRepository, jobs: list, options: dict[str, dict]) -> dict[str, tuple]:
    """``(stages, skip_reasons)`` for each job.

    A finished job's stages come from its result. A running, failed or
    cancelled job has the outcomes its current attempt recorded as it completed
    each stage; a queued job has only the skips its run settings prove. A job
    that failed or was cancelled before attempts kept that record falls back to
    the record its run saved with the analysis. A terminal job's outcome never
    changes, so it is read once: the cache spares the job poll from reading
    every terminal record again.
    """
    db_path = str(repo._db_path)
    outcomes: dict[str, tuple] = {}
    finished: list[str] = []
    started: dict[str, str] = {}  # job id -> case id
    with _JOB_STAGE_CACHE_LOCK:
        for job in jobs:
            status = job.status.value
            cached = _JOB_STAGE_CACHE.get((db_path, job.id, status))
            if cached is not None:
                _JOB_STAGE_CACHE.move_to_end((db_path, job.id, status))
                outcomes[job.id] = cached
            elif status == "done":
                finished.append(job.id)
            elif status != "queued":
                started[job.id] = job.case_id
            else:
                outcomes[job.id] = (None, _stage_skip_reasons(None, options[job.id]))
    if not finished and not started:
        return outcomes
    records = repo.job_stage_records(finished) if finished else {}
    attempts = repo.job_stage_outcomes([*finished, *started])
    stopped = {
        job.id: job.case_id
        for job in jobs
        if job.id in started and job.id not in attempts and job.status.value in _TERMINAL_JOB_STATUSES
    }
    saved = repo.stopped_run_stage_records(stopped) if stopped else {}
    with _JOB_STAGE_CACHE_LOCK:
        for job in jobs:
            if job.id in outcomes:
                continue
            if job.id in started:
                if job.id in attempts:
                    outcome = _attempt_outcome(attempts[job.id], options[job.id])
                elif job.id in saved:
                    outcome = _stopped_run_outcome(saved[job.id], options[job.id])
                else:
                    outcome = (None, _stage_skip_reasons(None, options[job.id]))
            else:
                record = records.get(job.id)
                if record is not None and "report_attempt" in record:
                    record = _worker.legacy_report_retry_record(record)
                reasons = _stage_skip_reasons(record, options[job.id])
                if record is not None:
                    # The reason the worker recorded when it skipped a stage stands over one read back from warnings.
                    ran = {stage.strip().lower() for stage in record["stages"]}
                    reasons.update(
                        {
                            stage: reason
                            for stage, reason in attempts.get(job.id, {}).items()
                            if reason in STAGE_SKIP_REASONS and stage in _STAGE_KEYS and stage not in ran
                        }
                    )
                outcome = (record["stages"] if record else None, reasons)
            outcomes[job.id] = outcome
            if job.status.value in _TERMINAL_JOB_STATUSES:
                _JOB_STAGE_CACHE[(db_path, job.id, job.status.value)] = outcome
        while len(_JOB_STAGE_CACHE) > _JOB_STAGE_CACHE_SIZE:
            _JOB_STAGE_CACHE.popitem(last=False)
    return outcomes


def _serialize_jobs(
    repo: CaseRepository, case_titles: dict[str, str] | None = None, *, upload_names: dict | None = None
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    jobs = repo.list_jobs(limit=100)
    job_options: dict[str, dict] = {}
    for job in jobs:
        try:
            options = json.loads(job.options_json or "{}")
        except (TypeError, json.JSONDecodeError):
            options = {}
        job_options[job.id] = options if isinstance(options, dict) else {}
    stage_outcomes = _job_stage_outcomes(repo, jobs, job_options)
    for job in jobs:
        options = job_options[job.id]
        stages, skip_reasons = stage_outcomes.get(job.id, (None, {}))
        case_title = (case_titles or {}).get(job.case_id, "")
        display_name = options.get("display_name") or (
            case_title if case_title.lower().endswith((".pcap", ".pcapng")) else Path(job.pcap_path).name
        )
        if upload_names is not None and options.get("display_name"):
            upload_names.setdefault((job.case_id, job.pcap_path), str(display_name))
        phase_percent = int(job.progress_percent or 0)
        fractional_done = job.progress_done + (phase_percent / 100 if job.status.value == "running" else 0)
        percent = int(min(fractional_done / max(job.progress_total, 1), 1) * 100)
        rows.append(
            {
                "id": job.id,
                "case_id": job.case_id,
                "name": str(display_name),
                "status": job.status.value,
                "stage": job.progress_stage,
                "progress": percent,
                "completed_stages": job.progress_done,
                "total_stages": job.progress_total,
                "stage_progress": phase_percent,
                "stage_message": job.progress_message,
                "submitted_at": ui_time(job.submitted_at),
                "started_at": job.started_at.isoformat() if job.started_at else None,
                "finished_at": job.finished_at.isoformat() if job.finished_at else None,
                "error": job.error_detail,
                "stages": list(stages) if stages is not None else None,
                "skip_reasons": dict(skip_reasons),
            }
        )
    return rows


def _protocol_rows(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts = Counter(str(flow.get("proto") or "Unknown").upper() for flow in flows)
    return [
        {"name": name, "value": value, "color": _SERIES_COLORS[index % len(_SERIES_COLORS)]}
        for index, (name, value) in enumerate(counts.most_common())
    ]


def _flow_minute(flow: dict[str, Any]) -> int | None:
    """Epoch second of the UTC minute a flow started in, or None when it has no usable timestamp."""
    times = _sample_sequence(flow.get("pkt_times"))
    timestamp = flow.get("first_ts") or (times[0] if times else None)
    if timestamp is None:
        return None
    try:
        value = float(timestamp)
        if not math.isfinite(value):
            return None
        minute = int(value // 60) * 60
        datetime.fromtimestamp(minute, UTC)  # reject values outside the platform's range
    except (OSError, OverflowError, TypeError, ValueError):
        return None
    return minute


def _time_labeler(flows: list[dict[str, Any]]) -> Callable[[int], str]:
    """Build the display label for a timeline bucket.

    A capture inside one UTC day keeps the short ``HH:MM`` label. Once the
    capture spans more than one day that label is ambiguous (10:05 on day one
    and day two would merge), so every label carries its date instead. The
    timeline and the map's ``traffic_slices`` share this labeler because the
    client filters the map by comparing the two label strings for equality.
    """
    days = {minute // 86400 for flow in flows if (minute := _flow_minute(flow)) is not None}
    pattern = "%Y-%m-%d %H:%M" if len(days) > 1 else "%H:%M"
    return lambda minute: datetime.fromtimestamp(minute, UTC).strftime(pattern)


def _minute_iso(minute: int) -> str:
    return datetime.fromtimestamp(minute, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _traffic_rows(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Bucket on the absolute minute and sort chronologically: keying on the
    # HH:MM text merged the same clock minute from different days and put
    # 00:01 before 23:59 for a capture that crossed midnight.
    buckets: Counter[int] = Counter()
    for flow in flows:
        minute = _flow_minute(flow)
        if minute is not None:
            buckets[minute] += 1
    label = _time_labeler(flows)
    return [{"time": label(minute), "flows": buckets[minute], "ts": _minute_iso(minute)} for minute in sorted(buckets)]


def _top_talkers(flows: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    for flow in flows:
        if flow.get("src"):
            counts[str(flow["src"])] += _flow_bytes(flow)
    return [{"name": name, "bytes": value} for name, value in counts.most_common(limit)]


def _top_ips(flows: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    for flow in flows:
        for field in ("src", "dst"):
            value = flow.get(field)
            if value:
                counts[str(value)] += _flow_weight(flow)
    return [{"name": name, "value": value} for name, value in counts.most_common(limit)]


def _sankey(flows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    edge_counts: Counter[tuple[str, str, str]] = Counter()
    for flow in flows:
        src, dst = str(flow.get("src") or ""), str(flow.get("dst") or "")
        if not src or not dst:
            continue
        proto = str(flow.get("proto") or "Unknown").upper()
        port = flow.get("dport")
        service = f"{port} / {proto}" if port not in (None, "") else proto
        edge_counts[(src, service, dst)] += _flow_weight(flow)
    top_edges = edge_counts.most_common(10)
    # Keep source, service, and destination nodes in separate layers. Reusing
    # one IP node on both sides turns bidirectional traffic into a graph cycle,
    # which the Sankey layout cannot resolve safely.
    node_keys: list[tuple[str, str]] = []
    for (src, service, dst), _ in top_edges:
        for key in (("source", src), ("service", service), ("destination", dst)):
            if key not in node_keys:
                node_keys.append(key)
    indices = {key: index for index, key in enumerate(node_keys)}
    links: list[dict[str, Any]] = []
    for (src, service, dst), value in top_edges:
        links.append({"source": indices[("source", src)], "target": indices[("service", service)], "value": value})
        links.append({"source": indices[("service", service)], "target": indices[("destination", dst)], "value": value})
    return {"nodes": [{"name": name, "layer": layer} for layer, name in node_keys], "links": links}


def _network(flows: list[dict[str, Any]], limit: int = 12) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    for flow in flows:
        for field in ("src", "dst"):
            if flow.get(field):
                counts[str(flow[field])] += _flow_weight(flow)
    top = counts.most_common(limit)
    output: list[dict[str, Any]] = []
    for index, (name, size) in enumerate(top):
        angle = 2 * math.pi * index / max(1, len(top))
        output.append(
            {
                "x": round(50 + math.cos(angle) * 36, 2),
                "y": round(50 + math.sin(angle) * 36, 2),
                "size": size,
                "name": name,
                "private": not is_public_ipv4(name),
            }
        )
    return output


def _map_flows(flows: list[dict[str, Any]], osint: dict[str, Any], limit: int = 50) -> list[dict[str, Any]]:
    aggregate: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "protocols": set(),
            "traffic_slices": defaultdict(lambda: {"packets": 0, "bytes": 0}),
        }
    )
    label = _time_labeler(flows)
    for flow in flows:
        protocol = str(flow.get("proto") or "Unknown").upper()
        minute = _flow_minute(flow)
        flow_packets = _flow_weight(flow)
        flow_bytes = _flow_bytes(flow)
        for field in ("src", "dst"):
            ip = flow.get(field)
            if not ip or not is_public_ipv4(str(ip)):
                continue
            row = aggregate[str(ip)]
            row["packets"] += flow_packets
            row["bytes"] += flow_bytes
            row["protocols"].add(protocol)
            if minute is not None:
                traffic_slice = row["traffic_slices"][(protocol, minute)]
                traffic_slice["packets"] += flow_packets
                traffic_slice["bytes"] += flow_bytes

    return _located_map_rows(aggregate, osint, label, limit)


def process_map_rows(endpoints: list[dict], osint: dict) -> list[dict]:
    """Apply the dashboard's GeoIP, reputation and ranking rules to matched flow totals."""
    aggregate = {
        e["ip"]: {"packets": e["packets"], "bytes": e["byte_count"], "protocols": e["protocols"], "traffic_slices": {}}
        for e in endpoints
        if is_public_ipv4(e["ip"])
    }
    return _located_map_rows(aggregate, osint, str, 50)


def _located_map_rows(aggregate, osint, label, limit):
    output: list[dict[str, Any]] = []
    for ip, row in sorted(aggregate.items(), key=lambda item: item[1]["packets"], reverse=True):
        location = GeoIP.lookup(ip)
        if not location:
            continue
        reputation = (osint or {}).get("ips", {}).get(ip, {})
        reputation = reputation if isinstance(reputation, dict) else {}
        score = max(
            _as_number(reputation.get("score")),
            _as_number(reputation.get("abuseConfidenceScore")) / 100,
        )
        status = "Review" if score >= 0.35 else "Expected"
        # A low score only means "expected" if a reputation provider actually
        # answered for this IP. Reverse-DNS and GeoIP annotations are attached
        # to every public IP and are not an assessment.
        assessed = any(key not in _NON_ASSESSMENT_KEYS for key in reputation)
        byte_count = int(row["bytes"])
        byte_label = (
            f"{byte_count / 1_048_576:.1f} MB" if byte_count >= 1_048_576 else f"{max(1, byte_count // 1024)} KB"
        )
        output.append(
            {
                "ip": ip,
                "city": location.get("city") or "Unknown",
                "country": location.get("country") or "Unknown",
                "continent": location.get("continent") or "Unknown",
                "coordinates": [location["lon"], location["lat"]],
                "packets": int(row["packets"]),
                "byte_count": byte_count,
                "bytes": byte_label,
                "protocols": sorted(row["protocols"]),
                "traffic_slices": [
                    {
                        "protocol": protocol,
                        "time": label(minute),
                        "packets": int(values["packets"]),
                        "bytes": int(values["bytes"]),
                        "ts": _minute_iso(minute),
                    }
                    for (protocol, minute), values in sorted(row["traffic_slices"].items())
                ],
                # ``status`` keeps its two historical values because the client
                # switches on the exact string; ``assessed``/``assessment`` say
                # whether that verdict is backed by any reputation data.
                "status": status,
                "color": "#ffbd59" if status == "Review" else "#47a8ff",
                "assessed": assessed,
                "assessment": status if assessed or status == "Review" else "Not assessed",
            }
        )
        if len(output) >= limit:
            break
    return output


def _analysis_rdns_map(analysis: Analysis) -> dict[str, str]:
    """Combine persisted PTR data with still-valid cached resolutions."""
    artifacts = analysis.session_artifacts or {}
    rdns_map: dict[str, str] = {}
    for ip, hostname in (artifacts.get("rdns_map") or {}).items():
        cleaned = str(hostname or "").strip().rstrip(".")
        if ip and cleaned:
            rdns_map[str(ip)] = cleaned
    for ip, details in ((analysis.osint or {}).get("ips") or {}).items():
        if isinstance(details, dict) and details.get("ptr"):
            cleaned = str(details["ptr"]).strip().rstrip(".")
            if cleaned:
                rdns_map.setdefault(str(ip), cleaned)

    candidates = {
        str(ioc.value) for ioc in analysis.iocs if ioc.ioc_type.value == "ip" and is_public_ipv4(str(ioc.value))
    }
    candidates.update(
        str(ip) for ip in ((analysis.features or {}).get("artifacts") or {}).get("ips") or [] if is_public_ipv4(str(ip))
    )
    missing = sorted(candidates.difference(rdns_map))
    if missing:
        try:
            for ip, hostname in get_rdns_cache().get_batch(missing).items():
                cleaned = str(hostname or "").strip().rstrip(".")
                if cleaned:
                    rdns_map[ip] = cleaned
        except Exception:
            logging.getLogger(__name__).debug("Could not read cached reverse DNS names for the workbench")
    return rdns_map


def _evidence_rows(analysis: Analysis | None) -> list[dict[str, Any]]:
    if analysis is None:
        return []
    source = Path(analysis.pcap_path).name
    rdns_map = _analysis_rdns_map(analysis)
    if analysis.iocs:
        return [
            {
                "value": ioc.value,
                "hostname": rdns_map.get(str(ioc.value)),
                "type": ioc.ioc_type.value.title()
                if ioc.ioc_type.value in {"domain", "hash"}
                else ioc.ioc_type.value.upper(),
                "context": ioc.context or "Observed in capture",
                "status": ioc.severity.value.title(),
                "source": source,
            }
            for ioc in sorted(
                analysis.iocs,
                key=lambda item: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item.severity.value, 4),
            )[:100]
        ]

    artifacts = (analysis.features or {}).get("artifacts") or {}
    rows: list[dict[str, Any]] = []
    labels = {"ips": "IP", "domains": "Domain", "hashes": "Hash", "ja3": "JA3", "urls": "URL"}
    for key, label in labels.items():
        values = (
            ja3_artifact_contexts(artifacts).items()
            if key == "ja3"
            else ((value, "Observed in capture") for value in artifacts.get(key) or [])
        )
        for value, context in values:
            rows.append(
                {
                    "value": str(value),
                    "hostname": rdns_map.get(str(value)) if label == "IP" else None,
                    "type": label,
                    "context": context,
                    "status": "Observed",
                    "source": source,
                }
            )
    return rows[:100]


def _raw_flow_rows(flows: list[dict[str, Any]], limit: int = 250) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for flow in flows[:limit]:
        times = _sample_sequence(flow.get("pkt_times"))
        timestamp = flow.get("first_ts") or (times[0] if times else None)
        try:
            first_seen = datetime.fromtimestamp(float(timestamp), UTC).strftime("%H:%M:%S")
        except (OSError, OverflowError, TypeError, ValueError):
            first_seen = "—"
        proto = str(flow.get("proto") or "Unknown").upper()
        dport = flow.get("dport")
        rows.append(
            {
                "first_seen": first_seen,
                "source": str(flow.get("src") or "—"),
                "destination": str(flow.get("dst") or "—"),
                "protocol": f"{proto}/{dport}" if dport not in (None, "") else proto,
                "packets": _flow_weight(flow),
                "bytes": _flow_bytes(flow),
            }
        )
    return rows


def _osint_rows(analysis: Analysis | None, evidence: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    from app.contracts.reputation import provider_number, provider_text
    from app.detectors.registry import reputation_signals
    from app.pipeline.osint import provider_status

    if analysis is None or not analysis.osint:
        return []
    osint = analysis.osint
    names = {"vt": "VirusTotal", "abuseipdb": "AbuseIPDB", "greynoise": "GreyNoise", "shodan": "Shodan", "otx": "OTX"}
    rows = []
    for group, kind in (("ips", "IP"), ("domains", "Domain")):
        saved = osint.get(group) or {}
        # Reserve preview slots for visible IOCs so a capped provider table never hides their answer.
        visible = (row["value"] for row in evidence or [] if row["type"] == kind and row["value"] in saved)
        keys = dict.fromkeys(chain(visible, islice(saved, 100)))
        for value in islice(keys, 100):
            details = saved[value] if isinstance(saved[value], dict) else {}
            providers = {}
            answers = {}
            for key, label in names.items():
                result = details.get(key)
                if not isinstance(result, dict):
                    continue
                status = "skipped" if result.get("_skipped") else provider_status([result])
                providers[label] = status
                if status == "ok":
                    answers[key] = result
            vt = answers.get("vt")
            abuse = answers.get("abuseipdb")
            score = provider_number(abuse, "data", "abuseConfidenceScore")
            score_source = "AbuseIPDB confidence"
            if score is None:
                score = provider_number(vt, "data", "attributes", "last_analysis_stats", "malicious")
                score_source = "VirusTotal malicious engines"
            verdict = "Observed"
            if reputation_signals(answers):
                verdict = "Malicious"
            elif answers.get("greynoise", {}).get("classification") == "benign":
                verdict = "Benign"
            elif score is not None:
                verdict = "No malicious verdict"
            rows.append(
                {
                    "value": str(value),
                    "kind": kind,
                    "providers": providers,
                    "verdict": verdict,
                    "hostname": (provider_text(details, "ptr") or "").rstrip(".") or None,
                    "organization": provider_text(vt, "data", "attributes", "as_owner")
                    or provider_text(abuse, "data", "isp")
                    or "No organization data",
                    "score": score,
                    "score_source": score_source if score is not None else None,
                }
            )
    return rows


def _attack_timeline_chart_rows(events: list[dict], capture_start: float | None) -> list[dict[str, Any]]:
    """Project saved timeline evidence onto the React scatter chart's numeric axes."""
    from app.analysis.narrator import parse_observed_time

    if capture_start is None:
        # Beacon-only analyses may have observed event times but no saved flow
        # bounds. Anchor their chart to the earliest observed event.
        observed_times = []
        for event in events:
            if isinstance(event, dict) and event.get("time_observed") is not False:
                observed = parse_observed_time(event.get("timestamp"))
                if observed is not None:
                    observed_times.append(observed.timestamp())
        capture_start = min(observed_times, default=None)
        if capture_start is None:
            return []
    severity_levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    rows = []
    for event in events:
        if not isinstance(event, dict) or event.get("time_observed") is False:
            continue
        observed = parse_observed_time(event.get("timestamp"))
        severity_label = str(event.get("severity") or "").lower()
        severity = severity_levels.get(severity_label)
        if observed is None or severity is None:
            continue
        rows.append(
            {
                **event,
                "time": round(max(0, observed.timestamp() - capture_start) / 60, 2),
                "severity_label": severity_label,
                "severity": severity,
                "size": severity + 1,
            }
        )
    rows.sort(key=lambda row: (row["time"], -row["severity"]))
    return rows


def _dashboard_home() -> dict[str, Any]:
    config = get_config_manager().load()
    return {
        "lat": _as_number(config.get("cfg_home_lat"), 0),
        "lon": _as_number(config.get("cfg_home_lon"), 0),
        "city": config.get("cfg_home_city") or "Home",
        "country": config.get("cfg_home_country") or "",
        "continent": config.get("cfg_home_continent") or "",
    }


def _heatmap_window(charts: dict[str, Any], capture_start: float | None) -> dict[str, float] | None:
    """Where the heatmap buckets sit in the capture, as an offset from capture start and a span."""
    start = _finite_timestamp(charts.get("heatmap_start"))
    span = _finite_timestamp(charts.get("heatmap_span_seconds"))
    if not charts.get("heatmap") or start is None or span is None or span <= 0 or capture_start is None:
        return None
    return {"start_offset_seconds": round(max(0.0, start - capture_start), 3), "span_seconds": round(span, 3)}


def _dashboard_state(analysis: Analysis | None) -> dict[str, Any]:
    if analysis is None:
        return {
            "risk": "N/A",
            "finding_counts": None,
            "packets": 0,
            "flows": 0,
            "alerts": 0,
            "beacons": 0,
            "yara_issues": 0,
            "cert_issues": 0,
            "protocols": [],
            "traffic": [],
            "top_talkers": [],
            "top_ips": [],
            "top_domains": [],
            "map_flows": [],
            "evidence": [],
            "evidence_total": 0,
            "packet_sizes": [],
            "inter_arrivals": [],
            "heatmap": [],
            "heatmap_window": None,
            "sankey": {"nodes": [], "links": []},
            "network": [],
            "attack_timeline": [],
            "report": "",
            "llm_report": None,
            "egress": None,
            "report_egress": None,
            "stages": [],
            "warnings": [],
            "raw_flows": [],
            "attack_mapping": {},
            "osint_rows": [],
            "dns_analysis": {},
            "tls_analysis": {},
            "yara_results": {},
            "capture_summary": {
                "packet_count": 0,
                "flow_count": 0,
                "endpoint_count": 0,
                "parsed_traffic_bytes": 0,
                "parsed_packet_count": 0,
                "capture_file_bytes": None,
                "first_seen": None,
                "last_seen": None,
                "duration_seconds": None,
                "byte_coverage": "unknown",
            },
            "protocol_distribution": [],
            "endpoint_ranking": [],
            "traffic_replay": {
                "events": [],
                "sampled_event_count": 0,
                "returned_event_count": 0,
                "max_events": _TRAFFIC_REPLAY_MAX_EVENTS,
                "truncated": False,
                "sampled_flow_count": 0,
                "total_flow_count": 0,
                "represented_packet_count": 0,
                "total_packet_count": 0,
                "first_seen": None,
                "last_seen": None,
                "coverage": "unavailable",
            },
        }

    features = analysis.features or {}
    flows = features.get("flows") or []
    artifacts = analysis.session_artifacts or {}
    beacon_rows = artifacts.get("beacon_records") or features.get("beacon_records") or []
    beacons = sum(1 for row in beacon_rows if _as_number(row.get("score")) >= 0.6)
    yara = analysis.yara_results or {}
    yara_issues = int(_as_number(yara.get("matched"), 0))
    tls = analysis.tls_analysis or {}
    cert_issues = int(_as_number(tls.get("self_signed"), 0) + _as_number(tls.get("expired"), 0))
    evidence = _evidence_rows(analysis)
    finding_counts = None
    risk = "LOW"
    if analysis.detector_versions or analysis.findings:
        # The raw stage counters and persisted IOC severities can describe the same finding.
        finding_counts = Counter(f.severity for f in analysis.findings if not f.suppressed)
        alerts = finding_counts["high"] + finding_counts["critical"]
        for severity in ("critical", "high", "medium"):
            if finding_counts[severity]:
                risk = severity.upper()
                break
    else:
        alerts = sum(1 for item in analysis.iocs if item.severity.value in {"high", "critical"})
        if alerts or yara_issues:
            risk = "HIGH"
        elif beacons >= 3 or cert_issues:
            risk = "MEDIUM"

    charts = read_packet_sample_charts(analysis.bootstrap_charts, flows)

    domains = Counter(str(value) for value in (features.get("artifacts") or {}).get("domains") or [])
    capture_summary = _capture_summary(analysis, flows)
    return {
        "risk": risk,
        "finding_counts": dict(finding_counts) if finding_counts is not None else None,
        "packets": analysis.packet_count,
        "flows": len(flows),
        "alerts": alerts,
        "beacons": beacons,
        "yara_issues": yara_issues,
        "cert_issues": cert_issues,
        "protocols": _protocol_rows(flows),
        "traffic": _traffic_rows(flows),
        "top_talkers": _top_talkers(flows),
        "top_ips": _top_ips(flows),
        "top_domains": [{"name": name, "value": value} for name, value in domains.most_common(10)],
        "map_flows": _map_flows(flows, analysis.osint or {}),
        "evidence": evidence,
        "evidence_total": len(analysis.iocs)
        if analysis.iocs
        else sum(len(values) for values in ((features.get("artifacts") or {}).values()) if isinstance(values, list)),
        "packet_sizes": charts["packet_sizes"],
        "inter_arrivals": charts["inter_arrivals"],
        "heatmap": charts["heatmap"],
        "heatmap_window": _heatmap_window(charts, capture_summary["first_seen"]),
        "sankey": _sankey(flows),
        "network": _network(flows),
        "attack_timeline": _attack_timeline_chart_rows(
            displayed_attack_timeline(analysis) or [], capture_summary["first_seen"]
        ),
        "report": analysis.report or "",
        "llm_report": artifacts.get("llm_report"),
        "egress": (analysis.capture_metrics or {}).get("egress")
        or (artifacts.get("evidence_provenance") or {}).get("egress"),
        "report_egress": (analysis.capture_metrics or {}).get("report_egress") or artifacts.get("report_egress"),
        "stages": artifacts.get("pipeline_stages") or [],
        "warnings": artifacts.get("pipeline_warnings") or [],
        "raw_flows": _raw_flow_rows(flows),
        "attack_mapping": analysis.attack_mapping or {},
        "osint_rows": _osint_rows(analysis, evidence),
        "dns_analysis": analysis.dns_analysis or {},
        "tls_analysis": analysis.tls_analysis or {},
        "yara_results": analysis.yara_results or {},
        "capture_summary": capture_summary,
        "protocol_distribution": _protocol_distribution(flows),
        "endpoint_ranking": _endpoint_ranking(flows),
        "traffic_replay": _traffic_replay(flows, capture_summary),
    }


def public_config() -> dict[str, Any]:
    """Return saved configuration without exposing provider secrets to the browser.

    The secret set is :data:`app.utils.config_manager.SENSITIVE_KEYS`. A second
    copy here would ship any newly added credential to the browser in clear text.
    """
    manager = get_config_manager()
    config = manager.load()
    result = {key: value for key, value in config.items() if key in PUBLIC_CONFIG_KEYS and key not in SENSITIVE_KEYS}
    result["configured_providers"] = {key: bool(config.get(key)) for key in SENSITIVE_KEYS}
    prior_egress_keys = SENSITIVE_KEYS - {"cfg_openai_key"}  # the legacy key may serve local LM Studio
    provider = config.get("cfg_llm_provider")
    cloud_subscription = (
        provider in {"openai", "anthropic"} and config.get(f"cfg_{provider}_auth_mode") == "subscription"
    )
    explicit_keys = getattr(manager, "explicit_keys", lambda: set())()
    result["egress_policy_upgrade_notice"] = "cfg_egress_policy" not in explicit_keys and (
        any(config.get(key) for key in prior_egress_keys) or cloud_subscription
    )
    return result


class _DashboardCache:
    """Observe commits from any connection and retain a few rendered analyses."""

    def __init__(self):
        self.lock = Lock()
        self.repo = None
        self.connection = None
        self.generation = 0
        self.entries = OrderedDict()

    def _revision(self, repo: CaseRepository) -> int:
        if self.repo is not repo:
            if self.connection is not None:
                self.connection.close()
            self.connection = connect_sqlite(repo._db_path, check_same_thread=False)
            self.repo = repo
            self.entries.clear()
        revision = self.connection.execute("PRAGMA data_version").fetchone()[0]
        if self.generation != revision:
            self.entries.clear()
            self.generation = revision
        return revision

    def get(self, repo: CaseRepository, analysis_id: str | None) -> tuple[str | None, dict[str, Any]]:
        if analysis_id is None:
            return None, _dashboard_state(None)
        with self.lock:
            revision = self._revision(repo)
            cached = self.entries.get(analysis_id)
            if cached and monotonic() < cached[0]:
                self.entries.move_to_end(analysis_id)
            else:
                cached = None
        if cached:
            return cached[1], deepcopy(cached[2])

        analysis = repo.get_analysis(analysis_id)
        dashboard = _dashboard_state(analysis)
        if analysis is None:
            return None, dashboard
        with self.lock:
            if self.repo is repo and self._revision(repo) == revision:
                # GeoIP and cached PTR enrichment can change independently of
                # the case database, so also expire entries after 30 seconds.
                self.entries[analysis_id] = (monotonic() + 30, analysis.case_id, dashboard)
                self.entries.move_to_end(analysis_id)
                if len(self.entries) > 8:
                    self.entries.popitem(last=False)
        return analysis.case_id, deepcopy(dashboard)


_DASHBOARD_CACHE = _DashboardCache()


def build_workbench_state(repo: CaseRepository, analysis_id: str | None = None) -> dict[str, Any]:
    """Create the single bootstrap payload used by the production workbench.

    Each listed case is read once, through a summary query that leaves the
    analysis evidence blobs compressed; only the one active analysis is loaded
    in full for the dashboard.
    """
    from app.services.jobs import dispatcher_ready

    summaries = repo.list_case_summaries(limit=100)
    latest_case, latest_summary = _latest_case_and_analysis(summaries)
    analyses_by_case = {case.id: analyses for case, analyses in summaries}
    capture_count = len(analyses_by_case.get(latest_case.id, [])) if latest_case else 0
    selected_id = analysis_id or (latest_summary.id if latest_summary else None)
    active_case_id, dashboard = _DASHBOARD_CACHE.get(repo, selected_id)
    if analysis_id:
        from fastapi import HTTPException

        if active_case_id is None:
            raise HTTPException(status_code=404, detail="analysis_not_found")
        if active_case_id in analyses_by_case:
            selected_case = next(pair for pair in summaries if pair[0].id == active_case_id)
        else:
            selected_case = repo.get_case_summary(active_case_id)
        latest_case = selected_case[0] if selected_case else None
        selected_analyses = selected_case[1] if selected_case else []
        capture_count = len(selected_analyses)
        latest_summary = next((item for item in selected_analyses if item.id == selected_id), None)
    upload_names: dict = {}
    jobs = _serialize_jobs(repo, {case.id: case.title for case, _ in summaries}, upload_names=upload_names)
    capture_name = None
    if latest_summary and active_case_id:
        key = (active_case_id, latest_summary.pcap_path)
        capture_name = upload_names.get(key) or repo.capture_display_name(*key)
        upload_names[key] = capture_name
        for row in dashboard["evidence"]:
            row["source"] = capture_name
    cases = _serialize_cases(summaries, upload_names)
    dashboard["home"] = _dashboard_home()
    tools = [
        {"name": "tshark", "ready": bool(shutil.which("tshark"))},
        {"name": "Zeek", "ready": bool(shutil.which("zeek"))},
        {"name": "worker", "ready": dispatcher_ready(repo)},
    ]
    return {
        "version": __version__,
        "capture_count": capture_count,
        "analysis_complete": active_case_id is not None,
        "active_case_id": latest_case.id if latest_case else None,
        "active_capture_name": capture_name,
        "active_case_title": latest_case.title if latest_case else None,
        "active_analysis_id": selected_id if active_case_id is not None else None,
        "dashboard": dashboard,
        "cases": cases,
        "jobs": jobs,
        "config": public_config(),
        "system": {
            "healthy": all(tool["ready"] for tool in tools),
            "tools": tools,
            "preserve_saved_data": os.getenv("PCAP_HUNTER_PRESERVE_SAVED_DATA") == "1",
        },
    }
