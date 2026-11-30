"""Versioned per-stage performance block stored on ``capture_metrics``."""

from __future__ import annotations

import logging
from collections.abc import Mapping

from app.contracts.blobs import JsonValue, UnsupportedBlobVersion

logger = logging.getLogger(__name__)

PERF_SCHEMA_VERSION = 1
CHILD_CPU_SCOPE = "process_wide_interval"
RSS_SCOPE = "process_and_children_high_water"

# Parallel membership follows the runner's executor boundaries.
PARALLEL_GROUPS = {
    "parse": ("pyshark_pass", "zeek"),
    "post_parse": ("dns_analysis", "tls_certs", "beacon", "carve"),
}

STAGE_ORDER = (
    "pcap_count",
    *PARALLEL_GROUPS["parse"],
    *PARALLEL_GROUPS["post_parse"],
    "http_analysis",
    "zeek_notice",
    "zeek_files",
    "attack_mapping",
    "yara_scan",
    "osint",
    "llm",
)

_MAX_SECONDS = (1 << 53) - 1
_MAX_BYTES = (1 << 63) - 1


def _seconds(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= _MAX_SECONDS:
        raise ValueError("perf timing must be a finite nonnegative number in range")
    return float(value)


def _optional_seconds(value: object) -> float | None:
    return None if value is None else _seconds(value)


def _optional_bytes(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= _MAX_BYTES:
        raise ValueError("perf byte count must be a nonnegative integer in range")
    return value


def _upgrade_stage(raw: JsonValue) -> dict[str, JsonValue]:
    if not isinstance(raw, dict):
        raise ValueError("perf stage must be an object")
    partial = raw.get("partial", False)
    if not isinstance(partial, bool):
        raise ValueError("perf partial flag must be a boolean")
    return {
        "wall_seconds": _seconds(raw.get("wall_seconds")),
        "child_cpu_seconds": _optional_seconds(raw.get("child_cpu_seconds")),
        "peak_rss_bytes": _optional_bytes(raw.get("peak_rss_bytes")),
        "bytes_read": _optional_bytes(raw.get("bytes_read")),
        "bytes_written": _optional_bytes(raw.get("bytes_written")),
        "partial": partial,
    }


def perf_block(stages: dict[str, JsonValue], groups: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Assemble trusted samples in canonical order with their resource scopes."""
    return {
        "schema_version": PERF_SCHEMA_VERSION,
        "child_cpu_scope": CHILD_CPU_SCOPE,
        "rss_scope": RSS_SCOPE,
        "stages": {name: stages[name] for name in STAGE_ORDER if name in stages},
        "parallel_groups": {name: groups[name] for name in PARALLEL_GROUPS if name in groups},
    }


def upgrade_perf(payload: JsonValue) -> dict[str, JsonValue]:
    """Validate recognized samples and upgrade older blocks to the current shape.

    Version 0 is an unversioned stage map or an unversioned envelope. Earlier
    blocks lacked aggregate CPU readings. Infer ambiguous group membership
    from stages present and leave the group's aggregate reading unavailable.
    """
    if not isinstance(payload, dict):
        raise ValueError("perf block must be an object")
    marker = payload.get("schema_version", 0)
    if type(marker) is not int:
        raise ValueError("invalid perf schema version")
    if marker not in (0, PERF_SCHEMA_VERSION):
        raise UnsupportedBlobVersion("Unsupported perf block version")
    if marker == PERF_SCHEMA_VERSION or "stages" in payload:
        raw_stages = payload.get("stages")
        if not isinstance(raw_stages, dict):
            raise ValueError("perf stages must be an object")
    else:
        raw_stages = {key: value for key, value in payload.items() if key != "schema_version"}
    if raw_stages.keys() - STAGE_ORDER:
        raise ValueError("unrecognized perf stage")
    stages = {name: _upgrade_stage(raw) for name, raw in raw_stages.items()}

    if "parallel_groups" in payload:
        raw_groups = payload["parallel_groups"]
        if not isinstance(raw_groups, dict) or raw_groups.keys() - PARALLEL_GROUPS.keys():
            raise ValueError("unrecognized perf parallel group")
        groups = {}
        for name, raw in raw_groups.items():
            if not isinstance(raw, dict):
                raise ValueError("perf parallel group must be an object")
            groups[name] = {"child_cpu_seconds": _optional_seconds(raw.get("child_cpu_seconds"))}
    else:
        groups = {
            name: {"child_cpu_seconds": None}
            for name, members in PARALLEL_GROUPS.items()
            if sum(member in stages for member in members) > 1
        }
    return perf_block(stages, groups)


def attach_perf(metrics: dict[str, JsonValue], perf: JsonValue | None) -> None:
    """Attach valid optional timing metadata without blocking evidence storage."""
    if perf is None:
        return
    try:
        metrics["perf"] = upgrade_perf(perf)
    except (TypeError, ValueError, OverflowError):
        logger.warning("dropping invalid perf block", exc_info=True)


def copy_perf(source: Mapping[str, JsonValue] | None, destination: dict[str, JsonValue]) -> None:
    """Keep validated timing when capture metrics are rebuilt for a later stage."""
    if isinstance(source, Mapping):
        attach_perf(destination, source.get("perf"))
