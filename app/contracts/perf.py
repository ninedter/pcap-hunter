"""Versioned per-stage performance block stored on ``capture_metrics``."""

from __future__ import annotations

import logging
import math
from collections.abc import Mapping

from app.contracts.blobs import JsonValue, UnsupportedBlobVersion

logger = logging.getLogger(__name__)

PERF_SCHEMA_VERSION = 1

# Canonical stage order. Parallel stages finish in arrival order; readers and
# the benchmark table see this order instead.
STAGE_ORDER = (
    "pcap_count",
    "pyshark_pass",
    "zeek",
    "dns_analysis",
    "tls_certs",
    "beacon",
    "carve",
    "http_analysis",
    "zeek_notice",
    "zeek_files",
    "attack_mapping",
)

_FLOATS = ("wall_seconds", "child_cpu_seconds")
_INTS = ("peak_rss_bytes", "bytes_read", "bytes_written")


def _required_float(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("perf timing must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("perf timing must be finite")
    if value < 0:
        raise ValueError("perf timing must be nonnegative")
    return float(value)


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, float) or not isinstance(value, int):
        raise ValueError("perf byte count must be an integer")
    if value < 0:
        raise ValueError("perf byte count must be nonnegative")
    return value


def _upgrade_stage(raw: JsonValue) -> dict[str, JsonValue]:
    if not isinstance(raw, dict):
        raise ValueError("perf stage must be an object")
    stage: dict[str, JsonValue] = dict(raw)
    stage["wall_seconds"] = _required_float(raw.get("wall_seconds", 0))
    stage["child_cpu_seconds"] = _required_float(raw.get("child_cpu_seconds", 0))
    for key in _INTS:
        stage[key] = _optional_int(raw.get(key))
    partial = raw.get("partial", False)
    if not isinstance(partial, bool):
        raise ValueError("perf partial flag must be a boolean")
    stage["partial"] = partial
    return stage


def _ordered(stages: dict[str, JsonValue]) -> dict[str, JsonValue]:
    ordered = {name: stages[name] for name in STAGE_ORDER if name in stages}
    for name in sorted(stages):
        if name not in ordered:
            ordered[name] = stages[name]
    return ordered


def upgrade_perf(payload: JsonValue) -> dict[str, JsonValue]:
    """Return the current in-memory perf block.

    Version 0 is an unversioned stage map, or a mapping that already holds
    ``stages`` without ``schema_version``. Version 1 is the current envelope.
    A newer ``schema_version`` is rejected so a newer writer cannot be read as
    if it were this shape.

    Args:
        payload: A perf block from a current or older ``capture_metrics`` blob.

    Returns:
        The version-1 block. Missing stage fields become null or false.

    Raises:
        ValueError: The block is not a perf object this version understands.
        UnsupportedBlobVersion: The block was written by a newer version.
    """
    if not isinstance(payload, dict):
        raise ValueError("perf block must be an object")
    marker = payload.get("schema_version", 0)
    if isinstance(marker, bool) or not isinstance(marker, int):
        raise ValueError("invalid perf schema version")
    if marker not in (0, PERF_SCHEMA_VERSION):
        raise UnsupportedBlobVersion(f"Unsupported perf block version {marker}")
    if marker == PERF_SCHEMA_VERSION or isinstance(payload.get("stages"), dict):
        raw_stages = payload.get("stages")
        if not isinstance(raw_stages, dict):
            raise ValueError("perf stages must be an object")
    else:
        raw_stages = {key: value for key, value in payload.items() if key != "schema_version"}
    stages: dict[str, JsonValue] = {}
    for name, raw in raw_stages.items():
        if not isinstance(name, str) or not name:
            raise ValueError("invalid perf stage name")
        stages[name] = _upgrade_stage(raw)
    return {"schema_version": PERF_SCHEMA_VERSION, "stages": _ordered(stages)}


def attach_perf(metrics: dict[str, JsonValue], perf: JsonValue | None) -> None:
    """Store a current perf block on capture metrics.

    An invalid or newer block is logged and left off the metrics. Saving an
    analysis must not fail because instrumentation could not be normalized.

    Args:
        metrics: Capture-metrics object that will be persisted.
        perf: Block recorded by the pipeline, or None when the run had none.
    """
    if perf is None:
        return
    try:
        metrics["perf"] = upgrade_perf(perf)
    except (UnsupportedBlobVersion, TypeError, ValueError):
        logger.warning("dropping invalid perf block", exc_info=True)


def copy_perf(source: Mapping[str, JsonValue] | None, destination: dict[str, JsonValue]) -> None:
    """Keep a perf block when capture metrics are rebuilt for a later stage.

    Args:
        source: Metrics from before the rebuild.
        destination: Metrics that replaced ``source``.
    """
    if not isinstance(source, Mapping):
        return
    perf = source.get("perf")
    if isinstance(perf, dict):
        destination["perf"] = perf
