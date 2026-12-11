"""Bounded, versioned JSON encoding for persisted evidence and settings."""

from __future__ import annotations

import gzip
import io
import json
import math
import re
import zlib
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from typing import Literal, TypeAlias

# Keep the exported alias in its existing runtime representation.
JsonValue: TypeAlias = "None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]"  # noqa: UP040
# Keep the exported alias in its existing runtime representation.
BlobKind: TypeAlias = Literal[  # noqa: UP040
    "features",
    "osint",
    "yara",
    "dns",
    "tls",
    "attack_mapping",
    "capture_metrics",
    "session_artifacts",
    "correlations",
    "findings",
    "detector_versions",
    "attack_timeline",
    "job_options",
    "job_result",
    "evidence_manifest",
    "evidence_record",
    "agent_permissions",
    "agent_cases",
    "agent_retry",
    "osint_cache",
    "saved_config",
    "flow_lineage",
]

_VERSION = 1
# A default-limit capture may produce 200,000 distinct flows and over 50 MiB
# of JSON before compression. Keep a finite ceiling for corrupt/restored rows.
MAX_STORED_JSON_BYTES = 512 * 1024 * 1024
_MAX_DECODED_BYTES = MAX_STORED_JSON_BYTES
_SMALL_DECODED_BYTES = 8 * 1024 * 1024
_EVIDENCE_DECODED_BYTES = 32 * 1024 * 1024
_MAX_NESTING = 100
_LARGE_KINDS = frozenset(
    {
        "features",
        "osint",
        "yara",
        "dns",
        "tls",
        "attack_mapping",
        "capture_metrics",
        "session_artifacts",
        "correlations",
        "attack_timeline",
        "job_result",
    }
)
_EVIDENCE_KINDS = frozenset({"evidence_manifest", "evidence_record"})
_FLAT = frozenset({"job_options", "job_result", "evidence_manifest", "evidence_record", "agent_retry", "saved_config"})
_LIST = frozenset({"correlations", "findings", "attack_timeline", "agent_permissions", "agent_cases"})
_DICT = frozenset(
    {
        "features",
        "detector_versions",
        "osint",
        "yara",
        "dns",
        "tls",
        "attack_mapping",
        "capture_metrics",
        "session_artifacts",
        "job_options",
        "job_result",
        "evidence_manifest",
        "evidence_record",
        "agent_retry",
        "osint_cache",
        "saved_config",
        "flow_lineage",
    }
)
_CREDENTIAL_QUERY_RE = re.compile(
    r"(?i)([?&](?:[A-Za-z0-9]+[-_])*"
    r"(?:access[-_]?token|client[-_]?secret|api[-_]?key|apikey|authorization|password|secret|token|auth|key)=)"
    r"([^&#\s\"']*)"
)


class UnsupportedBlobVersion(ValueError):
    """Saved evidence was written by a newer, unsupported application version."""


def redact_stored_osint(value: JsonValue) -> JsonValue:
    """Remove credential query values recursively before case persistence."""
    if isinstance(value, str):
        return _CREDENTIAL_QUERY_RE.sub(lambda match: f"{match.group(1)}***", value)
    if isinstance(value, dict):
        return {key: redact_stored_osint(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_stored_osint(item) for item in value]
    return value


def _clean(value: object, depth: int = 0) -> JsonValue:
    if depth > _MAX_NESTING:
        raise ValueError("JSON nesting limit exceeded")
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    module = type(value).__module__.split(".")[0]
    if module in {"numpy", "pandas"}:
        if type(value).__name__ in {"NAType", "NaTType"}:
            return None
        if getattr(value, "shape", None) == () and callable(getattr(value, "item", None)):
            return _clean(value.item(), depth)
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (list, tuple)):
        return [_clean(item, depth + 1) for item in value]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("JSON object keys must be strings")
        return {key: _clean(item, depth + 1) for key, item in value.items()}
    raise TypeError(f"Unsupported JSON value: {type(value).__name__}")


def normalize_json(value: object) -> JsonValue:
    """Convert supported scalar adapters and reject arbitrary evidence objects."""
    return _clean(value)


def _check_shape(kind: BlobKind, payload: JsonValue) -> JsonValue:
    if kind in _LIST and not isinstance(payload, list):
        raise ValueError(f"{kind} must be a list")
    if kind in _DICT and not isinstance(payload, dict):
        raise ValueError(f"{kind} must be an object")
    return payload


def _decoded_limit(kind: BlobKind) -> int:
    """Bound each data class before JSON parsing or storage."""
    if kind in _LARGE_KINDS:
        return _MAX_DECODED_BYTES
    if kind in _EVIDENCE_KINDS:
        return min(_MAX_DECODED_BYTES, _EVIDENCE_DECODED_BYTES)
    return min(_MAX_DECODED_BYTES, _SMALL_DECODED_BYTES)


def findings_payload_budget() -> int:
    """Bytes available for findings and their separators inside the stored envelope."""
    return _decoded_limit("findings") - len(encode_blob("findings", []))


def json_bytes(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def encode_blob(kind: BlobKind, payload: JsonValue, *, gzip_bytes: bool = False) -> bytes:
    """Encode a current-version payload, preserving its historical wire layout."""
    data = _check_shape(kind, _clean(_upgrade_nested(kind, payload)))
    if kind in _FLAT:
        envelope = dict(data)
        envelope["schema_version"] = "1" if kind == "evidence_manifest" else _VERSION
        if kind == "job_result":
            envelope.setdefault("kind", "analysis")
    else:
        envelope = {"schema_version": _VERSION, "kind": kind, "data": data}
    raw = json_bytes(envelope)
    if len(raw) > _decoded_limit(kind):
        raise ValueError("JSON blob size limit exceeded")
    return gzip.compress(raw, compresslevel=6, mtime=0) if gzip_bytes else raw


def _read_limited(kind: BlobKind, raw: bytes | str, compressed: bool) -> bytes:
    limit = _decoded_limit(kind)
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if len(raw) > limit:
        raise ValueError("JSON blob size limit exceeded")
    if compressed or raw.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                content = stream.read(limit + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("Invalid compressed JSON blob") from exc
        if len(content) > limit:
            raise ValueError("JSON blob size limit exceeded")
        return content
    return raw


def _check_nesting(raw: bytes) -> None:
    """Reject excessive container depth before JSON parser allocation."""
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 92:  # backslash
                escaped = True
            elif byte == 34:  # quote
                in_string = False
        elif byte == 34:
            in_string = True
        elif byte in (91, 123):  # [ {
            depth += 1
            if depth > _MAX_NESTING:
                raise ValueError("JSON nesting limit exceeded")
        elif byte in (93, 125):  # ] }
            depth -= 1


def _upgrade_flow_lineage(version: int, payload: JsonValue) -> JsonValue:
    """Current flow-lineage shape. Version 0 is a snapshot that predates the sidecar."""
    empty: dict[str, JsonValue] = {
        "transport": None,
        "uid": None,
        "frames": [],
        "frame_min": None,
        "frame_max": None,
        "frames_sampled": False,
        "frames_cap": None,
    }
    if version == 0 or not isinstance(payload, dict):
        return empty
    cleaned = _clean(payload)
    if not isinstance(cleaned, dict):
        return empty
    transport = cleaned.get("transport")
    frames = cleaned.get("frames")
    kept = (
        [frame for frame in frames if type(frame) is int and 1 <= frame <= 2**32 - 1]
        if isinstance(frames, list)
        else []
    )
    frame_min = cleaned.get("frame_min")
    frame_max = cleaned.get("frame_max")
    frames_cap = cleaned.get("frames_cap")
    uid = cleaned.get("uid")
    return {
        "transport": transport if transport in ("tcp", "udp") else None,
        "uid": uid if isinstance(uid, str) and uid else None,
        "frames": kept,
        "frame_min": frame_min if type(frame_min) is int and frame_min > 0 else None,
        "frame_max": frame_max if type(frame_max) is int and frame_max > 0 else None,
        "frames_sampled": cleaned.get("frames_sampled") is True,
        "frames_cap": frames_cap if type(frames_cap) is int and frames_cap > 0 else None,
    }


def _upgrade_nested(kind: BlobKind, payload: JsonValue) -> JsonValue:
    """Upgrade nested blocks whose version is independent of the outer envelope."""
    if kind != "capture_metrics" or not isinstance(payload, dict) or "perf" not in payload:
        return payload
    # Imported lazily: this module is the contract root and must not cycle on import.
    from app.contracts.perf import attach_perf

    upgraded = dict(payload)
    attach_perf(upgraded, upgraded.pop("perf"))
    return upgraded


def upgrade_blob(kind: BlobKind, version: int, payload: JsonValue) -> JsonValue:
    """Validate a version-zero or current payload without modifying saved bytes."""
    if version not in (0, _VERSION):
        raise UnsupportedBlobVersion(f"Unsupported {kind} blob version {version}")
    if kind == "flow_lineage":
        return _upgrade_flow_lineage(version, payload)
    cleaned = _clean(_upgrade_nested(kind, payload))
    return _check_shape(kind, cleaned)


def decode_blob(kind: BlobKind, raw: bytes | str | None, *, compressed: bool = False) -> JsonValue | None:
    """Read old raw/gzip JSON and current envelopes with explicit safety bounds."""
    if raw is None:
        return None
    content = _read_limited(kind, raw, compressed)
    _check_nesting(content)
    try:
        data = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid JSON blob") from exc
    is_envelope = isinstance(data, dict) and (kind in _FLAT or ("kind" in data and "data" in data))
    if is_envelope and "schema_version" in data:
        marker = data["schema_version"]
        if kind == "evidence_manifest" and marker == "1":
            marker = 1
        if type(marker) is not int:
            raise ValueError("Invalid JSON blob schema version")
        if marker != _VERSION:
            raise UnsupportedBlobVersion(f"Unsupported {kind} blob version {marker}")
        if kind in _FLAT:
            if kind == "evidence_manifest":
                return upgrade_blob(kind, marker, data)
            return upgrade_blob(kind, marker, {key: value for key, value in data.items() if key != "schema_version"})
        if data.get("kind") != kind or "data" not in data:
            raise ValueError("JSON blob kind mismatch")
        return upgrade_blob(kind, marker, data["data"])
    return upgrade_blob(kind, 0, data)
