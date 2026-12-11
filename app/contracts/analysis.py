"""Inputs shared by the analysis finalizer and its adapters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from app.contracts.blobs import JsonValue


@dataclass(frozen=True)
class Ja3Evidence:
    records: list[dict[str, JsonValue]]
    summary: dict[str, JsonValue]
    coverage: Literal["complete", "not_run", "unavailable"]


@dataclass(frozen=True)
class CaptureInput:
    """Identity computed by the trusted worker over the parser's snapshot."""

    sha256: str
    byte_count: int
    rules_sha256: str | None = None


@dataclass(frozen=True)
class FinalizationInput:
    case_id: str
    pcap_path: str
    pcap_hash: str
    packet_count: int
    features: dict[str, JsonValue]
    osint: dict[str, JsonValue]
    yara_results: dict[str, JsonValue] | None
    dns_analysis: dict[str, JsonValue] | None
    tls_analysis: dict[str, JsonValue] | None
    beacon_records: list[dict[str, JsonValue]]
    zeek_tables: dict[str, list[dict[str, JsonValue]]]
    zeek_log_paths: dict[str, str]
    ja3: Ja3Evidence
    carved_items: list[dict[str, JsonValue]]
    stages_run: list[str]
    warnings: list[str]
    duration_seconds: float | None
    report: str
    provenance: dict[str, JsonValue] | None
    rdns_map: dict[str, str]
    analysis_id: str | None = None
    analyzed_at: datetime | None = None
    detection_profile: str = "default"
    perf: JsonValue = None
