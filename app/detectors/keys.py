"""Observation keys shared by the detector adapters and the attack timeline.

A finding's ID hashes its detector name and observation key (``finding_id``). The
attack timeline reads the same stage rows the detectors read, so it rebuilds the
key here to find the detector's verdict instead of deriving a severity of its own.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from app.contracts.findings import finding_id


def beacon_finding_key(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Observation key of the beacon finding for one beacon stage row, or None without endpoints."""
    src, dst, port = str(row.get("src") or ""), str(row.get("dst") or ""), str(row.get("dport") or "")
    if not src or not dst:
        return None
    return {"src": src, "dst": dst, "port": port, "aggregation": row.get("aggregation")}


def dns_finding_key(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Observation key of a DNS finding (DGA, tunneling, fast flux) for one detection row."""
    domain = row.get("domain")
    return {"domain": str(domain).lower().rstrip(".")} if domain else None


def tls_finding_key(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Observation key of the TLS certificate finding for one certificate alert, or None without a type."""
    kind = str(row.get("type") or "")
    if not kind:
        return None
    return {"dst": str(row.get("dst_ip") or ""), "type": kind, "subject": row.get("subject")}


def yara_rule_name(match: Any) -> str | None:
    """Rule name of one YARA match (a result dict or a bare rule name)."""
    rule = (match.get("rule_name") or match.get("rule")) if isinstance(match, dict) else match
    return rule if isinstance(rule, str) and rule else None


def yara_file_identity(row: Mapping[str, Any]) -> dict[str, str]:
    """The scanned file's part of a YARA finding key: its SHA-256, else its file name."""
    digest = row.get("file_hash") or row.get("sha256")
    if digest:
        return {"sha256": str(digest)}
    return {"file": Path(str(row.get("file_path") or row.get("file") or row.get("filename") or "")).name}


def yara_finding_keys(row: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Observation keys of the YARA findings for one scan result: one per matched rule."""
    identity = yara_file_identity(row)
    rules = (yara_rule_name(match) for match in row.get("matches") or [])
    return [{**identity, "rule": rule} for rule in rules if rule]


def finding_ids(detector: str, keys: Iterable[dict[str, Any] | None]) -> list[str]:
    """IDs of the findings ``detector`` reports for these keys.

    A missing key, or one JSON cannot encode (a NaN left by a DataFrame round trip),
    has no finding and is skipped.
    """
    ids = []
    for key in keys:
        if key:
            try:
                ids.append(finding_id(detector, key))
            except ValueError:
                continue
    return ids
