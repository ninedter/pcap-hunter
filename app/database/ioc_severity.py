"""Project saved detector dispositions onto the indicators they identify."""

from __future__ import annotations

from contextlib import suppress
from ipaddress import ip_address
from sqlite3 import Row
from typing import Any

from app.contracts.findings import Finding
from app.database.models import IOC, IOCType, Severity

_KINDS = {"ips": IOCType.IP, "domains": IOCType.DOMAIN, "hashes": IOCType.HASH, "ja3": IOCType.JA3}
SuppressionRule = Row | dict[str, Any]
_RANK = {level: rank for rank, level in enumerate(Severity)}


def ioc_lookup_alias(kind: str, value: str) -> str | None:
    """Keep an indexed alias only when the observed value has a different canonical spelling."""
    if kind not in _KINDS.values() or not isinstance(value, str):
        return None
    normalized = value.lower()
    if kind == IOCType.IP and ":" in value:
        with suppress(ValueError):
            normalized = str(ip_address(value))
    elif kind == IOCType.DOMAIN:
        normalized = normalized.rstrip(".")
    return normalized if normalized != value else None


def entity_key(group: str, value: str) -> tuple[IOCType, str] | None:
    if group == "hosts":
        try:
            ip_address(value)
            kind = IOCType.IP
        except ValueError:
            kind = IOCType.DOMAIN
    else:
        if group not in _KINDS:
            return None
        kind = _KINDS[group]
    return kind, ioc_lookup_alias(kind, value) or value


def finding_keys(finding: Finding):
    for group, values in finding.entities.items():
        for value in values:
            if isinstance(value, str) and value and (key := entity_key(group, value)) is not None:
                yield key


def apply_finding_severities(
    iocs: list[IOC],
    findings: list[Finding],
    rules_by_finding: dict[str, list[SuppressionRule]],
    *,
    affected: set[tuple[IOCType, str]] | None = None,
) -> list[IOC]:
    """Grade each endpoint against its own active evidence and matching dispositions."""
    levels: dict[tuple[IOCType, str], Severity] = {}
    for finding in findings:
        rules = rules_by_finding.get(finding.id, [])
        whole_finding = any(rule["scope"] == "finding" for rule in rules)
        benign_keys = {
            entity_key(rule["entity_type"], rule["entity_value"]) for rule in rules if rule["scope"] != "finding"
        }
        active_level = Severity.from_str(finding.severity)
        if active_level == Severity.LOW:
            active_level = Severity.MEDIUM  # Only an affirmative benign disposition produces a benign IOC.
        for key in finding_keys(finding):
            if affected is not None and key not in affected:
                continue
            level = Severity.LOW if whole_finding or key in benign_keys else active_level
            if key not in levels or _RANK[level] > _RANK[levels[key]]:
                levels[key] = level

    changed = []
    for ioc in iocs:
        level = levels.get((ioc.ioc_type, ioc_lookup_alias(ioc.ioc_type, ioc.value) or ioc.value))
        if ioc.ioc_type == IOCType.IP and level in (Severity.HIGH, Severity.CRITICAL):
            try:
                if not ip_address(ioc.value).is_global:
                    level = Severity.MEDIUM
            except ValueError:
                pass
        if level is not None and ioc.severity != level:
            ioc.severity = level
            changed.append(ioc)
    return changed
