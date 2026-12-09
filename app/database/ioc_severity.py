"""Project saved detector dispositions onto the indicators they identify."""

from __future__ import annotations

from ipaddress import ip_address

from app.contracts.findings import Finding
from app.database.models import IOC, IOCType, Severity

_KINDS = {"ips": IOCType.IP, "domains": IOCType.DOMAIN, "hashes": IOCType.HASH, "ja3": IOCType.JA3}
_RANK = {level: rank for rank, level in enumerate(Severity)}


def _key(kind: IOCType, value: str) -> tuple[IOCType, str]:
    if kind == IOCType.IP:
        try:
            return kind, str(ip_address(value))
        except ValueError:
            pass
    if kind == IOCType.DOMAIN:
        value = value.rstrip(".")
    return kind, value.lower()


def _entity_keys(finding: Finding):
    for group, values in finding.entities.items():
        if group not in _KINDS and group != "hosts":
            continue
        for value in values:
            if not isinstance(value, str) or not value:
                continue
            if group == "hosts":
                try:
                    ip_address(value)
                    kind = IOCType.IP
                except ValueError:
                    kind = IOCType.DOMAIN
            else:
                kind = _KINDS[group]
            yield _key(kind, value)


def apply_finding_severities(
    iocs: list[IOC], findings: list[Finding], *, changed_findings: list[Finding] | None = None
) -> list[IOC]:
    """Change only referenced IOCs. Remaining active findings take precedence over benign dispositions."""
    affected = (
        None if changed_findings is None else {key for finding in changed_findings for key in _entity_keys(finding)}
    )
    levels: dict[tuple[IOCType, str], Severity] = {}
    for finding in findings:
        level = Severity.LOW if finding.suppressed else Severity.from_str(finding.severity)
        if not finding.suppressed and level == Severity.LOW:
            level = Severity.MEDIUM  # Only an affirmative benign disposition produces a benign IOC.
        for key in _entity_keys(finding):
            if affected is not None and key not in affected:
                continue
            if key not in levels or _RANK[level] > _RANK[levels[key]]:
                levels[key] = level

    changed = []
    for ioc in iocs:
        level = levels.get(_key(ioc.ioc_type, ioc.value))
        if level is not None and ioc.severity != level:
            ioc.severity = level
            changed.append(ioc)
    return changed
