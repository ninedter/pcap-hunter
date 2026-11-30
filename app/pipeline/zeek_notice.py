"""Surface Zeek notice.log rows as de-duplicated findings with a severity mapping.

Zeek does not log a severity. The mapping below is the analyst impact of the
notice name (``Module::Event``), so a new Zeek release cannot flood correlation:
unknown names stay ``info`` and only medium and above become findings.
"""

from __future__ import annotations

import math
from typing import Any

import pandas as pd

from app.pipeline.zeek import parse_zeek_timestamp
from app.services.lineage import cap_observation_evidence, zeek_observation

# Substrings that mark a notice as an exploit, malware hit, or injection.
# Matched on the lower-cased note name.
_CRITICAL_TOKENS = (
    "malware",
    "exploit",
    "heartbleed",
    "shellshock",
    "sql_injection",
    "log4shell",
    "log4j",
    "ransomware",
    "backdoor",
    "trojan",
)

# Prefixes whose Zeek notices are reconnaissance or credential attacks.
_HIGH_PREFIXES = ("Scan::",)
_HIGH_TOKENS = ("bruteforc", "password_guess")

# Protocol and certificate problems. Real, but not a confirmed compromise.
_MEDIUM_PREFIXES = ("SSL::", "TLS::", "Traceroute::", "ProtocolDetector::")

# Loss and filter notices describe the capture, not an attacker.
_LOW_PREFIXES = ("CaptureLoss::", "PacketFilter::", "Weird::")

ACTIONABLE_SEVERITIES = frozenset({"critical", "high", "medium"})

# Zeek's notice model does not say which endpoint is at fault. These families
# do: scanners and "*Attacker" notices are the originator; certificate and
# "*Victim" notices describe the responder. Everything else is context and
# must not add a threat score to both addresses.
_ACTOR_PREFIXES = ("Scan::",)
_ACTOR_TOKENS = ("attacker", "bruteforc", "password_guess", "heartbleed")
_VICTIM_PREFIXES = ("SSL::", "TLS::")
_VICTIM_TOKENS = ("victim", "certificate")

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def notice_severity(note: str) -> str:
    """Map a Zeek notice name to critical, high, medium, low, or info.

    Args:
        note: ``note`` field from notice.log (``Module::Event``).

    Returns:
        Severity label. Unknown names are ``info``.
    """
    text = str(note or "").strip()
    lowered = text.lower()
    if not text:
        return "info"
    if any(token in lowered for token in _CRITICAL_TOKENS):
        return "critical"
    if text.startswith(_HIGH_PREFIXES) or any(token in lowered for token in _HIGH_TOKENS):
        return "high"
    if text.startswith(_MEDIUM_PREFIXES):
        return "medium"
    if text.startswith(_LOW_PREFIXES):
        return "low"
    return "info"


def notice_role(note: str) -> str:
    """Attribute a notice to the actor, the affected endpoint, or neither.

    Args:
        note: ``note`` field from notice.log.

    Returns:
        ``actor`` (score the originator), ``victim`` (score the responder),
        or ``contextual`` (keep the finding, do not score either address).
    """
    text = str(note or "").strip()
    lowered = text.lower()
    if not text:
        return "contextual"
    if text.startswith(_ACTOR_PREFIXES) or any(token in lowered for token in _ACTOR_TOKENS):
        return "actor"
    if text.startswith(_VICTIM_PREFIXES) or any(token in lowered for token in _VICTIM_TOKENS):
        return "victim"
    return "contextual"


def _blank(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    return isinstance(value, str) and value.strip() in {"", "-", "(empty)"}


def _text(value: Any) -> str:
    if _blank(value):
        return ""
    return str(value).strip()


def _rows(frame: pd.DataFrame | None) -> list[dict[str, Any]]:
    if frame is None or not isinstance(frame, pd.DataFrame) or frame.empty:
        return []
    return frame.to_dict("records")


def _endpoint(row: dict[str, Any], primary: str, fallback: str) -> str:
    """Prefer the notice's own src/dst, then the connection id."""
    return _text(row.get(primary)) or _text(row.get(fallback)) or _text(row.get(fallback.replace(".", "_")))


def analyze_notices(notice_log: pd.DataFrame | None) -> dict[str, Any]:
    """De-duplicate notice.log and split actionable findings from informational rows.

    Rows that share ``(note, src, dst)`` collapse to one finding. The earliest
    timestamp and the first uid/message are kept, and ``count`` is the number
    of raw rows. Zeek's own ``suppress_for`` is not re-implemented; this only
    collapses duplicates that still landed in the log.

    Args:
        notice_log: Parsed notice.log, or None when Zeek did not write one.

    Returns:
        ``notices`` (every de-duplicated row), ``findings`` (medium and above),
        and ``alerts`` counts by severity.
    """
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in _rows(notice_log):
        note = _text(row.get("note"))
        if not note:
            continue
        src = _endpoint(row, "src", "id.orig_h")
        dst = _endpoint(row, "dst", "id.resp_h")
        key = (note, src, dst)
        ts_value = parse_zeek_timestamp(row.get("ts"))
        ref = zeek_observation("zeek.notice", uid=row.get("uid"), ts=ts_value, src=src, dst=dst)
        current = grouped.get(key)
        if current is None:
            grouped[key] = {
                "note": note,
                "severity": notice_severity(note),
                "role": notice_role(note),
                "src": src,
                "dst": dst,
                "uid": _text(row.get("uid")),
                "msg": _text(row.get("msg")),
                "proto": _text(row.get("proto")),
                "ts": ts_value,
                "count": 1,
                **cap_observation_evidence([ref] if ref else []),
            }
            continue
        current["count"] += 1
        if ref and ref not in (refs := current.get("evidence", [])):
            current.update(cap_observation_evidence([*refs, ref]))
        if ts_value is not None and (current["ts"] is None or ts_value < current["ts"]):
            current["ts"] = ts_value
            if _text(row.get("uid")):
                current["uid"] = _text(row.get("uid"))

    notices = sorted(grouped.values(), key=lambda item: (item["ts"] is None, item["ts"] or 0, item["note"]))
    alerts = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
    for item in notices:
        alerts[item["severity"]] = alerts.get(item["severity"], 0) + 1
    findings = [item for item in notices if item["severity"] in ACTIONABLE_SEVERITIES]
    return {"notices": notices, "findings": findings, "alerts": alerts}
