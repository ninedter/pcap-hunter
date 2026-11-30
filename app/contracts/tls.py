"""Normalized certificate alert contract shared by pipeline and analysis."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

MAX_CERTIFICATE_ALERTS = 200


def _certificate_alerts_for(cert: dict[str, Any]) -> list[dict[str, Any]]:
    """Build per-server alert dicts for one serialised certificate.

    Args:
        cert: Certificate dict as emitted under ``certificates`` by
            ``analyze_certificates`` (must carry the ``server_ip`` key).

    Returns:
        One alert per (alert type, server IP).
    """
    if cert.get("cert_role") == "client":
        return []  # a client certificate says nothing about the server endpoint

    kinds: list[tuple[str, str]] = []
    if cert.get("is_self_signed"):
        kinds.append(("self_signed", "medium"))
    if cert.get("is_expired"):
        kinds.append(("expired", "low"))
    if cert.get("is_not_yet_valid"):
        kinds.append(("not_yet_valid", "medium"))
    if not kinds:
        return []

    label = cert.get("subject_cn") or cert.get("server_name") or str(cert.get("fingerprint_sha256", ""))[:16]
    server_ips = cert.get("server_ips") or [cert.get("server_ip") or cert.get("dst_ip") or ""]
    alerts = []
    for alert_type, severity in kinds:
        for ip in server_ips:
            alerts.append(
                {
                    "type": alert_type,
                    "severity": severity,
                    "cert": label or "unknown",
                    "dst_ip": ip,
                    "dst_port": cert.get("server_port", cert.get("dst_port", 0)),
                    "server_name": cert.get("server_name", ""),
                    "fingerprint_sha256": cert.get("fingerprint_sha256", ""),
                    "timestamp": cert.get("observed_at") or None,
                    "source": "tshark",
                }
            )
    return alerts


def certificate_alerts_from_analysis(tls_analysis: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Return per-certificate alerts from any generation of TLS analysis dict.

    ``analyze_certificates`` keeps ``alerts`` as a dict of counters (the UI reads
    it that way) and publishes the per-certificate list under
    ``certificate_alerts``. Analyses persisted before that key existed, and batch
    aggregates that only carry ``certificates``, are handled here so correlation,
    the narrator and the ATT&CK mapper all read one shape:

    1. ``certificate_alerts`` when present.
    2. A list-shaped ``alerts`` (callers that always passed alert objects).
    3. Otherwise derived from ``certificates`` entries that carry ``server_ip``.
       Entries without it predate the server/client endpoint fix - their
       ``dst_ip`` is the *client* and their expiry was judged against the wall
       clock - so nothing is derived from them.

    Args:
        tls_analysis: TLS analysis dict, or None.

    Returns:
        List of alert dicts with at least ``type``, ``dst_ip`` and ``cert``.
    """
    if not isinstance(tls_analysis, Mapping):
        return []

    explicit = tls_analysis.get("certificate_alerts")
    if isinstance(explicit, list):
        return [a for a in explicit if isinstance(a, dict)]

    legacy = tls_analysis.get("alerts")
    if isinstance(legacy, list):
        return [a for a in legacy if isinstance(a, dict)]

    derived: list[dict[str, Any]] = []
    for cert in tls_analysis.get("certificates") or []:
        if isinstance(cert, dict) and "server_ip" in cert:
            derived.extend(_certificate_alerts_for(cert))
    return derived[:MAX_CERTIFICATE_ALERTS]
