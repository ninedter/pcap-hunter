"""Flow-level analysis for data exfiltration and port anomaly detection."""

from __future__ import annotations

import ipaddress
import logging
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.detectors.profiles import DetectionProfile

import pandas as pd

from app.pipeline.dns_analysis import is_whitelisted_domain
from app.pipeline.http_analysis import host_is_ip_literal
from app.pipeline.zeek import ATTR_TRUNCATED

logger = logging.getLogger(__name__)

# Well-known service ports and expected protocols
KNOWN_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    8080: "http-alt",
    8443: "https-alt",
}

# Ports commonly used by C2 frameworks
C2_COMMON_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337}

# Thresholds
ASYMMETRY_MIN_BYTES = 1_000_000  # 1 MB minimum to flag
ASYMMETRY_RATIO_THRESHOLD = 10.0  # 10:1 outbound:inbound
# A single successful POST or PUT to one DNS hostname is weak by itself.
# 0.25 pulls a ratio-only 0.5 score under the 0.4 gate. It does not explain
# a transfer that already earned the notable-volume term (>10MB) unless the
# Host is an existing benign suffix (``is_whitelisted_domain``). A truncated
# HTTP sample is not evidence of "exactly one" upload. The 100MB ceiling
# remains: above it the discount never applies.
NAMED_UPLOAD_PENALTY = 0.25
NAMED_UPLOAD_MAX_BYTES = 100_000_000
NOTABLE_VOLUME_BYTES = 10_000_000
LARGE_VOLUME_BYTES = 100_000_000
# Rows kept for the named-upload check. Past this, uniqueness is not knowable
# and the discount is skipped so a large capture cannot hide an upload.
HTTP_EXFIL_MAX_ROWS = 2000
_HTTP_EXFIL_COLUMNS = ("id.orig_h", "id.resp_h", "id_orig_h", "id_resp_h", "method", "status_code", "host")
HIGH_PORT_THRESHOLD = 10000

# Transfer directions, by address scope of the two endpoints
DIRECTION_OUTBOUND = "outbound"  # internal source -> public destination (exfil-shaped)
DIRECTION_INBOUND = "inbound"  # public source -> internal destination (a download)
DIRECTION_INTERNAL = "internal"  # both endpoints internal (staging / lateral transfer)
DIRECTION_EXTERNAL = "external"  # both endpoints public (capture point outside the network)
DIRECTION_UNKNOWN = "unknown"  # an endpoint is not a parseable unicast address


def is_internal_address(ip: str) -> bool | None:
    """Classify an address as internal (non-routable) or public.

    Handles IPv4 and IPv6 (``app.utils.network_utils.is_public_ipv4`` is IPv4
    only). Private, loopback, link-local, unique-local and CGNAT space is
    internal.

    Args:
        ip: Address string.

    Returns:
        True for internal, False for globally routable, None for anything that is
        not a unicast host address (unparseable, multicast, unspecified).
    """
    try:
        addr = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return None
    if addr.is_multicast or addr.is_unspecified:
        return None
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    return not addr.is_global


def classify_direction(src: str, dst: str) -> str:
    """Classify a src->dst transfer by the address scope of its endpoints.

    Args:
        src: Sending address.
        dst: Receiving address.

    Returns:
        One of the ``DIRECTION_*`` constants.
    """
    src_internal = is_internal_address(src)
    dst_internal = is_internal_address(dst)
    if src_internal is None or dst_internal is None:
        return DIRECTION_UNKNOWN
    if src_internal and not dst_internal:
        return DIRECTION_OUTBOUND
    if not src_internal and dst_internal:
        return DIRECTION_INBOUND
    return DIRECTION_INTERNAL if src_internal else DIRECTION_EXTERNAL


@dataclass
class FlowAsymmetryResult:
    """Data exfiltration detection result for a src->dst pair."""

    src: str
    dst: str
    outbound_bytes: int
    inbound_bytes: int
    ratio: float
    total_packets: int
    score: float  # 0.0 - 1.0
    is_suspicious: bool
    reason: str
    direction: str = DIRECTION_UNKNOWN  # address-scope direction of src -> dst

    def to_dict(self) -> dict:
        return {
            "src": self.src,
            "dst": self.dst,
            "direction": self.direction,
            "outbound_bytes": self.outbound_bytes,
            "inbound_bytes": self.inbound_bytes,
            "ratio": round(self.ratio, 2),
            "total_packets": self.total_packets,
            "score": round(self.score, 3),
            "is_suspicious": self.is_suspicious,
            "reason": self.reason,
        }


@dataclass
class PortAnomalyResult:
    """Port/protocol anomaly detection result."""

    src: str
    dst: str
    port: int
    proto: str
    anomaly_type: str  # non_standard, c2_port, high_port_pair
    expected_service: str
    score: float
    reason: str

    def to_dict(self) -> dict:
        return {
            "src": self.src,
            "dst": self.dst,
            "port": self.port,
            "proto": self.proto,
            "anomaly_type": self.anomaly_type,
            "expected_service": self.expected_service,
            "score": round(self.score, 3),
            "reason": self.reason,
        }


def _http_missing(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return value is None
    if isinstance(value, float) and math.isnan(value):
        return True
    return False


def _http_endpoint(row: dict[str, Any], key: str) -> str:
    value = row.get(key)
    if _http_missing(value) or str(value).strip() in {"", "-"}:
        value = row.get(key.replace(".", "_"))
    if _http_missing(value):
        return ""
    return str(value).strip()


def _http_rows_truncated(http_rows: list[dict[str, Any]] | None) -> bool:
    return any(isinstance(row, dict) and row.get("_http_rows_truncated") for row in http_rows or [])


def project_http_exfil_rows(frame: Any) -> list[dict[str, Any]]:
    """Project the columns the named-upload rule reads, or a truncation marker.

    Args:
        frame: Zeek http.log DataFrame. Other values yield an empty list.

    Returns:
        At most ``HTTP_EXFIL_MAX_ROWS`` POST/PUT rows. A log with more POST/PUT
        rows returns one marker dict so the caller does not pretend it saw a
        single upload.
    """
    if isinstance(frame, pd.DataFrame) and bool(frame.attrs.get(ATTR_TRUNCATED)):
        # One visible POST in a partial load is not a single upload.
        return [{"_http_rows_truncated": int(frame.attrs.get("zeek_total_rows") or 1)}]
    if not isinstance(frame, pd.DataFrame) or frame.empty or "method" not in frame.columns:
        return []
    method = frame["method"].astype(str).str.upper()
    posts = frame.loc[method.isin(["POST", "PUT"])]
    if len(posts) > HTTP_EXFIL_MAX_ROWS:
        return [{"_http_rows_truncated": int(len(posts))}]
    columns = [name for name in _HTTP_EXFIL_COLUMNS if name in posts.columns]
    if not columns:
        return []
    return posts.loc[:, columns].to_dict("records")


def _project_http_record_list(rows: list[Any]) -> list[dict[str, Any]]:
    if _http_rows_truncated(rows):
        return [row for row in rows if isinstance(row, dict) and row.get("_http_rows_truncated")]
    projected: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        method = str(row.get("method") or "").strip().upper()
        if method not in {"POST", "PUT"}:
            continue
        projected.append({key: row.get(key) for key in _HTTP_EXFIL_COLUMNS if key in row})
        if len(projected) > HTTP_EXFIL_MAX_ROWS:
            return [{"_http_rows_truncated": len(rows)}]
    return projected


def http_rows_for_asymmetry(features: dict | None, zeek_tables: Any = None) -> list[dict[str, Any]] | None:
    """Bounded HTTP rows for every production ``detect_flow_asymmetry`` caller.

    Prefers the runner's projection. Falls back to a display table, which is
    already capped, and ignores GET-only captures.

    Args:
        features: Pipeline features. ``http_exfil_rows`` is the runner projection.
        zeek_tables: Display tables (DataFrame or record list) keyed by log name.

    Returns:
        Row dicts, a one-element truncation marker, or None when no HTTP log exists.
    """
    if isinstance(features, dict) and isinstance(features.get("http_exfil_rows"), list):
        return features["http_exfil_rows"]
    table = zeek_tables.get("http.log") if isinstance(zeek_tables, dict) else None
    if isinstance(table, pd.DataFrame):
        return project_http_exfil_rows(table)
    if isinstance(table, list):
        return _project_http_record_list(table)
    return None


def _single_named_host_row(src: str, dst: str, http_rows: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    """The one successful POST/PUT to a DNS hostname, or None.

    Repeated transactions, an IP-literal Host, a non-2xx status, a truncated
    HTTP sample, or no HTTP row are not this shape. The User-Agent and URI
    are not consulted.
    """
    if not http_rows or _http_rows_truncated(http_rows):
        return None
    matches = [
        row
        for row in http_rows
        if isinstance(row, dict) and _http_endpoint(row, "id.orig_h") == src and _http_endpoint(row, "id.resp_h") == dst
    ]
    if len(matches) != 1:
        return None
    row = matches[0]
    method = str(row.get("method") or "").strip().upper()
    if method not in {"POST", "PUT"}:
        return None
    status = row.get("status_code")
    if _http_missing(status):
        return None
    try:
        code = int(status)
    except (TypeError, ValueError):
        return None
    if not 200 <= code < 300:
        return None
    host = "" if _http_missing(row.get("host")) else str(row.get("host") or "").strip()
    if not host or host in {"-", "(empty)"} or host_is_ip_literal(host):
        return None
    return row


def _single_named_host_upload(src: str, dst: str, http_rows: list[dict[str, Any]] | None) -> bool:
    """True when this pair is exactly one successful POST/PUT to a DNS hostname."""
    return _single_named_host_row(src, dst, http_rows) is not None


def detect_flow_asymmetry(
    flows: list[dict[str, Any]],
    http_rows: list[dict[str, Any]] | None = None,
    *,
    profile: DetectionProfile | None = None,
) -> list[FlowAsymmetryResult]:
    """
    Detect potential data exfiltration via upload/download byte ratio analysis.

    Groups flows by (src, dst) pair and calculates byte ratio in each direction.
    Both orientations of every pair are evaluated, so the result does not depend
    on which side's packet happened to be captured first. A public source
    sending to an internal destination is an ordinary download and is never
    reported; every reported row has ``src`` as the sender and carries its
    ``direction``.

    Args:
        flows: List of flow dicts from pyshark_pass
        http_rows: Optional bounded http.log records. A pair that is exactly
            one successful POST or PUT to a non-IP hostname can be scaled by
            ``NAMED_UPLOAD_PENALTY`` when the transfer is at or below
            ``NOTABLE_VOLUME_BYTES``, or when the Host is a known-benign
            suffix. A truncated sample and a larger upload to an arbitrary
            host are not discounted. The discount never applies above
            ``NAMED_UPLOAD_MAX_BYTES``.

    Returns:
        List of FlowAsymmetryResult sorted by score descending
    """
    # Group flows by (src, dst) pair
    pair_stats: dict[tuple[str, str], dict] = defaultdict(lambda: {"outbound_bytes": 0, "total_packets": 0})

    for flow in flows:
        src = flow.get("src", "")
        dst = flow.get("dst", "")
        if not src or not dst:
            continue

        pkt_lens = flow.get("pkt_lens", [])
        count = flow.get("count", 0)

        # Prefer the true byte total tracked by pyshark_pass — it survives the
        # per-flow sample cap, while sum(pkt_lens) undercounts capped flows.
        # Fall back to summing packet lengths (legacy data without the field),
        # then to a per-packet estimate.
        flow_bytes = flow.get("bytes")
        if flow_bytes:
            total_bytes = flow_bytes
        elif pkt_lens:
            total_bytes = sum(pkt_lens)
        else:
            total_bytes = count * 800  # estimate 800 bytes per packet

        pair_stats[(src, dst)]["outbound_bytes"] += total_bytes
        pair_stats[(src, dst)]["total_packets"] += count

    results: list[FlowAsymmetryResult] = []

    # Evaluate BOTH orientations of each pair. The heavy direction is whichever
    # one carries the bytes; only one orientation can clear the ratio threshold.
    for (src, dst), stats in list(pair_stats.items()):
        outbound = stats["outbound_bytes"]
        min_bytes = profile.get("flow_asymmetry_min_bytes") if profile else ASYMMETRY_MIN_BYTES
        if outbound < min_bytes:
            continue

        reverse = pair_stats.get((dst, src), {})
        inbound = reverse.get("outbound_bytes", 0)
        total_packets = stats["total_packets"] + reverse.get("total_packets", 0)

        direction = classify_direction(src, dst)
        if direction == DIRECTION_INBOUND:
            continue  # internal client downloading from a public server

        ratio = outbound / max(inbound, 1)

        # Score based on ratio magnitude and volume
        score = 0.0
        reasons = []

        if ratio >= 100:
            score += 0.5
            reasons.append(f"extreme ratio ({ratio:.0f}:1)")
        elif ratio >= (profile.get("flow_asymmetry_ratio") if profile else ASYMMETRY_RATIO_THRESHOLD):
            score += 0.3
            reasons.append(f"high ratio ({ratio:.1f}:1)")
        elif ratio >= (profile.get("flow_asymmetry_elevated_ratio") if profile else 5):
            score += 0.15
            reasons.append(f"elevated ratio ({ratio:.1f}:1)")
        else:
            continue  # Below threshold

        # Volume bonus
        if outbound > LARGE_VOLUME_BYTES:
            score += 0.3
            reasons.append(f"large volume ({outbound / 1_000_000:.1f} MB)")
        elif outbound > NOTABLE_VOLUME_BYTES:
            score += 0.15
            reasons.append(f"notable volume ({outbound / 1_000_000:.1f} MB)")

        score = min(score, 1.0)
        # The hostname is not the only signal. Notable volume stays unless the
        # destination is already on the benign-suffix list. Truncation is
        # refused inside ``_single_named_host_row``.
        named = _single_named_host_row(src, dst, http_rows)
        if named is not None and outbound <= NAMED_UPLOAD_MAX_BYTES:
            host = "" if _http_missing(named.get("host")) else str(named.get("host") or "").strip()
            if outbound > NOTABLE_VOLUME_BYTES and not is_whitelisted_domain(host):
                pass
            else:
                score *= NAMED_UPLOAD_PENALTY
                reasons.append("single named-host upload")
        is_suspicious = score >= 0.4

        results.append(
            FlowAsymmetryResult(
                src=src,
                dst=dst,
                outbound_bytes=outbound,
                inbound_bytes=inbound,
                ratio=ratio,
                total_packets=total_packets,
                score=score,
                is_suspicious=is_suspicious,
                reason="; ".join(reasons),
                direction=direction,
            )
        )

    results.sort(key=lambda r: r.score, reverse=True)
    return results


def detect_port_anomalies(
    flows: list[dict[str, Any]], *, profile: DetectionProfile | None = None
) -> list[PortAnomalyResult]:
    """
    Detect port and protocol anomalies that may indicate C2 or lateral movement.

    Checks for:
    - Non-standard ports for known protocols
    - Known C2 framework ports
    - High-port-to-high-port communication patterns

    Args:
        flows: List of flow dicts from pyshark_pass

    Returns:
        List of PortAnomalyResult sorted by score descending
    """
    results: list[PortAnomalyResult] = []
    seen: set[tuple[str, str, int]] = set()

    for flow in flows:
        src = flow.get("src", "")
        dst = flow.get("dst", "")
        proto = flow.get("proto", "").lower()

        try:
            dport = int(flow.get("dport", 0))
            sport = int(flow.get("sport", 0))
        except (ValueError, TypeError):
            continue

        if not src or not dst or not dport:
            continue

        # Deduplicate per (dst, dport) to avoid flood
        key = (dst, src, dport)
        if key in seen:
            continue
        seen.add(key)

        # Check known C2 ports
        if dport in (profile.get("c2_ports") if profile else C2_COMMON_PORTS):
            results.append(
                PortAnomalyResult(
                    src=src,
                    dst=dst,
                    port=dport,
                    proto=proto,
                    anomaly_type="c2_port",
                    expected_service="n/a",
                    score=0.7,
                    reason=f"Port {dport} commonly used by C2 frameworks",
                )
            )
            continue

        # Check high-port to high-port (potential covert channel)
        if sport > HIGH_PORT_THRESHOLD and dport > HIGH_PORT_THRESHOLD:
            count = flow.get("count", 0)
            if count > 10:  # Only flag if sustained
                results.append(
                    PortAnomalyResult(
                        src=src,
                        dst=dst,
                        port=dport,
                        proto=proto,
                        anomaly_type="high_port_pair",
                        expected_service="n/a",
                        score=0.4,
                        reason=f"High-port-to-high-port ({sport}->{dport}, {count} packets)",
                    )
                )

        # Check for protocol mismatch on well-known ports
        if dport in KNOWN_SERVICES:
            expected = KNOWN_SERVICES[dport]
            # HTTP/HTTPS traffic on DNS port, etc.
            if dport == 53 and proto == "tcp":
                count = flow.get("count", 0)
                if count > 20:
                    results.append(
                        PortAnomalyResult(
                            src=src,
                            dst=dst,
                            port=dport,
                            proto=proto,
                            anomaly_type="non_standard",
                            expected_service=expected,
                            score=0.5,
                            reason=f"TCP traffic on DNS port 53 ({count} packets) - possible DNS-over-TCP tunneling",
                        )
                    )
            elif dport == 80 and proto == "udp":
                results.append(
                    PortAnomalyResult(
                        src=src,
                        dst=dst,
                        port=dport,
                        proto=proto,
                        anomaly_type="non_standard",
                        expected_service=expected,
                        score=0.5,
                        reason="UDP traffic on HTTP port 80 - unexpected protocol",
                    )
                )

    results.sort(key=lambda r: r.score, reverse=True)
    return results[:50]  # Limit output
