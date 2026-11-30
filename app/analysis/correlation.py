"""Cross-indicator correlation engine.

Correlates findings across all analysis modules (OSINT, beaconing, DNS,
TLS, YARA) to produce composite threat scores per indicator.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from app.contracts.tls import certificate_alerts_from_analysis
from app.pipeline.http_analysis import host_is_ip_literal
from app.utils.network_utils import is_public_ip

logger = logging.getLogger(__name__)

# Correlation signal weights
SIGNAL_WEIGHTS = {
    "vt_detections": 0.20,
    "greynoise_malicious": 0.10,
    "abuseipdb": 0.08,
    "beacon_score": 0.18,
    "dga_domain": 0.12,
    "dns_tunneling": 0.10,
    "self_signed_cert": 0.06,
    "expired_cert": 0.04,
    "yara_match": 0.08,
    "flow_asymmetry": 0.04,
    "shodan_vulns": 0.10,
    "shodan_exposure": 0.04,
    # Fast flux is a DNS behaviour on par with DGA. Zeek notices and the HTTP
    # detectors are the same class of evidence as the stage that produced them:
    # a periodic POST is beacon-like, cleartext Basic is a credential behaviour,
    # and an IP-literal Host or a rare agent is context rather than proof.
    "fast_flux": 0.12,
    "zeek_notice": 0.12,
    "http_periodic_post": 0.14,
    "http_basic_auth": 0.10,
    "http_ip_host": 0.08,
    "http_suspicious_ua": 0.06,
}

VERDICT_THRESHOLDS = {
    "critical": 0.75,
    "high": 0.55,
    "medium": 0.35,
    "low": 0.0,
}


@dataclass
class CorrelationSignal:
    """A single signal contributing to correlation."""

    name: str
    value: Any
    score: float  # 0.0 - 1.0 normalised contribution
    source: str  # module that produced this signal


@dataclass
class CorrelationResult:
    """Correlated threat assessment for a single indicator."""

    indicator: str
    indicator_type: str  # ip, domain
    signals: list[CorrelationSignal] = field(default_factory=list)
    composite_score: float = 0.0
    verdict: str = "low"

    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator,
            "type": self.indicator_type,
            "composite_score": round(self.composite_score, 3),
            "verdict": self.verdict,
            "signal_count": len(self.signals),
            "signals": [
                {"name": s.name, "value": s.value, "score": round(s.score, 3), "source": s.source} for s in self.signals
            ],
        }


def _get_verdict(score: float) -> str:
    for label, threshold in sorted(VERDICT_THRESHOLDS.items(), key=lambda x: -x[1]):
        if score >= threshold:
            return label
    return "low"


def _collect_ip_signals(
    ip: str,
    osint: dict,
    beacon_lookup: dict[str, float],
    tls_lookup: dict[str, list[str]],
    yara_ips: set[str],
    asymmetry_lookup: dict[str, float],
) -> list[CorrelationSignal]:
    """Collect all signals for an IP indicator."""
    signals: list[CorrelationSignal] = []
    ip_osint = osint.get("ips", {}).get(ip, {})

    # VirusTotal
    vt = ip_osint.get("vt", {})
    vt_attr = vt.get("data", {}).get("attributes", {})
    vt_rep = vt_attr.get("reputation", 0)
    if isinstance(vt_rep, (int, float)) and vt_rep < 0:
        normalised = min(abs(vt_rep) / 100, 1.0)
        signals.append(CorrelationSignal("vt_detections", vt_rep, normalised, "virustotal"))

    # GreyNoise
    gn = ip_osint.get("greynoise", {})
    classification = gn.get("classification", "")
    if classification == "malicious":
        signals.append(CorrelationSignal("greynoise_malicious", classification, 1.0, "greynoise"))

    # AbuseIPDB
    abuse = ip_osint.get("abuseipdb", {})
    abuse_data = abuse.get("data", {})
    abuse_score = abuse_data.get("abuseConfidenceScore", 0)
    if isinstance(abuse_score, (int, float)) and abuse_score > 0:
        signals.append(CorrelationSignal("abuseipdb", abuse_score, abuse_score / 100, "abuseipdb"))

    # Shodan — host JSON carries top-level "vulns" (CVE ids) and "ports".
    # Failed queries store {"error": ...} (Shodan API) or {"_error": ...} (_j helper) — skip those.
    shodan = ip_osint.get("shodan", {})
    if isinstance(shodan, dict) and shodan and "error" not in shodan and "_error" not in shodan:
        vulns = shodan.get("vulns") or []
        ports = shodan.get("ports") or []
        if isinstance(vulns, (list, tuple)) and vulns:
            vuln_score = min(0.3 + 0.1 * len(vulns), 1.0)
            signals.append(CorrelationSignal("shodan_vulns", f"{len(vulns)} CVEs", vuln_score, "shodan"))
        if isinstance(ports, (list, tuple)) and len(ports) >= 10:
            exposure_score = min(len(ports) / 30, 0.8)
            signals.append(CorrelationSignal("shodan_exposure", f"{len(ports)} open ports", exposure_score, "shodan"))

    # Beacon score — threshold raised to 0.5 to reduce false positives from
    # benign periodic traffic (ICMP health-checks, keep-alives, NTP).
    if ip in beacon_lookup and beacon_lookup[ip] > 0.5:
        signals.append(CorrelationSignal("beacon_score", round(beacon_lookup[ip], 2), beacon_lookup[ip], "beacon"))

    # TLS anomalies
    if ip in tls_lookup:
        for alert_type in tls_lookup[ip]:
            if alert_type == "self_signed":
                signals.append(CorrelationSignal("self_signed_cert", True, 1.0, "tls"))
            elif alert_type == "expired":
                signals.append(CorrelationSignal("expired_cert", True, 1.0, "tls"))

    # YARA
    if ip in yara_ips:
        signals.append(CorrelationSignal("yara_match", True, 1.0, "yara"))

    # Flow asymmetry
    if ip in asymmetry_lookup and asymmetry_lookup[ip] > 0.3:
        signals.append(
            CorrelationSignal("flow_asymmetry", round(asymmetry_lookup[ip], 2), asymmetry_lookup[ip], "flow_analysis")
        )

    return signals


def _collect_domain_signals(
    domain: str,
    osint: dict,
    dns_analysis: dict,
) -> list[CorrelationSignal]:
    """Collect all signals for a domain indicator."""
    signals: list[CorrelationSignal] = []
    dom_osint = osint.get("domains", {}).get(domain, {})

    # VirusTotal
    vt = dom_osint.get("vt", {})
    vt_attr = vt.get("data", {}).get("attributes", {})
    last_analysis = vt_attr.get("last_analysis_stats", {})
    malicious = last_analysis.get("malicious", 0)
    if malicious > 0:
        total = sum(last_analysis.values()) or 1
        signals.append(CorrelationSignal("vt_detections", f"{malicious}/{total}", malicious / total, "virustotal"))

    # DGA detection
    domain_norm = _normalise_domain(domain)
    dga_list = dns_analysis.get("dga_detections", [])
    for dga in dga_list:
        if _normalise_domain(dga.get("domain")) == domain_norm and dga.get("is_dga"):
            signals.append(CorrelationSignal("dga_domain", dga.get("score", 0), dga.get("score", 0), "dns"))
            break

    # Tunneling: detections are keyed by the registrable base domain, while the
    # indicators here are the queried FQDNs - match on a label-boundary suffix.
    tunnel = _matching_tunnel(domain_norm, dns_analysis)
    if tunnel is not None:
        # A base-domain row always carries the signal. A name *under* the base
        # only repeats it when something else already implicates that name;
        # otherwise every encoded query label would become its own result row.
        if _normalise_domain(tunnel.get("domain")) == domain_norm or signals:
            signals.append(CorrelationSignal("dns_tunneling", tunnel.get("score", 0), tunnel.get("score", 0), "dns"))

    return signals


def _normalise_domain(domain: Any) -> str:
    """Lower-case a domain and strip the trailing root dot."""
    return str(domain or "").lower().strip(".")


def _matching_tunnel(domain_norm: str, dns_analysis: dict) -> dict | None:
    """Find the confirmed tunneling detection whose base domain covers ``domain_norm``.

    Args:
        domain_norm: Normalised FQDN or base domain.
        dns_analysis: DNS analysis results.

    Returns:
        The matching detection dict, or None.
    """
    if not domain_norm:
        return None
    for tunnel in dns_analysis.get("tunneling_detections", []):
        base = _normalise_domain(tunnel.get("domain"))
        if base and tunnel.get("is_tunneling") and (domain_norm == base or domain_norm.endswith("." + base)):
            return tunnel
    return None


def _yara_matched_ips(yara_results: dict | None) -> set[str]:
    """Collect endpoint IPs of YARA-matched carved files.

    ``YARAScanResult.to_dict`` carries ``src_ip``/``dst_ip`` only when the carve
    stage recorded them for the HTTP stream the file came from. When matches
    exist but none can be attributed, that is logged rather than silently
    producing no ``yara_match`` signal.

    Args:
        yara_results: YARA scan results dict, or None.

    Returns:
        Set of IP strings (possibly empty).
    """
    ips: set[str] = set()
    if not yara_results or not yara_results.get("matched", 0):
        return ips

    unattributed = 0
    for r in yara_results.get("results", []):
        if not isinstance(r, dict) or not r.get("has_matches"):
            continue
        endpoints = {str(r.get(key)) for key in ("src_ip", "dst_ip") if r.get(key)}
        if endpoints:
            ips |= endpoints
        else:
            unattributed += 1

    if unattributed:
        logger.warning(
            "%d YARA-matched file(s) carry no src_ip/dst_ip, so no yara_match correlation signal can be "
            "attributed to an IP (the carve stage must record stream endpoints for this to work)",
            unattributed,
        )
    return ips


# Tier definitions — a strong OSINT hit alone can push to "high"; behavioural
# signals need corroboration; contextual signals alone cap at "medium".
_TIER1_DEFINITIVE = {"vt_detections", "greynoise_malicious"}
_TIER2_BEHAVIOURAL = {
    "beacon_score",
    "flow_asymmetry",
    "dns_tunneling",
    "dga_domain",
    "fast_flux",
    "zeek_notice",
    "http_periodic_post",
    "http_basic_auth",
}
_TIER3_CONTEXTUAL = {
    "abuseipdb",
    "self_signed_cert",
    "expired_cert",
    "yara_match",
    "shodan_vulns",
    "shodan_exposure",
    "http_ip_host",
    "http_suspicious_ua",
}

_NOTICE_SCORES = {"critical": 1.0, "high": 0.75, "medium": 0.5}

# Strong-signal floors — a single definitive signal sets a minimum score
# regardless of the rest of the formula.
_STRONG_SIGNAL_FLOORS = {
    "vt_detections": 0.55,  # VT detection → at least "high"
    "greynoise_malicious": 0.40,  # GreyNoise malicious → at least "medium"
}


def _compute_composite(signals: list[CorrelationSignal]) -> float:
    """Compute composite score using the independence-complement formula.

    Instead of a linear weighted sum, this uses ``1 − Π(1 − wᵢsᵢ)`` which
    produces diminishing returns while still allowing multiple weak signals
    to compound meaningfully.  Strong-signal floors then set a minimum.

    Research basis: Bayesian independence model (NIST SP 800-55 risk
    aggregation) + Vectra AI / CrowdStrike Signal multi-factor approach.
    """
    if not signals:
        return 0.0

    # Independence-complement: P(at least one real) = 1 - product(1 - p_i)
    product = 1.0
    for sig in signals:
        weight = SIGNAL_WEIGHTS.get(sig.name, 0.05)
        p = min(sig.score * weight * 2.5, 0.95)  # scale so max single ≈ 0.95
        product *= 1.0 - p
    composite = 1.0 - product

    # Apply strong-signal floors
    for sig in signals:
        floor = _STRONG_SIGNAL_FLOORS.get(sig.name, 0.0)
        if floor > 0 and sig.score >= 0.5:
            composite = max(composite, floor)

    # Tier cap: contextual-only signals (no Tier 1 or Tier 2) cap at medium
    has_t1 = any(s.name in _TIER1_DEFINITIVE for s in signals)
    has_t2 = any(s.name in _TIER2_BEHAVIOURAL for s in signals)
    if not has_t1 and not has_t2:
        composite = min(composite, 0.45)  # cap below "high" threshold

    return min(composite, 1.0)


def _clamp_score(value: Any, default: float = 0.0) -> float:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return default
    if score < 0:
        return 0.0
    return min(score, 1.0)


def _fast_flux_signal(domain_norm: str, dns_analysis: dict) -> CorrelationSignal | None:
    """Confirmed fast-flux row for this domain, in the analyze_dns dict shape."""
    for row in dns_analysis.get("fast_flux_detections", []):
        if not isinstance(row, dict) or not row.get("is_fast_flux"):
            continue
        if _normalise_domain(row.get("domain")) == domain_norm:
            return CorrelationSignal("fast_flux", row.get("score", 0), _clamp_score(row.get("score")), "dns")
    return None


def _http_analysis_of(features: dict, explicit: dict | None) -> dict:
    if explicit is not None:
        return explicit
    stored = features.get("http_analysis")
    return stored if isinstance(stored, dict) else {}


def _notice_analysis_of(features: dict, explicit: dict | None) -> dict:
    if explicit is not None:
        return explicit
    stored = features.get("notice_analysis")
    return stored if isinstance(stored, dict) else {}


def _append_unique_ip(ips: list[str], seen: set[str], candidate: Any) -> None:
    text = str(candidate or "")
    if text and text not in seen and is_public_ip(text):
        ips.append(text)
        seen.add(text)


def _http_ip_signals(ip: str, http_analysis: dict) -> list[CorrelationSignal]:
    signals: list[CorrelationSignal] = []
    for row in http_analysis.get("ip_literal_hosts", []):
        if not isinstance(row, dict):
            continue
        if ip in {str(row.get("dst") or ""), str(row.get("host") or "")}:
            signals.append(CorrelationSignal("http_ip_host", row.get("host", ""), 0.7, "http"))
            break
    for row in http_analysis.get("suspicious_user_agents", []):
        if isinstance(row, dict) and str(row.get("dst") or "") == ip:
            reason = str(row.get("reason") or "")
            score = 0.8 if reason in {"empty", "tooling"} else 0.55
            signals.append(CorrelationSignal("http_suspicious_ua", reason or row.get("user_agent", ""), score, "http"))
            break
    best_post = 0.0
    for row in http_analysis.get("periodic_posts", []):
        if isinstance(row, dict) and str(row.get("dst") or "") == ip:
            best_post = max(best_post, _clamp_score(row.get("score")))
    if best_post > 0:
        signals.append(CorrelationSignal("http_periodic_post", round(best_post, 3), best_post, "http"))
    for row in http_analysis.get("basic_auth", []):
        if isinstance(row, dict) and str(row.get("dst") or "") == ip:
            signals.append(CorrelationSignal("http_basic_auth", row.get("host", ""), 0.9, "http"))
            break
    return signals


def _http_domain_signals(domain_norm: str, http_analysis: dict) -> list[CorrelationSignal]:
    """Cleartext Basic auth is attributed to the Host name when it is a domain."""
    signals: list[CorrelationSignal] = []
    for row in http_analysis.get("basic_auth", []):
        if isinstance(row, dict) and _normalise_domain(row.get("host")) == domain_norm:
            signals.append(CorrelationSignal("http_basic_auth", True, 0.9, "http"))
            break
    return signals


def _notice_ip_signals(ip: str, notice_analysis: dict) -> list[CorrelationSignal]:
    signals: list[CorrelationSignal] = []
    seen: set[str] = set()
    for row in notice_analysis.get("findings", []):
        if not isinstance(row, dict):
            continue
        if ip not in {str(row.get("src") or ""), str(row.get("dst") or "")}:
            continue
        note = str(row.get("note") or "")
        if not note or note in seen:
            continue
        score = _NOTICE_SCORES.get(str(row.get("severity") or ""), 0.0)
        if score <= 0:
            continue
        seen.add(note)
        signals.append(CorrelationSignal("zeek_notice", note, score, "zeek_notice"))
    return signals


def correlate_indicators(
    features: dict | None = None,
    osint: dict | None = None,
    beacon_df: Any = None,
    dns_analysis: dict | None = None,
    tls_analysis: dict | None = None,
    yara_results: dict | None = None,
    asymmetry_results: list | None = None,
    http_analysis: dict | None = None,
    notice_analysis: dict | None = None,
) -> list[CorrelationResult]:
    """
    Correlate indicators across all analysis modules.

    Args:
        features: Flow and artifact features
        osint: OSINT enrichment data
        beacon_df: Beacon analysis DataFrame
        dns_analysis: DNS analysis results
        tls_analysis: TLS certificate analysis
        yara_results: YARA scan results
        asymmetry_results: Flow asymmetry results
        http_analysis: ``analyze_http`` result. When omitted, ``features["http_analysis"]``
            is used so existing callers that pass the runner's feature dict pick the
            new HTTP signals up without a signature change.
        notice_analysis: ``analyze_notices`` result. Same fallback as ``http_analysis``.

    Returns:
        List of CorrelationResult sorted by composite score (highest first)
    """
    features = features or {}
    osint = osint or {}
    dns_analysis = dns_analysis or {}
    tls_analysis = tls_analysis or {}
    http_analysis = _http_analysis_of(features, http_analysis)
    notice_analysis = _notice_analysis_of(features, notice_analysis)

    # Build lookup tables
    beacon_lookup: dict[str, float] = {}
    if beacon_df is not None and not getattr(beacon_df, "empty", False):
        try:
            # Vectorized max-score-per-dst (rank_beaconing emits "dst"/"score";
            # dst can repeat across src/port combos). Keeps only truthy dsts
            # with positive scores, same as the previous row-by-row loop.
            valid = beacon_df[beacon_df["dst"].astype(bool) & (beacon_df["score"] > 0)]
            beacon_lookup = valid.groupby("dst")["score"].max().to_dict()
        except Exception as e:
            logger.warning("Beacon results could not be read for correlation: %s", e)

    # ``alerts`` in the TLS stage output is a dict of counters; the per-certificate
    # list lives under ``certificate_alerts`` (helper handles older saved shapes).
    tls_lookup: dict[str, list[str]] = {}
    for alert in certificate_alerts_from_analysis(tls_analysis):
        dst_ip = alert.get("dst_ip", "")
        alert_type = alert.get("type", "")
        if dst_ip and alert_type and alert_type not in tls_lookup.setdefault(dst_ip, []):
            tls_lookup[dst_ip].append(alert_type)

    yara_ips = _yara_matched_ips(yara_results)

    asymmetry_lookup: dict[str, float] = {}
    if asymmetry_results:
        for ar in asymmetry_results:
            if hasattr(ar, "dst") and hasattr(ar, "score"):
                asymmetry_lookup[ar.dst] = max(asymmetry_lookup.get(ar.dst, 0), ar.score)
            elif isinstance(ar, dict):
                dst = ar.get("dst", "")
                score = ar.get("score", 0)
                if dst:
                    asymmetry_lookup[dst] = max(asymmetry_lookup.get(dst, 0), score)

    results: list[CorrelationResult] = []

    # Correlate IPs. HTTP and notice findings can name a public host that never
    # appeared in the flow artifacts (Zeek saw the log, the packet sample did not).
    ips = [ip for ip in features.get("artifacts", {}).get("ips", []) if is_public_ip(ip)]
    seen_ips = set(ips)
    for row in http_analysis.get("ip_literal_hosts", []):
        if isinstance(row, dict):
            _append_unique_ip(ips, seen_ips, row.get("dst"))
            _append_unique_ip(ips, seen_ips, row.get("host"))
    for key in ("suspicious_user_agents", "periodic_posts", "basic_auth"):
        for row in http_analysis.get(key, []):
            if isinstance(row, dict):
                _append_unique_ip(ips, seen_ips, row.get("dst"))
    for row in notice_analysis.get("findings", []):
        if isinstance(row, dict):
            _append_unique_ip(ips, seen_ips, row.get("src"))
            _append_unique_ip(ips, seen_ips, row.get("dst"))
    for ip in ips:
        signals = _collect_ip_signals(ip, osint, beacon_lookup, tls_lookup, yara_ips, asymmetry_lookup)
        signals.extend(_http_ip_signals(ip, http_analysis))
        signals.extend(_notice_ip_signals(ip, notice_analysis))
        if not signals:
            continue
        composite = _compute_composite(signals)
        results.append(
            CorrelationResult(
                indicator=ip,
                indicator_type="ip",
                signals=signals,
                composite_score=composite,
                verdict=_get_verdict(composite),
            )
        )

    # Correlate domains. Tunneling is detected per registrable base domain, which
    # need not itself have been queried - make sure it is a candidate.
    domains = list(features.get("artifacts", {}).get("domains", []))
    known = {_normalise_domain(d) for d in domains}
    for tunnel in dns_analysis.get("tunneling_detections", []):
        base = _normalise_domain(tunnel.get("domain"))
        if base and tunnel.get("is_tunneling") and base not in known:
            domains.append(base)
            known.add(base)
    for row in dns_analysis.get("fast_flux_detections", []):
        if isinstance(row, dict) and row.get("is_fast_flux"):
            name = _normalise_domain(row.get("domain"))
            if name and name not in known:
                domains.append(name)
                known.add(name)
    for row in http_analysis.get("basic_auth", []):
        if isinstance(row, dict):
            host = _normalise_domain(row.get("host"))
            if host and host not in known and not host_is_ip_literal(host):
                domains.append(row.get("host"))
                known.add(host)
    for domain in domains:
        signals = _collect_domain_signals(domain, osint, dns_analysis)
        flux = _fast_flux_signal(_normalise_domain(domain), dns_analysis)
        if flux is not None:
            signals.append(flux)
        signals.extend(_http_domain_signals(_normalise_domain(domain), http_analysis))
        if not signals:
            continue
        composite = _compute_composite(signals)
        results.append(
            CorrelationResult(
                indicator=domain,
                indicator_type="domain",
                signals=signals,
                composite_score=composite,
                verdict=_get_verdict(composite),
            )
        )

    results.sort(key=lambda r: r.composite_score, reverse=True)
    return results
