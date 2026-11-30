"""Adapters that expose current detector outputs as stable Finding records."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from app.contracts.findings import EvidenceRef, Finding
from app.detectors.profiles import DetectionProfile, load_detection_profile
from app.pipeline.ja3 import corroborated_ja3_family, lookup_ja3
from app.pipeline.tls_certs import certificate_alerts_from_analysis
from app.services.lineage import clean_uid, zeek_observation


@dataclass(frozen=True)
class DetectionContext:
    """Saved stage outputs consumed by registry adapters without rerunning tools."""

    features: dict[str, Any]
    dns: dict[str, Any] | None = None
    tls: dict[str, Any] | None = None
    beacons: list[dict[str, Any]] = field(default_factory=list)
    yara: dict[str, Any] | None = None
    osint: dict[str, Any] | None = None
    correlations: list[dict[str, Any]] | None = None
    asymmetry: list[Any] = field(default_factory=list)
    ja3_records: list[dict[str, Any]] = field(default_factory=list)
    profile: DetectionProfile = field(default_factory=load_detection_profile)


class Detector(Protocol):
    """A deterministic, versioned adapter over already produced stage evidence."""

    name: str
    version: str
    inputs: tuple[str, ...]

    def run(self, ctx: DetectionContext) -> list[Finding]: ...


@dataclass(frozen=True)
class _Adapter:
    name: str
    version: str
    inputs: tuple[str, ...]
    function: Callable[[DetectionContext], list[Finding]]

    def run(self, ctx: DetectionContext) -> list[Finding]:
        return self.function(ctx)


_REGISTRY: dict[str, Detector] = {}


def register(detector: Detector) -> Detector:
    """Register one unique detector name for finalization and plugin callers."""
    if detector.name in _REGISTRY:
        raise ValueError(f"Duplicate detector: {detector.name}")
    _REGISTRY[detector.name] = detector
    return detector


def registered_detectors() -> Mapping[str, Detector]:
    return dict(_REGISTRY)


def run_detectors(ctx: DetectionContext) -> tuple[list[Finding], dict[str, str]]:
    """Adapt every available stage output and return findings plus version map."""
    findings: dict[str, Finding] = {}
    versions = {}
    for name, detector in _REGISTRY.items():
        versions[name] = detector.version
        for finding in detector.run(ctx):
            if finding.detector != name:
                raise ValueError(f"Detector {name} produced a foreign finding")
            findings[finding.id] = finding
    return list(findings.values()), versions


def _finding(
    name: str,
    key: dict[str, Any],
    *,
    category: str,
    severity: str,
    confidence: float,
    title: str,
    summary: str,
    entities: dict[str, list[str]],
    ref: EvidenceRef | list[EvidenceRef],
    evidence_sampled: bool = False,
    techniques: list[str] | None = None,
) -> Finding:
    return Finding.create(
        detector=name,
        detector_version=_REGISTRY[name].version,
        key=key,
        category=category,
        severity=severity,
        confidence=max(0.0, min(1.0, confidence)),
        title=title,
        summary=summary,
        entities=entities,
        evidence_refs=ref if isinstance(ref, list) else [ref],
        evidence_sampled=evidence_sampled,
        mitre_techniques=techniques or [],
    )


def _evidence_refs(row: dict[str, Any], fallback: EvidenceRef | None = None) -> list[EvidenceRef]:
    """Use detector observations when present, with a fallback for older analyses."""
    refs = []
    items = row.get("evidence")
    if isinstance(items, list):
        for item in items:
            try:
                refs.append(EvidenceRef.from_dict(item))
            except ValueError:
                continue
    return refs or ([fallback] if fallback else [])


def _dns_rows(ctx: DetectionContext, source: str, flag: str, detector: str, title: str) -> list[Finding]:
    rows = (ctx.dns or {}).get(source) or []
    result = []
    for row in rows:
        if not isinstance(row, dict) or not row.get(flag) or not row.get("domain"):
            continue
        domain = str(row["domain"]).lower().rstrip(".")
        score = float(row.get("score") or 0)
        result.append(
            _finding(
                detector,
                {"domain": domain},
                category="dns",
                severity="high" if score >= 0.75 else "medium",
                confidence=score,
                title=title,
                summary=str(row.get("reason") or title),
                entities={"domains": [domain]},
                ref=_evidence_refs(row, EvidenceRef(source="zeek:dns.log")),
                evidence_sampled=row.get("evidence_sampled") is True,
            )
        )
    return result


def _beacon(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in ctx.beacons:
        score = float(row.get("score") or 0)
        if score <= ctx.profile.get("beacon_finding_score"):
            continue
        src, dst, port = str(row.get("src") or ""), str(row.get("dst") or ""), str(row.get("dport") or "")
        if not src or not dst:
            continue
        result.append(
            _finding(
                "beacon",
                {"src": src, "dst": dst, "port": port, "aggregation": row.get("aggregation")},
                category="beacon",
                severity="high" if score >= 0.75 else "medium",
                confidence=score,
                title="Periodic network traffic",
                summary=f"Beacon score {score:.2f} to {dst}:{port}",
                entities={"ips": [src, dst]},
                ref=_evidence_refs(
                    row, EvidenceRef(source="flow", t0=row.get("first_ts"), t1=row.get("last_ts"), src=src, dst=dst)
                ),
                evidence_sampled=row.get("evidence_sampled") is True,
            )
        )
    return result


def _tls(ctx: DetectionContext) -> list[Finding]:
    result: dict[str, Finding] = {}
    for row in certificate_alerts_from_analysis(ctx.tls or {}):
        dst = str(row.get("dst_ip") or "")
        kind = str(row.get("type") or "")
        if not kind:
            continue
        finding = _finding(
            "tls_cert_alerts",
            {"dst": dst, "type": kind, "subject": row.get("subject")},
            category="tls",
            severity="high" if kind in {"expired", "self_signed"} else "medium",
            confidence=0.8,
            title=f"TLS certificate: {kind.replace('_', ' ')}",
            summary=str(row.get("reason") or kind),
            entities={"ips": [dst] if dst else []},
            ref=_evidence_refs(
                row, EvidenceRef(source="zeek:ssl.log", uid=row.get("uid"), src=row.get("src_ip"), dst=dst)
            ),
            evidence_sampled=row.get("evidence_sampled") is True,
        )
        if previous := result.get(finding.id):
            # Retain stable IDs for existing suppressions and combine the service evidence.
            refs = previous.evidence_refs + [ref for ref in finding.evidence_refs if ref not in previous.evidence_refs]
            finding = replace(
                finding, evidence_refs=refs, evidence_sampled=previous.evidence_sampled or finding.evidence_sampled
            )
        result[finding.id] = finding
    return list(result.values())


def _ja3(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in ctx.ja3_records:
        client, server = str(row.get("ja3") or "").lower(), str(row.get("ja3s") or "").lower()
        family = corroborated_ja3_family(client, server)
        standalone = lookup_ja3(client)
        if not family and not (standalone and standalone.get("malware")):
            continue
        src, dst = str(row.get("src") or ""), str(row.get("dst") or "")
        label = family or str(standalone["client"])
        observation = zeek_observation("zeek.ssl", uid=row.get("uid"), ts=row.get("ts"), src=src, dst=dst)
        result.append(
            _finding(
                "ja3",
                {"src": src, "dst": dst, "ja3": client, "ja3s": server},
                category="tls",
                severity="high",
                confidence=0.9 if family else 0.8,
                title=f"JA3 fingerprint: {label}",
                summary=f"{label} TLS fingerprint corroboration" if family else label,
                entities={"ips": [item for item in (src, dst) if item], "ja3": [client]},
                ref=EvidenceRef.from_dict(observation)
                if observation
                else EvidenceRef(source="zeek:ssl.log", src=src, dst=dst),
                techniques=["T1071.001"] if family else [],
            )
        )
    return result


def _exfil(ctx: DetectionContext) -> list[Finding]:
    suspicious = {(row.src, row.dst): row for row in ctx.asymmetry if row.is_suspicious}
    supporting_flows: dict[tuple[str, str], list[dict]] = {}
    for flow in ctx.features.get("flows") or []:
        pair = (flow.get("src"), flow.get("dst"))
        if pair in suspicious and flow.get("dport"):
            supporting_flows.setdefault(pair, []).append(flow)

    result = []
    for (src, dst), row in suspicious.items():
        for flow in supporting_flows.get((src, dst), [{}]):
            key = {"src": src, "dst": dst}
            uid = flow.get("uid")
            if port := flow.get("dport"):
                key["dport"] = str(port)
            if flow_id := flow.get("flow_id") or uid:
                key["flow_id"] = str(flow_id)
            result.append(
                _finding(
                    "flow_exfil",
                    key,
                    category="flow",
                    severity="high",
                    confidence=row.score,
                    title="Outbound traffic asymmetry",
                    summary=row.reason,
                    entities={"ips": [src, dst]},
                    ref=_evidence_refs(flow, EvidenceRef(source="flow", uid=uid, src=src, dst=dst)),
                    evidence_sampled=flow.get("evidence_sampled") is True,
                )
            )
    return result


def _yara(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in (ctx.yara or {}).get("results") or []:
        if not isinstance(row, dict) or not row.get("matches"):
            continue
        filename = str(row.get("file") or row.get("filename") or "")
        for match in row["matches"]:
            rule = str(match.get("rule") if isinstance(match, dict) else match)
            result.append(
                _finding(
                    "yara",
                    {"file": filename, "rule": rule},
                    category="file",
                    severity="high",
                    confidence=0.9,
                    title=f"YARA match: {rule}",
                    summary=f"Rule {rule} matched {filename}",
                    entities={"hashes": [str(row["sha256"])] if row.get("sha256") else []},
                    ref=EvidenceRef(source="carved"),
                )
            )
    return result


def _osint(ctx: DetectionContext) -> list[Finding]:
    result = []
    for kind in ("ips", "domains"):
        for entity, providers in ((ctx.osint or {}).get(kind) or {}).items():
            if not isinstance(providers, dict):
                continue
            signals = []
            if (providers.get("greynoise") or {}).get("classification") == "malicious":
                signals.append("GreyNoise malicious")
            vt = (providers.get("vt") or {}).get("data", {}).get("attributes", {})
            if vt.get("reputation", 0) < 0 or vt.get("last_analysis_stats", {}).get("malicious", 0) > 0:
                signals.append("VirusTotal malicious")
            if (providers.get("abuseipdb") or {}).get("data", {}).get("abuseConfidenceScore", 0) > 50:
                signals.append("AbuseIPDB abuse score")
            if signals:
                result.append(
                    _finding(
                        "osint_reputation",
                        {"kind": kind, "entity": entity},
                        category="reputation",
                        severity="high",
                        confidence=0.8,
                        title=f"Threat intelligence: {entity}",
                        summary=", ".join(signals),
                        entities={kind: [entity]},
                        ref=EvidenceRef(source="osint"),
                    )
                )
    return result


def _correlation(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in ctx.correlations or []:
        if not row.get("signals") or row.get("verdict") == "low":
            continue
        entity = str(row.get("indicator") or "")
        kind = "domains" if row.get("type") == "domain" else "ips"
        result.append(
            _finding(
                "correlation",
                {"kind": kind, "entity": entity},
                category="correlation",
                severity=str(row.get("verdict") or "medium"),
                confidence=float(row.get("composite_score") or 0),
                title=f"Correlated risk: {entity}",
                summary=f"{len(row['signals'])} corroborating signals",
                entities={kind: [entity]},
                ref=EvidenceRef(source="correlation"),
            )
        )
    return result


def _notice(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in (ctx.features.get("notice_analysis") or {}).get("findings", []):
        note, src, dst = row["note"], row["src"], row["dst"]
        result.append(
            _finding(
                "notice",
                {"note": note, "src": src, "dst": dst},
                category="notice",
                severity=row["severity"],
                confidence=0.7,
                title=f"Zeek notice: {note}",
                summary=row["msg"] or note,
                entities={"ips": [ip for ip in (src, dst) if ip]},
                ref=_evidence_refs(
                    row,
                    EvidenceRef(
                        source="zeek:notice.log", uid=row["uid"] or None, t0=row["ts"], t1=row["ts"], src=src, dst=dst
                    ),
                ),
                evidence_sampled=row.get("evidence_sampled") is True,
            )
        )
    return result


def _files(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in ctx.features.get("zeek_file_hashes") or []:
        digest = row["hash"]
        hashes = [row[key] for key in ("sha256", "sha1", "md5") if row[key]]
        ips = list(dict.fromkeys(row["tx_hosts"] + row["rx_hosts"]))
        refs = _evidence_refs(row)
        observed = {ref.uid for ref in refs}
        refs.extend(
            EvidenceRef(source="zeek.files", uid=uid)
            for uid in dict.fromkeys(clean_uid(value) for value in row["conn_uids"])
            if uid and uid not in observed
        )
        result.append(
            _finding(
                "files",
                {"hash": digest},
                category="file",
                severity="low",
                confidence=1.0,
                title="Observed file hash",
                summary=digest,
                entities={"hashes": hashes, "ips": ips},
                ref=refs or [EvidenceRef(source="zeek.files")],
                evidence_sampled=row.get("evidence_sampled") is True,
            )
        )
    return result


_HTTP_FINDINGS = (
    ("ip_literal_hosts", ("host",), "IP literal HTTP Host", "medium"),
    ("suspicious_user_agents", ("user_agent",), "Suspicious HTTP User-Agent", "medium"),
    ("periodic_posts", ("host", "uri"), "Periodic HTTP POST", "medium"),
    ("basic_auth", ("host",), "Cleartext HTTP Basic authentication", "high"),
)


def _http(ctx: DetectionContext) -> list[Finding]:
    analysis = ctx.features.get("http_analysis") or {}
    signals = {}
    for bucket, identity_fields, title, severity in _HTTP_FINDINGS:
        for row in analysis.get(bucket, []):
            src, dst = row["src"], row["dst"]
            uid = row.get("uid") or ""
            host = row.get("host") or ""
            if uid:
                key = {"uid": uid, "host": host.lower(), "uri": row.get("uri") or ""}
            else:
                # Aggregates such as periodic POST series have no request UID.
                key = {"signal": bucket, "src": src, "dst": dst}
                key.update({field: row[field] if field == "uri" else row[field].lower() for field in identity_fields})
            identity = tuple(sorted(key.items()))
            details = signals.setdefault(identity, {"titles": [], "severity": severity, "score": 0, "row": row})
            refs = details.setdefault("refs", [])
            refs.extend(ref for ref in _evidence_refs(row) if ref not in refs)
            if row.get("evidence_sampled") is True:
                details["evidence_sampled"] = True
            details["titles"].append(title)
            if severity == "high":
                details["severity"] = severity
            details["score"] = max(details["score"], row.get("score", 0.75))

    result = []
    for identity, details in signals.items():
        row = details["row"]
        src, dst = row["src"], row["dst"]
        entities = {"ips": [ip for ip in (src, dst) if ip]}
        if host := row.get("host"):
            entities["hosts"] = [host]
        result.append(
            _finding(
                "http",
                dict(identity),
                category="http",
                severity=details["severity"],
                confidence=details["score"],
                title=details["titles"][-1],
                summary=", ".join(details["titles"]),
                entities=entities,
                ref=details["refs"]
                or [EvidenceRef(source="zeek:http.log", uid=row.get("uid") or None, src=src, dst=dst)],
                evidence_sampled=details.get("evidence_sampled") is True,
            )
        )
    return result


for _name, _inputs, _function in (
    ("dns_dga", ("dns",), lambda ctx: _dns_rows(ctx, "dga_detections", "is_dga", "dns_dga", "Generated domain")),
    (
        "dns_tunnel",
        ("dns",),
        lambda ctx: _dns_rows(ctx, "tunneling_detections", "is_tunneling", "dns_tunnel", "DNS tunneling"),
    ),
    (
        "dns_fast_flux",
        ("dns",),
        lambda ctx: _dns_rows(ctx, "fast_flux_detections", "is_fast_flux", "dns_fast_flux", "Fast flux DNS"),
    ),
    ("beacon", ("beacons",), _beacon),
    ("tls_cert_alerts", ("tls",), _tls),
    ("ja3", ("ja3_records",), _ja3),
    ("flow_exfil", ("asymmetry",), _exfil),
    ("yara", ("yara",), _yara),
    ("osint_reputation", ("osint",), _osint),
    ("correlation", ("correlations",), _correlation),
    ("notice", ("features.notice_analysis",), _notice),
    ("files", ("features.zeek_file_hashes",), _files),
    ("http", ("features.http_analysis",), _http),
):
    _version = (
        "2.0.0"
        if _name in {"beacon", "dns_fast_flux", "flow_exfil", "notice", "files", "http", "correlation"}
        else "1.0.0"
    )
    register(_Adapter(_name, _version, _inputs, _function))
