"""Adapters that expose current detector outputs as stable Finding records."""

from __future__ import annotations

import heapq
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

from app.contracts.blobs import findings_payload_budget, json_bytes, normalize_json
from app.contracts.findings import EvidenceRef, Finding
from app.contracts.osint import provider_payload
from app.contracts.reputation import provider_number, provider_text
from app.detectors.profiles import DetectionProfile, load_detection_profile
from app.pipeline.ja3 import corroborated_ja3_family, lookup_ja3
from app.pipeline.tls_certs import certificate_alerts_from_analysis
from app.pipeline.zeek import parse_zeek_timestamp
from app.services.lineage import zeek_observation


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

    def run(self, ctx: DetectionContext) -> Iterable[Finding]: ...


@dataclass(frozen=True)
class _Adapter:
    name: str
    version: str
    inputs: tuple[str, ...]
    function: Callable[[DetectionContext], Iterable[Finding]]

    def run(self, ctx: DetectionContext) -> Iterable[Finding]:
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


_MAX_GROUPED_FINDINGS = 2_000
_MAX_FINDING_REFS = 20
logger = logging.getLogger(__name__)


@dataclass
class _EvidenceSample:
    refs: list[EvidenceRef] = field(default_factory=list)
    sampled: bool = False

    def include(self, refs: Iterable[EvidenceRef], *, sampled: bool = False) -> None:
        self.sampled |= sampled
        for ref in refs:
            if ref in self.refs:
                continue
            if len(self.refs) == _MAX_FINDING_REFS:
                self.sampled = True
                break
            self.refs.append(ref)


@dataclass
class _DetectorBatch:
    rows: dict[str, tuple[Finding, int]] = field(default_factory=dict)
    omitted: set[str] = field(default_factory=set)
    size: int = 0
    priorities: list[tuple[float, str]] = field(default_factory=list)

    def drop_lowest(self) -> None:
        while self.priorities:
            confidence, identity = heapq.heappop(self.priorities)
            current = self.rows.get(identity)
            if current and current[0].confidence == confidence:
                self.size -= current[1]
                del self.rows[identity]
                self.omitted.add(identity)
                return
        raise RuntimeError("No finding available to trim")

    def add(self, finding: Finding, budget: int) -> None:
        previous = self.rows.get(finding.id)
        if finding.detector in {"ja3", "notice"} and not previous and len(self.rows) >= _MAX_GROUPED_FINDINGS:
            self.omitted.add(finding.id)
            return
        if finding.detector in {"ja3", "notice", "yara"}:
            sample = (
                _EvidenceSample(list(previous[0].evidence_refs), previous[0].evidence_sampled)
                if previous
                else _EvidenceSample()
            )
            sample.include(finding.evidence_refs, sampled=finding.evidence_sampled)
            entities = finding.entities
            if previous and finding.detector == "yara":
                ips = dict.fromkeys(previous[0].entities.get("ips", []) + entities.get("ips", []))
                entities = {**entities, "ips": list(ips)}
            finding = replace(finding, evidence_refs=sample.refs, evidence_sampled=sample.sampled, entities=entities)

        size = len(json_bytes(normalize_json(finding.to_dict()))) + 1
        if size > budget:
            if not previous:
                self.omitted.add(finding.id)
            else:
                prior, prior_size = previous
                if not prior.evidence_sampled:
                    # JSON true is one byte shorter than false.
                    self.rows[finding.id] = (replace(prior, evidence_sampled=True), prior_size - 1)
                    self.size -= 1
            return
        if not previous or previous[0].confidence != finding.confidence:
            heapq.heappush(self.priorities, (finding.confidence, finding.id))
        self.rows[finding.id] = (finding, size)
        self.size += size - (previous[1] if previous else 0)
        self.omitted.discard(finding.id)
        while self.size > budget:
            self.drop_lowest()


def run_detectors(
    ctx: DetectionContext, *, warnings: list[str] | None = None, omitted_by_detector: dict[str, int] | None = None
) -> tuple[list[Finding], dict[str, str]]:
    """Adapt available stages independently and share the stored byte budget across detectors."""
    # Charge every row a comma, then credit the final comma absent from a non-empty JSON array.
    budget = findings_payload_budget() + 1
    batches: dict[str, _DetectorBatch] = {}
    for name, detector in _REGISTRY.items():
        batch = batches[name] = _DetectorBatch()
        try:
            for finding in detector.run(ctx):
                if finding.detector != name:
                    raise ValueError(f"Detector {name} produced a foreign finding")
                batch.add(finding, budget)
        except Exception:
            logger.exception("Detector %s failed", name)
            if warnings is not None:
                warnings.append(f"detector_failed:{name}")

    total = sum(batch.size for batch in batches.values())
    while total > budget:
        # The largest byte consumer gives up its lowest-confidence finding. Ties use stable names and IDs.
        largest = batches[max(batches, key=lambda name: (batches[name].size, name))]
        before = largest.size
        largest.drop_lowest()
        total -= before - largest.size

    omitted = {name: len(batch.omitted) for name, batch in batches.items() if batch.omitted}
    if omitted and warnings is not None:
        warnings.append("findings_truncated")
    if omitted_by_detector is not None:
        omitted_by_detector.update(omitted)
    return [row for batch in batches.values() for row, _ in batch.rows.values()], {
        name: detector.version for name, detector in _REGISTRY.items()
    }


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


def beacon_finding_key(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Observation key of the beacon finding for one beacon stage row, or None without endpoints.

    The attack timeline uses it with ``finding_id`` to give a beacon event the finding's severity.
    """
    src, dst, port = str(row.get("src") or ""), str(row.get("dst") or ""), str(row.get("dport") or "")
    if not src or not dst:
        return None
    return {"src": src, "dst": dst, "port": port, "aggregation": row.get("aggregation")}


def _beacon(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in ctx.beacons:
        score = float(row.get("score") or 0)
        if score <= ctx.profile.get("beacon_finding_score"):
            continue
        key = beacon_finding_key(row)
        if key is None:
            continue
        src, dst, port = key["src"], key["dst"], key["port"]
        result.append(
            _finding(
                "beacon",
                key,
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
        severity = row.get("severity")
        if severity not in ("low", "medium", "high", "critical"):
            severity = "high" if kind in {"expired", "self_signed"} else "medium"
        finding = _finding(
            "tls_cert_alerts",
            {"dst": dst, "type": kind, "subject": row.get("subject")},
            category="tls",
            severity=severity,
            confidence=0.8,
            title=f"TLS certificate: {kind.replace('_', ' ')}",
            summary=": ".join(
                str(value) for value in (row.get("reason") or kind.replace("_", " "), row.get("cert")) if value
            ),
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


def _ja3(ctx: DetectionContext) -> Iterable[Finding]:
    for row in ctx.ja3_records:
        client, server = str(row.get("ja3") or "").lower(), str(row.get("ja3s") or "").lower()
        family = corroborated_ja3_family(client, server)
        standalone = lookup_ja3(client)
        if not family and not (standalone and standalone.get("malware")):
            continue
        src, dst = str(row.get("src") or ""), str(row.get("dst") or "")
        label = family or str(standalone["client"])
        observation = zeek_observation("zeek.ssl", uid=row.get("uid"), ts=row.get("ts"), src=src, dst=dst)
        yield _finding(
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


def _exfil(ctx: DetectionContext) -> Iterable[Finding]:
    suspicious = {(row.src, row.dst): row for row in ctx.asymmetry if row.is_suspicious}
    samples = {pair: _EvidenceSample() for pair in suspicious}
    for flow in ctx.features.get("flows") or []:
        src, dst = flow.get("src"), flow.get("dst")
        sample = samples.get((src, dst))
        if sample is None or (sample.sampled and len(sample.refs) == _MAX_FINDING_REFS):
            continue
        fallback = EvidenceRef(
            source="flow", uid=flow.get("uid"), src=src, dst=dst, t0=flow.get("first_ts"), t1=flow.get("last_ts")
        )
        sample.include(
            _evidence_refs(flow, fallback),
            sampled=flow.get("evidence_sampled") is True or flow.get("frames_sampled") is True,
        )

    for (src, dst), row in suspicious.items():
        sample = samples[src, dst]
        yield _finding(
            "flow_exfil",
            {"src": src, "dst": dst},
            category="flow",
            severity="high",
            confidence=row.score,
            title="Outbound traffic asymmetry",
            summary=row.reason,
            entities={"ips": [src, dst]},
            ref=sample.refs or [EvidenceRef(source="flow", src=src, dst=dst)],
            evidence_sampled=sample.sampled,
        )


def _yara(ctx: DetectionContext) -> list[Finding]:
    result = []
    for row in (ctx.yara or {}).get("results") or []:
        if not isinstance(row, dict) or not row.get("matches"):
            continue
        filename = Path(str(row.get("file_path") or row.get("file") or row.get("filename") or "")).name
        digest = row.get("file_hash") or row.get("sha256")
        ips = [ip for ip in (row.get("src_ip"), row.get("dst_ip")) if ip]
        for match in row["matches"]:
            rule = (match.get("rule_name") or match.get("rule")) if isinstance(match, dict) else match
            if not isinstance(rule, str) or not rule:
                continue
            identity = {"sha256": str(digest)} if digest else {"file": filename}
            result.append(
                _finding(
                    "yara",
                    {**identity, "rule": rule},
                    category="file",
                    severity="high",
                    confidence=0.9,
                    title=f"YARA match: {rule}",
                    summary=f"Rule {rule} matched {filename}",
                    entities={"hashes": [str(digest)] if digest else [], "ips": ips},
                    ref=EvidenceRef(
                        source="carved",
                        src=row.get("src_ip"),
                        dst=row.get("dst_ip"),
                        t0=parse_zeek_timestamp(row.get("observed_time")),
                    ),
                )
            )
    return result


def reputation_signals(providers: dict) -> list[str]:
    """Malicious reputation evidence shared by the detector and workbench rows."""
    signals = []
    # Reject incompatible provider shapes as a whole, then read only typed scalars.
    greynoise = provider_payload("greynoise", providers.get("greynoise"))
    if provider_text(greynoise, "classification") == "malicious":
        signals.append("GreyNoise malicious")
    vt = provider_payload("vt", providers.get("vt"))
    reputation = provider_number(vt, "data", "attributes", "reputation")
    malicious = provider_number(vt, "data", "attributes", "last_analysis_stats", "malicious")
    if (reputation or 0) < 0 or (malicious or 0) > 0:
        signals.append("VirusTotal malicious")
    abuseipdb = provider_payload("abuseipdb", providers.get("abuseipdb"))
    if (provider_number(abuseipdb, "data", "abuseConfidenceScore") or 0) > 50:
        signals.append("AbuseIPDB abuse score")
    return signals


def _osint(ctx: DetectionContext) -> list[Finding]:
    result = []
    for kind in ("ips", "domains"):
        for entity, providers in ((ctx.osint or {}).get(kind) or {}).items():
            if not isinstance(providers, dict):
                continue
            signals = reputation_signals(providers)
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


def _notice(ctx: DetectionContext) -> Iterable[Finding]:
    for row in (ctx.features.get("notice_analysis") or {}).get("findings", []):
        note, src, dst = row["note"], row["src"], row["dst"]
        yield _finding(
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
    ("http", ("features.http_analysis",), _http),
):
    _version = (
        "2.0.0"
        if _name in {"beacon", "dns_fast_flux", "ja3", "yara", "tls_cert_alerts", "notice", "http", "correlation"}
        else "1.0.0"
    )
    if _name == "flow_exfil":
        _version = "3.0.0"
    register(_Adapter(_name, _version, _inputs, _function))
