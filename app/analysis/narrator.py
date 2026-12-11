"""Attack narrative generation using LLM."""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import PurePath
from typing import TYPE_CHECKING, Any

from app.contracts.epoch import EPOCH_TEXT, epoch_datetime, exact_epoch
from app.contracts.tls import certificate_alerts_from_analysis
from app.detectors.keys import (
    beacon_finding_key,
    dns_finding_key,
    finding_ids,
    tls_finding_key,
    yara_finding_keys,
)

if TYPE_CHECKING:
    from app.contracts.findings import Finding
    from app.detectors.profiles import DetectionProfile
    from app.threat_intel.attack_mapping import AttackMapping

logger = logging.getLogger(__name__)

# Limits to prevent unbounded memory usage
MAX_TIMELINE_EVENTS = 50
MAX_BEACON_RESULTS = 10
MAX_YARA_RESULTS = 10
MAX_DNS_DETECTIONS = 10
MAX_TLS_ALERTS = 10
MAX_TECHNIQUES_IN_PROMPT = 15
MAX_IOCS_IN_PROMPT = 20

# Keys an analysis record may carry its observation time under, most specific
# first. Flows and beacon rows use ``first_ts``; carved-file results use
# ``observed_time``; DNS detections use ``first_seen``.
EVENT_TIME_FIELDS = (
    "timestamp",
    "time",
    "observed_time",
    "observed_at",
    "first_ts",
    "first_seen",
    "start_time",
    "ts",
    "last_ts",
    "last_seen",
)
# Placeholder ``TimelineEvent.timestamp`` for an event whose time was not observed.
NO_OBSERVED_TIME = ""
# Timeline order of event severities, most severe first.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def parse_observed_time(value: Any) -> datetime | None:
    """Convert an observed time value into a timezone-aware UTC datetime.

    Args:
        value: Epoch seconds (number or numeric string), ISO-8601 string, or datetime.

    Returns:
        Aware UTC datetime, or None when the value is empty, unparseable or its UTC
        instant is outside years 1 to 9999. Times before 1970 and epoch zero are
        observations, as transfer validation accepts them: producers leave a missing time
        unset. Numeric text is read exactly, including a sign and an exponent. Naive
        datetimes and offset-less ISO strings are taken to be UTC (capture timestamps are
        epoch-based).
    """
    if value is None or isinstance(value, bool) or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and EPOCH_TEXT.fullmatch(value.strip()) is None:
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return epoch_datetime(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except OverflowError:
        # A valid time on the first or last calendar day whose offset takes UTC to year 0 or 10000.
        return None


# Prompt template for attack narrative
NARRATIVE_PROMPT = """Based on the timeline of events and detected techniques, write a concise
attack narrative that explains:

1. How the attack likely began (initial access)
2. What the attacker did (execution, persistence)
3. How they communicated with C2 (command and control)
4. What data may have been exfiltrated (if applicable)
5. Current status and recommended actions

Timeline of key events:
{timeline_events}

Detected MITRE ATT&CK Techniques:
{techniques}

Key IOCs:
{iocs}

Analysis Summary:
- Total flows: {flow_count}
- Beacon candidates: {beacon_count}
- YARA matches: {yara_matches}
- DNS alerts: {dns_alerts}

Write in {language}, using professional security terminology.
Keep the narrative to 3-5 paragraphs. Focus on the most critical findings.
Do not repeat raw data - synthesize it into a coherent story."""


@dataclass
class TimelineEvent:
    """A single event on the attack timeline."""

    timestamp: datetime | str
    event_type: str  # connection, dns_query, file_download, alert, yara_match
    description: str
    severity: str  # info, low, medium, high, critical
    source_ip: str = ""
    dest_ip: str = ""
    iocs: list[str] | None = None
    # False when no time was observed for this event; ``timestamp`` is then
    # ``NO_OBSERVED_TIME`` rather than an invented value.
    time_observed: bool = True
    # Severity of the detector finding(s) this event stands for, or None when it has
    # none and ``severity`` is the narrator's fallback. Not part of the saved event.
    finding_severity: str | None = field(default=None, compare=False, repr=False)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "timestamp": str(self.timestamp),
            "time_observed": self.time_observed,
            "event_type": self.event_type,
            "description": self.description,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "iocs": self.iocs or [],
        }

    def __str__(self) -> str:
        """String representation for prompt."""
        return f"[{self.severity.upper()}] {self.event_type}: {self.description}"


def build_saved_findings(
    *,
    features: dict,
    osint: dict | None = None,
    beacon_records: list[dict] | None = None,
    dns_analysis: dict | None = None,
    tls_analysis: dict | None = None,
    yara_results: dict | None = None,
    profile: DetectionProfile | None = None,
    findings: Iterable[Finding | dict] | None = None,
) -> tuple[list[dict], list[dict]]:
    """Build JSON-safe correlation and timeline records for every analysis writer.

    Pass the analysis's detector ``findings`` so timeline events carry their severity.
    """
    correlations: list[dict] = []
    timeline: list[dict] = []
    try:
        import pandas as pd

        from app.analysis.correlation import correlate_indicators
        from app.analysis.flow_analysis import detect_flow_asymmetry

        flows = features.get("flows") or []
        asymmetry = detect_flow_asymmetry(flows, profile=profile) if flows else []
        correlations = [
            result.to_dict()
            for result in correlate_indicators(
                features=features,
                osint=osint or {},
                beacon_df=pd.DataFrame.from_records(beacon_records or []),
                dns_analysis=dns_analysis,
                tls_analysis=tls_analysis,
                yara_results=yara_results,
                asymmetry_results=asymmetry,
            )
        ]
    except Exception:
        logger.exception("Could not build saved correlations")
    try:
        timeline = [
            event.to_dict()
            for event in AttackNarrator().create_timeline(
                features=features,
                dns_analysis=dns_analysis,
                yara_results=yara_results,
                beacon_results=beacon_records or [],
                tls_analysis=tls_analysis,
                findings=findings,
            )
        ]
    except Exception:
        logger.exception("Could not build saved attack timeline")
    return correlations, timeline


def _count_dns_alerts(dns_analysis: dict | None) -> int:
    """Number of confirmed DNS detections (DGA + tunneling + fast flux).

    The DNS ``alerts`` dict also holds a boolean and a ratio; summing every value
    (as was done before) added the NXDOMAIN ratio to a count.
    """
    alerts = (dns_analysis or {}).get("alerts")
    if not isinstance(alerts, dict):
        return 0
    return sum(int(alerts.get(key, 0) or 0) for key in ("dga_count", "tunneling_count", "fast_flux_count"))


def _yara_file_name(result: dict) -> str:
    """Display name of a scanned file (results carry ``file_path``, older callers ``file_name``)."""
    name = result.get("file_name") or PurePath(str(result.get("file_path") or "")).name
    return name or "unknown"


def _finding_severities(findings: Iterable[Finding | dict] | None) -> dict[str, str]:
    """Severity of each detector finding by ID, from ``Finding`` objects or their saved dicts."""
    severities: dict[str, str] = {}
    for finding in findings or ():
        if isinstance(finding, dict):
            finding_id, severity = finding.get("id"), finding.get("severity")
        else:
            finding_id, severity = getattr(finding, "id", None), getattr(finding, "severity", None)
        if isinstance(finding_id, str) and severity in SEVERITY_ORDER:
            severities[finding_id] = severity
    return severities


def _matched_severity(ids: Iterable[str], finding_severities: dict[str, str]) -> str | None:
    """Severity of the detector findings a timeline event stands for, or None when it has none.

    Single source of truth: an event that corresponds to a detector finding carries that
    finding's severity, so the timeline agrees with Findings and the Dashboard. An event
    that summarizes several findings (a file matched by several YARA rules, the DGA or
    tunneling event across its domains) takes the most severe of them; the parts it lists
    that have no finding do not count. Only an event with no finding at all (none passed,
    under the detector's threshold, or trimmed from the stored findings) keeps the
    narrator's own fallback severity.
    """
    matched = [finding_severities[i] for i in ids if i in finding_severities]
    return min(matched, key=SEVERITY_ORDER.__getitem__) if matched else None


def _event_time_identity(event: Mapping[str, Any]) -> str | None:
    """When a saved event was observed, as a comparable instant; None when no time was observed.

    The instant is compared, not the text, so the same time written another way still
    matches. A value that cannot be converted to a UTC instant (text that does not parse,
    or a time on the first or last calendar day whose offset leaves the calendar in UTC)
    is kept as is, so it matches no rebuilt event (those always write a UTC time or none)
    and the event keeps its saved severity.
    """
    raw = event.get("timestamp")
    if event.get("time_observed") is False or raw in (None, NO_OBSERVED_TIME):
        return None
    observed = parse_observed_time(raw)
    return observed.isoformat() if observed is not None else f"unparsed:{raw}"


def _event_identity(event: Mapping[str, Any]) -> str:
    """Everything a saved event observed apart from its severity: the reconciliation match key.

    That is its type, description, endpoints, IOCs and observed time. Two beacons on the
    same endpoints and port whose scores print alike differ only in their time.
    """
    return json.dumps(
        [
            *(event.get(name) for name in ("event_type", "description", "source_ip", "dest_ip", "iocs")),
            _event_time_identity(event),
        ],
        default=str,
    )


def reconcile_timeline_severities(
    timeline: list[dict] | None,
    findings: Iterable[Finding | dict] | None,
    *,
    beacon_records: list | None = None,
    dns_analysis: dict | None = None,
    tls_analysis: dict | None = None,
    yara_results: dict | None = None,
) -> list[dict] | None:
    """Saved timeline events with the severity of their matching saved findings.

    Analyses finalized before timeline events took their finding's severity keep the
    narrator's own severity in storage. The paths that show or render a saved timeline
    get it through ``displayed_attack_timeline``, which calls this function: it rebuilds
    the events from the saved stage outputs and findings, and groups saved and rebuilt
    events that observed the same thing (type, description, endpoints, IOCs and observed
    instant; see ``_event_identity``). A group of saved events is regraded only when its
    rebuilt events explain every one of them one to one (as many rebuilt events as saved
    ones) and all got the same severity from their findings. Otherwise every saved event
    in the group keeps its saved severity rather than a guess: a rebuilt event could
    stand for any saved event of its group, so a group whose stage rows are not all
    retained, or whose rows disagree, cannot say which event is which. A saved time that
    differs from the rebuilt one is no match, and a saved event without an observed time
    matches only rebuilt events without one.

    This is a display projection only: the input list, its events and the stored row are
    not modified, and nothing that saves an analysis sees its values.
    """
    if not timeline or not findings:
        return timeline
    try:
        rebuilt = AttackNarrator()._timeline_events(
            dns_analysis=dns_analysis,
            yara_results=yara_results,
            beacon_results=beacon_records,
            tls_analysis=tls_analysis,
            findings=findings,
        )
    except Exception:
        logger.exception("Could not match saved timeline events to their findings")
        return timeline
    rebuilt_groups: dict[str, list[str | None]] = {}
    for rebuilt_event in rebuilt:
        rebuilt_groups.setdefault(_event_identity(rebuilt_event.to_dict()), []).append(rebuilt_event.finding_severity)
    identities = [_event_identity(event) if isinstance(event, dict) else None for event in timeline]
    saved_counts = Counter(identity for identity in identities if identity is not None)

    def group_severity(identity: str) -> str | None:
        """The one finding severity for every saved event of this group, or None to keep them as saved."""
        matched = rebuilt_groups.get(identity, [])
        if len(matched) != saved_counts[identity] or len(set(matched)) != 1:
            return None
        return matched[0]

    reconciled: list[dict] = []
    changed = False
    for event, identity in zip(timeline, identities, strict=True):
        if identity is not None:
            severity = group_severity(identity)
            if severity is not None and severity != event.get("severity"):
                event = {**event, "severity": severity}
                changed = True
        reconciled.append(event)
    if changed:
        # Keep the saved order (most severe first); events of equal severity keep their order.
        reconciled.sort(key=lambda e: SEVERITY_ORDER.get(str(e.get("severity")), 5) if isinstance(e, dict) else 5)
    return reconciled


def displayed_attack_timeline(analysis: Any) -> list[dict] | None:
    """A saved ``Analysis``'s attack timeline as the paths that show or render it display it.

    Each event shows its matching saved finding's severity (``reconcile_timeline_severities``),
    so a timeline saved before events took their finding's severity agrees with Findings.
    Only display paths call this: the web Attack timeline, the case APIs, the PDF/HTML
    report's chart input and cache key, and the legacy Streamlit restore. The repository
    returns the stored timeline untouched, so nothing that saves an analysis, or rebuilds
    one from storage, ever sees these values.

    Returns:
        The displayed events, ``[]`` for an empty saved timeline, or None when the
        analysis has no saved timeline.
    """
    session_artifacts = analysis.session_artifacts or {}
    return reconcile_timeline_severities(
        analysis.attack_timeline,
        analysis.findings,
        beacon_records=session_artifacts.get("beacon_records") or (analysis.features or {}).get("beacon_records"),
        dns_analysis=analysis.dns_analysis,
        tls_analysis=analysis.tls_analysis,
        yara_results=analysis.yara_results,
    )


class AttackNarrator:
    """Generate attack narratives from analysis results."""

    def __init__(self, llm_generate_func: Any | None = None):
        """
        Initialize narrator.

        Args:
            llm_generate_func: Function to call LLM (base_url, api_key, model, context, language) -> str
        """
        self.llm_generate = llm_generate_func

    def capture_start(self, features: dict | None) -> datetime | None:
        """Earliest flow start time in the capture (aware UTC), or None if unknown."""
        return self._extract_base_timestamp(features)

    def create_timeline(
        self,
        features: dict | None = None,
        dns_analysis: dict | None = None,
        yara_results: dict | None = None,
        beacon_results: list | None = None,
        tls_analysis: dict | None = None,
        base_timestamp: datetime | None = None,
        findings: Iterable[Finding | dict] | None = None,
    ) -> list[TimelineEvent]:
        """
        Extract chronological events from analysis results.

        Args:
            features: Flow and artifact features
            dns_analysis: DNS analysis results
            yara_results: YARA scan results
            beacon_results: Beacon candidates
            tls_analysis: TLS analysis results
            base_timestamp: Deprecated and ignored. It used to seed fabricated
                per-event times; events now carry only times observed in the
                capture. Use ``capture_start`` for the capture's first flow time.
            findings: The analysis's detector findings (``Finding`` objects or
                their saved dicts). An event with a matching finding takes the
                finding's severity (see ``_matched_severity``).

        Returns:
            List of TimelineEvents sorted by severity. Events whose source record
            has no time carry ``timestamp == NO_OBSERVED_TIME`` and
            ``time_observed=False``.
        """
        events = self._timeline_events(
            dns_analysis=dns_analysis,
            yara_results=yara_results,
            beacon_results=beacon_results,
            tls_analysis=tls_analysis,
            findings=findings,
        )

        # Sort by severity
        events.sort(key=lambda e: SEVERITY_ORDER.get(e.severity, 5))

        # Limit total events to prevent unbounded memory usage
        if len(events) > MAX_TIMELINE_EVENTS:
            logger.warning("Limiting timeline to %d events (from %d)", MAX_TIMELINE_EVENTS, len(events))
            events = events[:MAX_TIMELINE_EVENTS]

        return events

    def _timeline_events(
        self,
        *,
        dns_analysis: dict | None,
        yara_results: dict | None,
        beacon_results: list | None,
        tls_analysis: dict | None,
        findings: Iterable[Finding | dict] | None,
    ) -> list[TimelineEvent]:
        """Every timeline event in source order, before the severity sort and the overall limit.

        Each event looks up the detector findings for the stage rows it came from, by the
        detectors' own observation keys (``app.detectors.keys``), and takes their severity.
        The severity written below each event is the fallback for an event with no finding.
        """
        events: list[TimelineEvent] = []
        finding_severities = _finding_severities(findings)

        def add(
            source: dict | None,
            event_type: str,
            description: str,
            fallback_severity: str,
            *,
            ids: Iterable[str] = (),
            observed: datetime | None = None,
            **fields: Any,
        ) -> None:
            when = observed or self._get_event_timestamp(source or {})
            matched = _matched_severity(ids, finding_severities)
            events.append(
                TimelineEvent(
                    timestamp=when if when is not None else NO_OBSERVED_TIME,
                    event_type=event_type,
                    description=description,
                    severity=matched or fallback_severity,
                    time_observed=when is not None,
                    finding_severity=matched,
                    **fields,
                )
            )

        # Add beacon events (highest priority). Fallback: the score.
        if beacon_results:
            for beacon in beacon_results[:MAX_BEACON_RESULTS]:
                if isinstance(beacon, dict):
                    score = beacon.get("score", 0)
                    if score >= 0.5:
                        add(
                            beacon,
                            "c2_beacon",
                            f"C2 beaconing to {beacon.get('dst', 'unknown')}:{beacon.get('dport', '')} "
                            f"(score: {score:.2f})",
                            "critical" if score >= 0.8 else "high",
                            ids=finding_ids("beacon", [beacon_finding_key(beacon)]),
                            source_ip=beacon.get("src", ""),
                            dest_ip=beacon.get("dst", ""),
                            iocs=[beacon.get("dst", "")],
                        )

        # Add YARA events (``results`` lists every scanned file; only matches are events).
        # One event per file stands for that file's per-rule findings. Fallback: the YARA
        # stage's tag severity.
        if yara_results and yara_results.get("matched", 0) > 0:
            matched = [
                r
                for r in yara_results.get("results", [])
                if isinstance(r, dict) and (r.get("has_matches") or r.get("matches"))
            ]
            for result in matched[:MAX_YARA_RESULTS]:
                matches = result.get("matches", [])
                rule_names = [m.get("rule_name", "") for m in matches[:3]]
                file_name = _yara_file_name(result)
                add(
                    result,
                    "yara_match",
                    f"Malware detected in {file_name}: {', '.join(rule_names)}",
                    result.get("severity", "medium"),
                    ids=finding_ids("yara", yara_finding_keys(result)),
                    source_ip=str(result.get("src_ip") or ""),
                    dest_ip=str(result.get("dst_ip") or ""),
                    iocs=[file_name],
                )

        # Add DNS events: one summary event each for DGA and tunneling, standing for the
        # per-domain findings of the domains it lists. Fallback: high.
        if dns_analysis:
            alerts = dns_analysis.get("alerts", {})
            if not isinstance(alerts, dict):
                alerts = {}

            # DGA detections
            if alerts.get("dga_count", 0) > 0:
                dga_list = dns_analysis.get("dga_detections", [])[:MAX_DNS_DETECTIONS]
                domains = [d.get("domain", "") for d in dga_list]
                add(
                    None,
                    "dga_detection",
                    f"DGA domains detected: {', '.join(domains)}",
                    "high",
                    ids=finding_ids("dns_dga", [dns_finding_key(d) for d in dga_list if d.get("is_dga")]),
                    observed=self._earliest_time(dga_list, legacy_dns=True),
                    iocs=domains,
                )

            # DNS tunneling
            if alerts.get("tunneling_count", 0) > 0:
                tunnels = [t for t in dns_analysis.get("tunneling_detections", []) if t.get("is_tunneling")]
                add(
                    None,
                    "dns_tunneling",
                    f"DNS tunneling indicators ({alerts['tunneling_count']} suspicious queries)",
                    "high",
                    ids=finding_ids("dns_tunnel", [dns_finding_key(t) for t in tunnels[:MAX_DNS_DETECTIONS]]),
                    observed=self._earliest_time(tunnels, legacy_dns=True),
                    iocs=[t.get("domain", "") for t in tunnels[:MAX_DNS_DETECTIONS]],
                )

        # Add TLS events. The stage's ``alerts`` key is a dict of counters; the
        # per-certificate list is resolved by the shared helper for every saved shape.
        # Fallback: the alert's own severity, else medium.
        if tls_analysis:
            for alert in certificate_alerts_from_analysis(tls_analysis)[:MAX_TLS_ALERTS]:
                alert_type = alert.get("type", "")
                cert = alert.get("cert", "unknown")
                label = {"self_signed": "Self-signed", "expired": "Expired", "not_yet_valid": "Not-yet-valid"}.get(
                    alert_type
                )
                if label is None:
                    continue
                add(
                    alert,
                    "tls_anomaly",
                    f"{label} certificate for {cert}",
                    alert.get("severity", "medium"),
                    ids=finding_ids("tls_cert_alerts", [tls_finding_key(alert)]),
                    dest_ip=str(alert.get("dst_ip") or ""),
                    iocs=[cert],
                )

        return events

    def _extract_base_timestamp(self, features: dict | None) -> datetime | None:
        """Return the capture start: the earliest flow start time, as aware UTC.

        Args:
            features: Flow and artifact features (flows carry ``first_ts``).

        Returns:
            Earliest observed flow time, or None when no flow has one.
        """
        if not features:
            return None

        earliest: datetime | None = None
        for flow in features.get("flows", []) or []:
            if not isinstance(flow, dict):
                continue
            when = self._get_event_timestamp(flow)
            if when is not None and (earliest is None or when < earliest):
                earliest = when
        return earliest

    def _get_event_timestamp(
        self,
        data: dict,
        base_timestamp: datetime | None = None,
        event_idx: int = 0,
    ) -> datetime | None:
        """Get the observed time of an event from its own record.

        Args:
            data: Analysis record (beacon row, YARA result, TLS alert, flow...).
            base_timestamp: Ignored. Formerly the origin for fabricated offsets.
            event_idx: Ignored. Formerly the fabricated offset in minutes.

        Returns:
            Aware UTC datetime, or None when the record carries no usable time.
            Never invents a time.
        """
        for ts_field in EVENT_TIME_FIELDS:
            when = parse_observed_time(data.get(ts_field))
            if when is not None:
                return when
        return None

    def _earliest_time(self, records: list[dict], *, legacy_dns: bool = False) -> datetime | None:
        """Earliest observed time across a list of records, or None.

        Args:
            records: Detection records.
            legacy_dns: The records are DNS detections, which analyses saved before the
                DNS parser left a missing query time unset may carry as ``first_seen`` 0.
        """
        if legacy_dns:
            records = [
                {key: value for key, value in r.items() if not (key in EVENT_TIME_FIELDS and exact_epoch(value) == 0)}
                for r in records
                if isinstance(r, dict)
            ]
        times = [t for t in (self._get_event_timestamp(r) for r in records if isinstance(r, dict)) if t is not None]
        return min(times) if times else None

    def generate_narrative(
        self,
        features: dict | None = None,
        dns_analysis: dict | None = None,
        tls_analysis: dict | None = None,
        yara_results: dict | None = None,
        beacon_results: list | None = None,
        attack_mapping: AttackMapping | None = None,
        language: str = "English",
        llm_config: dict | None = None,
        findings: Iterable[Finding | dict] | None = None,
    ) -> str:
        """
        Generate attack narrative using LLM.

        Args:
            features: Analysis features
            dns_analysis: DNS analysis results
            tls_analysis: TLS analysis results
            yara_results: YARA scan results
            beacon_results: Beacon candidates
            attack_mapping: ATT&CK mapping
            language: Output language
            llm_config: LLM configuration (base_url, api_key, model)
            findings: Detector findings whose severities timeline events carry

        Returns:
            Generated narrative text
        """
        # Create timeline
        timeline = self.create_timeline(
            features=features,
            dns_analysis=dns_analysis,
            yara_results=yara_results,
            beacon_results=beacon_results,
            tls_analysis=tls_analysis,
            findings=findings,
        )

        # If no LLM function provided, return basic narrative
        if not self.llm_generate or not llm_config:
            return self._generate_basic_narrative(timeline, attack_mapping, features)

        # Build prompt with limits
        timeline_text = "\n".join(str(e) for e in timeline[:MAX_TIMELINE_EVENTS])

        techniques_text = ""
        if attack_mapping:
            techniques_text = "\n".join(
                f"- {t.technique_id} ({t.technique_name}): {', '.join(t.evidence[:2])}"
                for t in attack_mapping.techniques[:MAX_TECHNIQUES_IN_PROMPT]
            )

        # Extract IOCs with limits
        artifacts = (features or {}).get("artifacts", {})
        iocs = []
        iocs.extend(artifacts.get("ips", [])[: MAX_IOCS_IN_PROMPT // 2])
        iocs.extend(artifacts.get("domains", [])[: MAX_IOCS_IN_PROMPT // 2])
        iocs_text = ", ".join(iocs) if iocs else "No critical IOCs identified"

        # Build context
        prompt = NARRATIVE_PROMPT.format(
            timeline_events=timeline_text or "No significant events detected",
            techniques=techniques_text or "No ATT&CK techniques mapped",
            iocs=iocs_text,
            flow_count=len((features or {}).get("flows", [])),
            beacon_count=len(beacon_results or []),
            yara_matches=(yara_results or {}).get("matched", 0),
            dns_alerts=_count_dns_alerts(dns_analysis),
            language=language,
        )

        try:
            # Call LLM
            context = {"prompt": prompt}
            narrative = self.llm_generate(
                llm_config.get("base_url", ""),
                llm_config.get("api_key", ""),
                llm_config.get("model", ""),
                context,
                language,
            )
            return narrative
        except Exception as e:
            logger.error("Error generating narrative: %s", e)
            return self._generate_basic_narrative(timeline, attack_mapping, features)

    def _generate_basic_narrative(
        self,
        timeline: list[TimelineEvent],
        attack_mapping: AttackMapping | None,
        features: dict | None,
    ) -> str:
        """Generate basic narrative without LLM."""
        lines = ["## Attack Summary\n"]

        if not timeline:
            lines.append("No significant security events were detected in this capture.\n")
            return "\n".join(lines)

        # Group by severity
        critical = [e for e in timeline if e.severity == "critical"]
        high = [e for e in timeline if e.severity == "high"]
        medium = [e for e in timeline if e.severity == "medium"]

        if critical:
            lines.append("### Critical Findings\n")
            lines.extend(f"- **{event.event_type}**: {event.description}" for event in critical[:3])
            lines.append("")

        if high:
            lines.append("### High Priority Findings\n")
            lines.extend(f"- **{event.event_type}**: {event.description}" for event in high[:3])
            lines.append("")

        if medium:
            lines.append("### Notable Observations\n")
            lines.extend(f"- {event.event_type}: {event.description}" for event in medium[:3])
            lines.append("")

        # Add ATT&CK summary
        if attack_mapping and attack_mapping.techniques:
            lines.append("### MITRE ATT&CK Coverage\n")
            lines.append(f"**Kill Chain Phase**: {attack_mapping.kill_chain_phase}")
            lines.append(f"**Overall Severity**: {attack_mapping.overall_severity.upper()}\n")

            tactics = attack_mapping.tactics_summary
            if tactics:
                lines.append("**Tactics Detected**:")
                for tactic, count in sorted(tactics.items(), key=lambda x: -x[1]):
                    lines.append(f"- {tactic}: {count} technique(s)")
            lines.append("")

        # Recommendations
        lines.append("### Recommended Actions\n")
        if critical or (attack_mapping and attack_mapping.overall_severity == "critical"):
            lines.append("1. **Immediate**: Isolate affected hosts")
            lines.append("2. **Block**: Add IOCs to firewall/proxy blocklist")
            lines.append("3. **Investigate**: Conduct full forensic analysis")
        elif high:
            lines.append("1. **Monitor**: Enable enhanced logging for affected hosts")
            lines.append("2. **Block**: Consider blocking suspicious IPs/domains")
            lines.append("3. **Review**: Analyze related network activity")
        else:
            lines.append("1. **Continue Monitoring**: No immediate action required")
            lines.append("2. **Document**: Record findings for future reference")

        return "\n".join(lines)
