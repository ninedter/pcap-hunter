"""Data models for Case Management."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum

from app.contracts.blobs import UnsupportedBlobVersion, decode_blob
from app.contracts.findings import Finding


# Preserve str() and formatting of these enum members.
class JobStatus(str, Enum):  # noqa: UP042
    """Job lifecycle states."""

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @classmethod
    def from_str(cls, value: str) -> JobStatus:
        try:
            return cls(value.lower())
        except ValueError:
            return cls.QUEUED


# Preserve str() and formatting of these enum members.
class JobKind(str, Enum):  # noqa: UP042
    """Persisted job execution category; unknown legacy options cannot dispatch."""

    ANALYSIS = "analysis"
    SUPPORTING_EXPORT = "supporting_export"
    LLM_REPORT = "llm_report"
    AGENT_ANALYSIS = "agent_analysis"
    UNKNOWN = "unknown"

    @classmethod
    def from_str(cls, value: str) -> JobKind:
        try:
            return cls(value.lower())
        except (AttributeError, ValueError):
            return cls.UNKNOWN


# Preserve str() and formatting of these enum members.
class CaseStatus(str, Enum):  # noqa: UP042
    """Case status enumeration."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"

    @classmethod
    def from_str(cls, value: str) -> CaseStatus:
        """Convert string to CaseStatus."""
        try:
            return cls(value.lower())
        except ValueError:
            return cls.OPEN


# Preserve str() and formatting of these enum members.
class Severity(str, Enum):  # noqa: UP042
    """Severity level enumeration."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_str(cls, value: str) -> Severity:
        """Convert string to Severity."""
        try:
            return cls(value.lower())
        except ValueError:
            return cls.MEDIUM


# Preserve str() and formatting of these enum members.
class IOCType(str, Enum):  # noqa: UP042
    """IOC type enumeration."""

    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    JA3 = "ja3"
    URL = "url"

    @classmethod
    def from_str(cls, value: str) -> IOCType:
        """Convert string to IOCType."""
        try:
            return cls(value.lower())
        except ValueError:
            return cls.IP


@dataclass
class IOC:
    """Indicator of Compromise."""

    id: int | None = None
    ioc_type: IOCType = IOCType.IP
    value: str = ""
    context: str = ""
    severity: Severity = Severity.MEDIUM

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ioc_type": self.ioc_type.value,
            "value": self.value,
            "context": self.context,
            "severity": self.severity.value,
        }

    @classmethod
    def from_dict(cls, data: dict) -> IOC:
        return cls(
            id=data.get("id"),
            ioc_type=IOCType.from_str(data.get("ioc_type", "ip")),
            value=data.get("value", ""),
            context=data.get("context", ""),
            severity=Severity.from_str(data.get("severity", "medium")),
        )


@dataclass
class Note:
    """Case or analysis note."""

    id: int | None = None
    content: str = ""
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "content": self.content,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Note:
        created_at = data.get("created_at")
        updated_at = data.get("updated_at")

        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at)
        if isinstance(updated_at, str):
            updated_at = datetime.fromisoformat(updated_at)

        return cls(
            id=data.get("id"),
            content=data.get("content", ""),
            created_at=created_at or datetime.now(),
            updated_at=updated_at,
        )


@dataclass(frozen=True)
class StoredTimeline:
    """An analysis row's attack timeline as stored, beside the view a load gave its readers.

    ``Analysis.attack_timeline`` on a loaded analysis is a read-only projection (events
    take their findings' severities). Saving that analysis unchanged writes ``blob``
    back byte for byte, so a load-modify-save never turns the projection into evidence.
    """

    blob: bytes | str | None  # the stored ``attack_timeline_json`` column, as read
    shown: list | None  # a copy of the projection the load put on ``attack_timeline``


@dataclass
class Analysis:
    """PCAP analysis linked to a case."""

    id: str = ""
    case_id: str = ""
    pcap_path: str = ""
    pcap_hash: str = ""
    packet_count: int = 0
    analyzed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    features: dict = field(default_factory=dict)
    osint: dict = field(default_factory=dict)
    report: str = ""
    yara_results: dict | None = None
    dns_analysis: dict | None = None
    tls_analysis: dict | None = None
    attack_mapping: dict | None = None
    capture_metrics: dict | None = None
    correlations: list[dict] | None = None
    attack_timeline: list[dict] | None = None
    # UI-only evidence that is expensive to regenerate (bounded Zeek tables,
    # carved-file metadata, beacon rows, stage warnings, and run log paths).
    # Keeping it separate from ``features`` avoids leaking persistence details
    # into the analysis/scoring contracts.
    session_artifacts: dict | None = None
    findings: list[Finding] = field(default_factory=list)
    detector_versions: dict[str, str] = field(default_factory=dict)
    detection_profile_hash: str | None = None
    iocs: list[IOC] = field(default_factory=list)
    # Set by the repository whenever the stored narrative text changes, so
    # derived artifacts (the cached PDF) can tell a rewritten report from a
    # re-save that left ``analyzed_at`` untouched. ``None`` on legacy rows.
    report_updated_at: datetime | None = None
    bootstrap_charts: dict | None = field(default=None, compare=False, repr=False)
    # Set by the repository on load; None for an analysis that was never saved.
    stored_attack_timeline: StoredTimeline | None = field(default=None, compare=False, repr=False)

    @property
    def sort_timestamp(self) -> float:
        """Compare legacy naive UTC timestamps with new explicit UTC receipts."""
        if self.analyzed_at is None:
            return float("-inf")
        value = self.analyzed_at
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "pcap_path": self.pcap_path,
            "pcap_hash": self.pcap_hash,
            "packet_count": self.packet_count,
            "analyzed_at": self.analyzed_at.isoformat() if self.analyzed_at else None,
            "features": self.features,
            "osint": self.osint,
            "report": self.report,
            "yara_results": self.yara_results,
            "dns_analysis": self.dns_analysis,
            "tls_analysis": self.tls_analysis,
            "attack_mapping": self.attack_mapping,
            "capture_metrics": self.capture_metrics,
            "correlations": self.correlations,
            "attack_timeline": self.attack_timeline,
            "session_artifacts": self.session_artifacts,
            "findings": [finding.to_dict() for finding in self.findings],
            "detector_versions": self.detector_versions,
            "detection_profile_hash": self.detection_profile_hash,
            "iocs": [ioc.to_dict() for ioc in self.iocs],
            "report_updated_at": self.report_updated_at.isoformat() if self.report_updated_at else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Analysis:
        analyzed_at = data.get("analyzed_at")
        if isinstance(analyzed_at, str):
            analyzed_at = datetime.fromisoformat(analyzed_at)

        iocs = [IOC.from_dict(i) for i in data.get("iocs", [])]
        report_updated_at = data.get("report_updated_at")
        if isinstance(report_updated_at, str):
            report_updated_at = datetime.fromisoformat(report_updated_at)

        return cls(
            id=data.get("id", ""),
            case_id=data.get("case_id", ""),
            pcap_path=data.get("pcap_path", ""),
            pcap_hash=data.get("pcap_hash", ""),
            packet_count=data.get("packet_count", 0),
            analyzed_at=analyzed_at or datetime.now(UTC),
            features=data.get("features", {}),
            osint=data.get("osint", {}),
            report=data.get("report", ""),
            yara_results=data.get("yara_results"),
            dns_analysis=data.get("dns_analysis"),
            tls_analysis=data.get("tls_analysis"),
            attack_mapping=data.get("attack_mapping"),
            capture_metrics=data.get("capture_metrics"),
            correlations=data.get("correlations"),
            attack_timeline=data.get("attack_timeline"),
            session_artifacts=data.get("session_artifacts"),
            findings=[Finding.from_dict(item) for item in data.get("findings", [])],
            detector_versions=data.get("detector_versions", {}),
            detection_profile_hash=data.get("detection_profile_hash"),
            iocs=iocs,
            report_updated_at=report_updated_at,
        )


@dataclass
class AnalysisSummary:
    """Listing-level view of an analysis that never loads its evidence blobs."""

    id: str = ""
    case_id: str = ""
    pcap_path: str = ""
    packet_count: int = 0
    analyzed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    flow_count: int = 0
    ioc_count: int = 0

    @property
    def sort_timestamp(self) -> float:
        """Same ordering rule as ``Analysis.sort_timestamp``."""
        value = self.analyzed_at
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()


@dataclass
class Case:
    """Investigation case containing analyses."""

    id: str = ""
    title: str = ""
    description: str = ""
    status: CaseStatus = CaseStatus.OPEN
    severity: Severity = Severity.MEDIUM
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    closed_at: datetime | None = None
    tags: list[str] = field(default_factory=list)
    analyses: list[Analysis] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    _analysis_count: int | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "status": self.status.value,
            "severity": self.severity.value,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
            "tags": self.tags,
            "analyses": [a.to_dict() for a in self.analyses],
            "notes": [n.to_dict() for n in self.notes],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Case:
        created_at = data.get("created_at")
        updated_at = data.get("updated_at")
        closed_at = data.get("closed_at")

        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at)
        if isinstance(updated_at, str):
            updated_at = datetime.fromisoformat(updated_at)
        if isinstance(closed_at, str):
            closed_at = datetime.fromisoformat(closed_at)

        analyses = [Analysis.from_dict(a) for a in data.get("analyses", [])]
        notes = [Note.from_dict(n) for n in data.get("notes", [])]

        return cls(
            id=data.get("id", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            status=CaseStatus.from_str(data.get("status", "open")),
            severity=Severity.from_str(data.get("severity", "medium")),
            created_at=created_at or datetime.now(),
            updated_at=updated_at or datetime.now(),
            closed_at=closed_at,
            tags=data.get("tags", []),
            analyses=analyses,
            notes=notes,
        )

    @property
    def analysis_count(self) -> int:
        """Get number of analyses."""
        return self._analysis_count if self._analysis_count is not None else len(self.analyses)

    @property
    def ioc_count(self) -> int:
        """Get total IOC count across all analyses."""
        return sum(len(a.iocs) for a in self.analyses)

    def add_analysis(self, analysis: Analysis) -> None:
        """Add analysis to case."""
        analysis.case_id = self.id
        self.analyses.append(analysis)
        self._analysis_count = None
        self.updated_at = datetime.now()

    def add_note(self, content: str) -> Note:
        """Add note to case."""
        note = Note(content=content)
        self.notes.append(note)
        self.updated_at = datetime.now()
        return note

    def close(self) -> None:
        """Close the case."""
        self.status = CaseStatus.CLOSED
        self.closed_at = datetime.now()
        self.updated_at = datetime.now()

    def reopen(self) -> None:
        """Reopen the case."""
        self.status = CaseStatus.OPEN
        self.closed_at = None
        self.updated_at = datetime.now()


@dataclass
class Job:
    """Async pipeline execution job."""

    id: str = ""
    case_id: str = ""
    pcap_path: str = ""
    options_json: str | None = None
    kind: JobKind = JobKind.ANALYSIS
    status: JobStatus = JobStatus.QUEUED
    progress_stage: str | None = None
    progress_done: int = 0
    progress_total: int = 10
    progress_percent: int = 0
    progress_message: str | None = None
    submitted_at: datetime = field(default_factory=datetime.now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    heartbeat_at: datetime | None = None
    error_code: str | None = None
    error_detail: str | None = None
    result_json: str | None = None
    # Identity of the process that dispatched/runs the job (role@host:pid:boot).
    # Internal recovery bookkeeping; deliberately not part of ``to_dict``.
    owner_token: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "pcap_path": self.pcap_path,
            "options_json": self.options_json,
            "kind": self.kind.value,
            "status": self.status.value,
            "progress_stage": self.progress_stage,
            "progress_done": self.progress_done,
            "progress_total": self.progress_total,
            "progress_percent": self.progress_percent,
            "progress_message": self.progress_message,
            "submitted_at": self.submitted_at.isoformat() if self.submitted_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "heartbeat_at": self.heartbeat_at.isoformat() if self.heartbeat_at else None,
            "error_code": self.error_code,
            "error_detail": self.error_detail,
        }

    @classmethod
    def from_dict(cls, data: dict, *, decode_result: bool = False) -> Job:
        options_json = data.get("options_json")
        invalid_options = False
        if options_json:
            try:
                options_json = json.dumps(decode_blob("job_options", options_json), separators=(",", ":"))
            except UnsupportedBlobVersion:
                raise
            except (TypeError, ValueError):
                invalid_options = True  # Keep malformed historical options visible, but never dispatch them.
        result_json = data.get("result_json")
        if result_json and decode_result:
            result = decode_blob("job_result", result_json)
            if "schema_version" in json.loads(result_json):
                result.pop("kind", None)
                result_json = json.dumps(result, separators=(",", ":"))
        submitted_at = data.get("submitted_at")
        started_at = data.get("started_at")
        finished_at = data.get("finished_at")
        heartbeat_at = data.get("heartbeat_at")

        if isinstance(submitted_at, str):
            submitted_at = datetime.fromisoformat(submitted_at)
        if isinstance(started_at, str):
            started_at = datetime.fromisoformat(started_at)
        if isinstance(finished_at, str):
            finished_at = datetime.fromisoformat(finished_at)
        if isinstance(heartbeat_at, str):
            heartbeat_at = datetime.fromisoformat(heartbeat_at)

        return cls(
            id=data.get("id", ""),
            case_id=data.get("case_id", ""),
            pcap_path=data.get("pcap_path", ""),
            options_json=options_json,
            kind=JobKind.UNKNOWN if invalid_options else JobKind.from_str(data.get("kind", "analysis")),
            status=JobStatus.from_str(data.get("status", "queued")),
            progress_stage=data.get("progress_stage"),
            progress_done=data.get("progress_done", 0),
            progress_total=data.get("progress_total", 10),
            progress_percent=data.get("progress_percent", 0),
            progress_message=data.get("progress_message"),
            submitted_at=submitted_at or datetime.now(),
            started_at=started_at,
            finished_at=finished_at,
            heartbeat_at=heartbeat_at,
            error_code=data.get("error_code"),
            error_detail=data.get("error_detail"),
            result_json=result_json,
            owner_token=data.get("owner_token"),
        )
