"""Strict JSON response shapes for the local React workbench API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, RootModel, field_validator, model_validator

from app.contracts.llm import CitedReport


class UiModel(BaseModel):
    """Reject accidental fields at every documented object boundary."""

    model_config = ConfigDict(extra="forbid")


# Public configuration is an explicit allowlist. Future ConfigManager fields, in
# particular new credentials, must be reviewed before they can reach the UI.
PUBLIC_CONFIG_KEYS = frozenset(
    {
        "cfg_egress_policy",
        "cfg_llm_endpoint",
        "cfg_llm_model",
        "cfg_llm_language",
        "cfg_llm_provider",
        "cfg_llm_context_window",
        "cfg_llm_unlimited_context",
        "cfg_openai_model",
        "cfg_openai_base_url",
        "cfg_anthropic_model",
        "cfg_openai_auth_mode",
        "cfg_anthropic_auth_mode",
        "cfg_openai_subscription_model",
        "cfg_anthropic_subscription_model",
        "cfg_pyshark_limit",
        "cfg_osint_top_ips",
        "cfg_osint_cache_enabled",
        "cfg_detection_profile",
        "cfg_yara_rules_dir",
        "cfg_home_lat",
        "cfg_home_lon",
        "cfg_home_continent",
        "cfg_home_country",
        "cfg_home_city",
    }
)
PROVIDER_FLAG_KEYS = frozenset(
    {
        "cfg_vt_key",
        "cfg_greynoise_key",
        "cfg_shodan_key",
        "cfg_abuseipdb_key",
        "cfg_otx_key",
        "cfg_openai_key",
        "cfg_openai_cloud_key",
        "cfg_anthropic_key",
    }
)


class UiNote(UiModel):
    id: int | None
    content: str
    created_at: str | None
    updated_at: str | None


class UiAnalysisListRow(UiModel):
    id: str
    name: str
    packet_count: int
    flow_count: int
    ioc_count: int
    analyzed_at: str


class UiCaseSummary(UiModel):
    id: str
    title: str
    description: str
    status: str
    severity: str
    tags: list[str]
    created_at: str
    updated_at: str
    analysis_count: int
    ioc_count: int
    note_count: int
    analyses: list[UiAnalysisListRow]
    notes: list[UiNote]


class UiTool(UiModel):
    name: str
    ready: bool | None


class UiSystem(UiModel):
    healthy: bool
    tools: list[UiTool]
    preserve_saved_data: bool


class UiHome(UiModel):
    lat: float
    lon: float
    city: str
    country: str
    continent: str


class UiCaptureSummary(UiModel):
    packet_count: int
    flow_count: int
    endpoint_count: int
    parsed_traffic_bytes: int
    parsed_packet_count: int
    capture_file_bytes: int | None
    first_seen: float | None
    last_seen: float | None
    duration_seconds: float | None
    byte_coverage: Literal["complete", "partial", "unknown"]


class UiReplayEvent(UiModel):
    timestamp: float
    offset_seconds: float
    flow_id: str
    src: str
    dst: str
    sport: int | str | None
    dport: int | str | None
    protocol: str
    sampled_length: int | None
    src_scope: str
    dst_scope: str


class UiTrafficReplay(UiModel):
    events: list[UiReplayEvent]
    sampled_event_count: int
    returned_event_count: int
    max_events: int
    truncated: bool
    sampled_flow_count: int
    total_flow_count: int
    represented_packet_count: int
    total_packet_count: int
    first_seen: float | None
    last_seen: float | None
    coverage: Literal["complete", "sampled", "unavailable"]


class UiTimelineEvent(UiModel):
    timestamp: str
    time_observed: bool
    event_type: str
    description: str
    severity: str
    source_ip: str
    dest_ip: str
    iocs: list[str]


class UiTimelineChartRow(UiTimelineEvent):
    """Saved timeline event plus the chart's derived numeric axes."""

    severity: int
    severity_label: str
    time: float
    size: int


class UiProtocolRow(UiModel):
    name: str
    value: int
    color: str


class UiTrafficRow(UiModel):
    time: str
    flows: int
    ts: str


class UiTopTalkerRow(UiModel):
    name: str
    bytes: int


class UiNameValueRow(UiModel):
    name: str
    value: int


class UiHistogramRow(UiModel):
    bucket: str
    count: int


class UiSankeyNode(UiModel):
    name: str
    layer: str


class UiSankeyLink(UiModel):
    source: int
    target: int
    value: int


class UiSankey(UiModel):
    nodes: list[UiSankeyNode]
    links: list[UiSankeyLink]


class UiNetworkNode(UiModel):
    x: float
    y: float
    size: int
    name: str
    private: bool


class UiTrafficSlice(UiModel):
    protocol: str
    time: str
    packets: int
    bytes: int
    ts: str


class UiMapFlowRow(UiModel):
    ip: str
    city: str
    country: str
    continent: str
    coordinates: tuple[float, float]
    packets: int
    byte_count: int
    bytes: str
    protocols: list[str]
    traffic_slices: list[UiTrafficSlice]
    status: str
    color: str
    assessed: bool
    assessment: str


class UiEvidenceSummaryRow(UiModel):
    value: str
    hostname: str | None
    type: str
    context: str
    status: str
    source: str


class UiRawFlowRow(UiModel):
    first_seen: str
    source: str
    destination: str
    protocol: str
    packets: int
    bytes: int


class UiOsintRow(UiModel):
    value: str
    hostname: str | None
    kind: str
    verdict: str
    organization: str
    score: float | None
    score_source: str | None
    providers: dict[str, str]


class UiProtocolDistributionRow(UiModel):
    name: str
    bytes: int
    packets: int
    flow_count: int
    percent: float


class UiEndpointRankingRow(UiModel):
    ip: str
    bytes: int
    packets: int
    flow_count: int
    sent_bytes: int
    received_bytes: int


UiStageSkipReason = Literal[
    "disabled",
    "offline",
    "egress_policy",
    "not_configured",
    "settings_unavailable",
    "failed",
    "deadline",
    "nothing_to_scan",
]


class UiJob(UiModel):
    id: str
    case_id: str
    name: str
    status: Literal["queued", "running", "done", "failed", "cancelled"]
    stage: str | None
    progress: int = Field(ge=0, le=100)
    # Progress steps, not stages that ran: a finished job counts skipped stages too.
    completed_stages: int
    total_stages: int
    stage_progress: int
    stage_message: str | None
    submitted_at: str
    started_at: str | None
    finished_at: str | None
    error: str | None
    # Both stage fields are optional on the wire, so a job object without them still validates.
    stages: list[str] | None = Field(
        default=None,
        description=(
            "Stage keys the run recorded. A `<key>_skipped` entry means the stage did not run. "
            "A finished job has its result's list, the same as the dashboard's `stages`. "
            "A running, failed or cancelled job has the outcomes its current attempt recorded. "
            "OSINT and the AI report write each outcome with that stage's completion. "
            "YARA does so when the worker runs the scan in-process, and when it publishes a deadline skip. "
            "The seven pipeline stages get theirs together when the pipeline returns, in either execution "
            "mode; under container execution YARA's outcome is written with them. The scan's completion is "
            "relayed without an outcome there, so while those stages run, and if the job fails before that "
            "write, a poll can see them counted complete with no outcome recorded yet. Claiming or "
            "reclaiming the job empties the record, so an "
            "expired attempt's outcomes never carry over. Null until the attempt records an outcome, "
            "while queued, or when nothing readable records them."
        ),
    )
    skip_reasons: dict[str, UiStageSkipReason] = Field(
        default_factory=dict,
        description=(
            "Why a stage did not run, or will not run, by stage key: only where the run settings, "
            "the attempt's own record or the finished run's record prove it."
        ),
    )


class UiJobsResponse(UiModel):
    jobs: list[UiJob]


class UiSettingsResponse(UiModel):
    configured_providers: dict[str, bool]
    cfg_egress_policy: str
    cfg_llm_endpoint: str
    cfg_llm_model: str
    cfg_llm_language: str
    cfg_llm_provider: str
    cfg_llm_context_window: int
    cfg_llm_unlimited_context: bool
    cfg_openai_model: str
    cfg_openai_base_url: str
    cfg_anthropic_model: str
    cfg_openai_auth_mode: str
    cfg_anthropic_auth_mode: str
    cfg_openai_subscription_model: str
    cfg_anthropic_subscription_model: str
    cfg_pyshark_limit: int
    cfg_osint_top_ips: int
    cfg_osint_cache_enabled: bool
    cfg_detection_profile: str
    cfg_yara_rules_dir: str
    cfg_home_lat: float | None = None
    cfg_home_lon: float | None = None
    cfg_home_continent: str | None = None
    cfg_home_country: str | None = None
    cfg_home_city: str | None = None
    egress_policy_upgrade_notice: bool = False

    @field_validator("configured_providers")
    @classmethod
    def _provider_flags_only(cls, value: dict[str, bool]) -> dict[str, bool]:
        if set(value) != PROVIDER_FLAG_KEYS:
            raise ValueError("configured provider flags must match known secret keys")
        return value


class UiRdnsReceipt(UiModel):
    lookups: int = 0
    skipped: int = 0
    cache_hits: int = 0
    timeouts: int = 0


class UiLlmReceipt(UiModel):
    provider: str | None
    endpoint_class: str | None
    attempted: bool
    blocked: bool


class UiEgressReceipt(UiModel):
    policy: Literal["offline", "intel-only", "full"]
    capture_execution: Literal["container", "in-process"] | None = None
    isolation: Literal["none"] | None = None
    rdns: UiRdnsReceipt | None = None
    osint_requests: dict[str, int] = Field(default_factory=dict)
    llm: UiLlmReceipt | None = None


class UiUploadLimits(UiModel):
    maxFiles: int
    maxFileBytes: int
    maxTotalBytes: int


class UiHeatmapWindow(UiModel):
    """The time the heatmap buckets cover: the sampled packets, which can stop before the capture ends."""

    start_offset_seconds: float
    span_seconds: float


class UiDashboard(UiModel):
    finding_counts: dict[str, int] | None
    risk: str
    packets: int
    flows: int
    alerts: int
    beacons: int
    yara_issues: int
    cert_issues: int
    protocols: list[UiProtocolRow]
    traffic: list[UiTrafficRow]
    top_talkers: list[UiTopTalkerRow]
    top_ips: list[UiNameValueRow]
    top_domains: list[UiNameValueRow]
    map_flows: list[UiMapFlowRow]
    evidence: list[UiEvidenceSummaryRow]
    evidence_total: int
    packet_sizes: list[UiHistogramRow]
    inter_arrivals: list[UiHistogramRow]
    heatmap: list[int]
    heatmap_window: UiHeatmapWindow | None
    sankey: UiSankey
    network: list[UiNetworkNode]
    attack_timeline: list[UiTimelineChartRow]
    report: str
    llm_report: CitedReport | None
    egress: UiEgressReceipt | None
    report_egress: UiEgressReceipt | None
    stages: list[str]
    warnings: list[str]
    raw_flows: list[UiRawFlowRow]
    attack_mapping: dict[str, JsonValue]
    osint_rows: list[UiOsintRow]
    dns_analysis: dict[str, JsonValue]
    tls_analysis: dict[str, JsonValue]
    yara_results: dict[str, JsonValue]
    capture_summary: UiCaptureSummary
    protocol_distribution: list[UiProtocolDistributionRow]
    endpoint_ranking: list[UiEndpointRankingRow]
    traffic_replay: UiTrafficReplay
    home: UiHome


class UiBootstrapResponse(UiModel):
    version: str
    capture_count: int
    analysis_complete: bool
    active_case_id: str | None
    active_capture_name: str | None
    active_case_title: str | None
    active_analysis_id: str | None
    dashboard: UiDashboard
    cases: list[UiCaseSummary]
    jobs: list[UiJob]
    config: UiSettingsResponse
    system: UiSystem
    upload_limits: UiUploadLimits


class UiIOC(UiModel):
    id: int | None
    ioc_type: str
    value: str
    context: str
    severity: str


class UiEvidenceRef(UiModel):
    source: str
    uid: str | None
    frames: list[int]
    t0: float | None
    t1: float | None
    src: str | None
    dst: str | None


class UiFinding(UiModel):
    schema_version: int
    id: str
    detector: str
    detector_version: str
    category: str
    severity: str
    confidence: float
    title: str
    summary: str
    entities: dict[str, list[str]]
    evidence_refs: list[UiEvidenceRef]
    evidence_sampled: bool = False
    mitre_techniques: list[str]
    suppressed: bool
    suppression_reason: str | None


class UiFindingsResponse(UiModel):
    analysis_id: str
    findings: list[UiFinding]
    detector_versions: dict[str, str]
    detection_profile_hash: str | None


class FindingProcessSupport(UiModel):
    finding_id: str
    frames: list[int]
    shared_frames: list[int]
    sampled: bool


class FindingProcessIdentity(UiModel):
    name: str | None
    pid: int
    start_time: str
    section: int
    interface: int


class FindingProcessLink(FindingProcessIdentity):
    left: FindingProcessSupport
    right: FindingProcessSupport


class FindingProcessInstance(FindingProcessIdentity):
    instance_key: str
    findings: list[FindingProcessSupport]


class ProcessEndpoint(UiModel):
    ip: str
    flow_count: int
    candidate_count: int
    packets: int
    byte_count: int
    protocols: list[str]


class UiProcessDestinations(UiModel):
    snapshot_id: str
    endpoints: list[ProcessEndpoint]
    mapped: list[UiMapFlowRow]
    partial: bool


class FindingProcessLinks(UiModel):
    snapshot_id: str | None = None
    links: list[FindingProcessLink]
    instances: list[FindingProcessInstance] = Field(default_factory=list)
    instances_limited: bool = False
    limited: bool
    legacy_observations: bool


class UiWorkbenchFindingsResponse(UiFindingsResponse):
    process_correlations: FindingProcessLinks | None = None


class UiSuppressionCreated(UiModel):
    id: int
    scope: str
    actor: str
    reason: str
    created_at: str
    expires_at: str | None


class UiAnalysisDetail(UiModel):
    id: str
    case_id: str
    pcap_path: str
    pcap_hash: str
    packet_count: int
    analyzed_at: str | None
    features: dict[str, JsonValue]
    osint: dict[str, JsonValue]
    report: str
    yara_results: dict[str, JsonValue] | None
    dns_analysis: dict[str, JsonValue] | None
    tls_analysis: dict[str, JsonValue] | None
    attack_mapping: dict[str, JsonValue] | None
    capture_metrics: dict[str, JsonValue] | None
    correlations: list[dict[str, JsonValue]] | None
    attack_timeline: list[UiTimelineEvent] | None
    session_artifacts: dict[str, JsonValue] | None
    findings: list[UiFinding]
    detector_versions: dict[str, str]
    detection_profile_hash: str | None
    iocs: list[UiIOC]
    report_updated_at: str | None


class UiCaseDetail(UiModel):
    id: str
    title: str
    description: str
    status: str
    severity: str
    created_at: str | None
    updated_at: str | None
    closed_at: str | None
    tags: list[str]
    analyses: list[UiAnalysisDetail]
    notes: list[UiNote]


class UiSubmittedJob(UiModel):
    job_id: str
    name: str


class UiSubmitResponse(UiModel):
    case_id: str
    jobs: list[UiSubmittedJob]


class UiIdResponse(UiModel):
    id: str


class UiNoteCreated(UiModel):
    id: int
    content: str


class UiItemsResponse(UiModel):
    items: list[str]


class UiGeoLocation(UiModel):
    latitude: float
    longitude: float


class UiWhoisResponse(UiModel):
    target: str
    kind: Literal["IP", "Domain"]
    record: dict[str, JsonValue]


class UiModelsResponse(UiModel):
    models: list[str]
    message: str


class UiSubscriptionStatus(UiModel):
    provider: str
    cli: str
    cli_label: str
    installed: bool
    logged_in: bool
    subscription: bool
    version: str | None
    transport: Literal["bridge", "local"]
    ready: bool
    message: str
    models: list[str]


class UiAgentGrant(UiModel):
    id: str
    name: str
    expires_at: str
    revoked: int
    rpm: int
    daily_requests: int
    daily_submissions: int
    permissions: list[str]
    case_ids: list[str]


class UiAgentGrantsResponse(UiModel):
    items: list[UiAgentGrant]


class UiAgentCreated(UiModel):
    id: str
    key: str
    name: str
    permissions: list[str]
    case_ids: list[str]
    expires_at: str


class ProcessCoverage(UiModel):
    reader: Literal["available", "darwin_only", "unsupported", "unannotated_format"]
    partial: bool
    examined: int
    marked: int
    identified_frames: int
    multiple_frames: int


class EvidenceCoverage(UiModel):
    process_info: ProcessCoverage | None = None
    saved_evidence: str
    packet_parse: str
    packet_count: int
    flow_count: int
    sampled_packets: bool
    pipeline_stages: list[str]
    parser_limit: int | None
    provenance: str


class EvidenceRecord(UiModel):
    schema_version: Literal[1] = 1
    id: str
    analysis_id: str
    snapshot_id: str
    source_artifact_sha256: str | None
    investigate_url: str
    type: str
    value: str
    context: JsonValue
    severity: str


class FlowLineage(UiModel):
    """Packet lineage that is available on newer saved flows.

    ``frames`` is a sample when ``frames_sampled`` is true. ``frames_cap`` is the
    maximum stored sample. ``transport`` is the L4 protocol; ``FlowRecord.proto``
    stays the highest layer.
    """

    schema_version: Literal[1] = 1
    transport: Literal["tcp", "udp"] | None = None
    uid: str | None = None
    frames: list[int] = Field(default_factory=list)
    frame_min: int | None = None
    frame_max: int | None = None
    frames_sampled: bool = False
    frames_cap: int | None = None

    @field_validator("frames", mode="before")
    @classmethod
    def _frames(cls, value: list[int]) -> list[int]:
        if not isinstance(value, list) or any(type(frame) is not int or not 1 <= frame <= 2**32 - 1 for frame in value):
            raise ValueError("invalid frame list")
        return value


class FlowProcess(UiModel):
    role: Literal["native", "darwin", "darwin_effective"]
    pid: int | None
    name: str | None
    start_time: str | None
    section: int | None
    interface: int | None
    count: int
    frames: list[int]
    single_frames: list[int] | None = None


class DestinationFinding(UiModel):
    id: str
    title: str
    basis: Literal["direct", "shared", "observed", "related"]


class UiFrameCandidate(UiModel):
    identity: Literal["resolved", "incomplete", "conflict"]
    instance_key: str | None
    findings: list[DestinationFinding] | None
    findings_limited: bool
    endpoints: list[ProcessEndpoint]
    endpoint_count: int
    partial: bool


class DestinationProcess(UiModel):
    key: str
    role: Literal["native", "darwin", "darwin_effective"]
    section: int | None
    interface: int | None
    pid: int | None
    name: str | None
    start_time: str | None
    flow_count: int
    findings: list[DestinationFinding]


class UiDestinationProcesses(UiModel):
    snapshot_id: str
    processes: list[DestinationProcess]
    partial: bool
    findings_limited: bool


class FlowRecord(UiModel):
    # Present only on a locally process-filtered page. Indices refer to this flow's processes array.
    matching_process_indices: list[int] | None = None
    processes: list[FlowProcess] = Field(default_factory=list)
    processes_truncated: bool = False
    schema_version: Literal[1] = 1
    id: str
    analysis_id: str
    snapshot_id: str
    source_artifact_sha256: str | None
    investigate_url: str
    src: str | None
    dst: str | None
    sport: int | str | None
    dport: int | str | None
    proto: str | None
    count: int | None
    bytes: int | None
    first_ts: float | None
    last_ts: float | None
    lineage: FlowLineage | None = None


class UiEvidencePage(UiModel):
    schema_version: Literal["1"]
    analysis_id: str
    snapshot_id: str
    items: list[EvidenceRecord | FlowRecord]
    returned_count: int
    total_matching: int
    next_cursor: str | None
    coverage: EvidenceCoverage
    warnings: list[str]
    untrusted_data: Literal[True]

    @model_validator(mode="after")
    def _count_matches_items(self) -> UiEvidencePage:
        if self.returned_count != len(self.items):
            raise ValueError("returned_count does not match evidence page items")
        return self

    @classmethod
    def validate_kind(cls, payload: dict, kind: str) -> UiEvidencePage:
        """Keep a flow query from returning evidence rows, or the reverse."""
        page = cls.model_validate(payload)
        expected = EvidenceRecord if kind == "evidence" else FlowRecord
        if any(not isinstance(item, expected) for item in page.items):
            raise ValueError("evidence page items do not match requested kind")
        return page


class UiEvidenceDetail(RootModel[EvidenceRecord | FlowRecord]):
    """The detail route returns one of the same shape-checked page records."""


class UiSettingsSaved(UiModel):
    saved: Literal[True]
    cleared_keys: list[str] | None = None
    notice: str | None = None


class UiFieldError(UiModel):
    field: str
    message: str


class UiSettingsError(UiModel):
    detail: str
    errors: list[UiFieldError]
