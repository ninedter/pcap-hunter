// @ts-check
/** @typedef {import("../../src/generated/ui-api").components["schemas"]["UiBootstrapResponse"]} UiBootstrapResponse */
/** @typedef {import("../../src/generated/ui-api").components["schemas"]["UiSettingsResponse"]} UiSettingsResponse */
/** @typedef {import("../../src/generated/ui-api").components["schemas"]["UiDashboard"]} UiDashboard */

const GIGABYTE = 1024 ** 3;

/** @returns {UiSettingsResponse} */
export function emptySettings() {
  return {
    configured_providers: {
      cfg_vt_key: false,
      cfg_greynoise_key: false,
      cfg_shodan_key: false,
      cfg_abuseipdb_key: false,
      cfg_otx_key: false,
      cfg_openai_key: false,
      cfg_openai_cloud_key: false,
      cfg_anthropic_key: false,
    },
    cfg_egress_policy: "offline",
    cfg_llm_endpoint: "http://localhost:1234/v1",
    cfg_llm_model: "local",
    cfg_llm_language: "US English",
    cfg_llm_provider: "lmstudio",
    cfg_llm_context_window: 32000,
    cfg_llm_unlimited_context: false,
    cfg_openai_model: "gpt-4o",
    cfg_openai_base_url: "https://api.openai.com/v1",
    cfg_anthropic_model: "claude-opus-4-8",
    cfg_openai_auth_mode: "api_key",
    cfg_anthropic_auth_mode: "api_key",
    cfg_openai_subscription_model: "",
    cfg_anthropic_subscription_model: "",
    cfg_pyshark_limit: 200000,
    cfg_osint_top_ips: 50,
    cfg_osint_cache_enabled: true,
    cfg_yara_rules_dir: "",
    cfg_home_lat: null,
    cfg_home_lon: null,
    cfg_home_continent: null,
    cfg_home_country: null,
    cfg_home_city: null,
    egress_policy_upgrade_notice: false,
  };
}

/** @returns {UiDashboard} */
export function emptyDashboard() {
  return {
    risk: "N/A",
    packets: 0,
    flows: 0,
    alerts: 0,
    finding_counts: null,
    beacons: 0,
    yara_issues: 0,
    cert_issues: 0,
    protocols: [],
    traffic: [],
    top_talkers: [],
    top_ips: [],
    top_domains: [],
    map_flows: [],
    evidence: [],
    evidence_total: 0,
    packet_sizes: [],
    inter_arrivals: [],
    heatmap: [],
    heatmap_window: null,
    sankey: { nodes: [], links: [] },
    network: [],
    attack_timeline: [],
    report: "",
    egress: null,
    report_egress: null,
    stages: [],
    warnings: [],
    raw_flows: [],
    attack_mapping: {},
    osint_rows: [],
    dns_analysis: {},
    tls_analysis: {},
    yara_results: {},
    capture_summary: {
      packet_count: 0,
      flow_count: 0,
      endpoint_count: 0,
      parsed_traffic_bytes: 0,
      parsed_packet_count: 0,
      capture_file_bytes: 0,
      first_seen: null,
      last_seen: null,
      duration_seconds: 0,
      byte_coverage: "unknown",
    },
    protocol_distribution: [],
    endpoint_ranking: [],
    traffic_replay: {
      events: [],
      sampled_event_count: 0,
      returned_event_count: 0,
      max_events: 0,
      truncated: false,
      sampled_flow_count: 0,
      total_flow_count: 0,
      represented_packet_count: 0,
      total_packet_count: 0,
      first_seen: null,
      last_seen: null,
      coverage: "unavailable",
    },
    home: { lat: 0, lon: 0, city: "Home", country: "", continent: "" },
  };
}

/**
 * @param {Partial<UiBootstrapResponse>} [overrides]
 * @returns {UiBootstrapResponse}
 */
export function buildBootstrap(overrides = {}) {
  const base = {
    version: "3.1.0",
    capture_count: 0,
    analysis_complete: false,
    active_case_id: null,
    active_case_title: null,
    active_capture_name: null,
    active_analysis_id: null,
    dashboard: emptyDashboard(),
    cases: [],
    jobs: [],
    config: emptySettings(),
    system: {
      healthy: true,
      preserve_saved_data: false,
      tools: [
        { name: "tshark", ready: true },
        { name: "zeek", ready: true },
      ],
    },
    upload_limits: {
      maxFiles: 50,
      maxFileBytes: GIGABYTE,
      maxTotalBytes: 5 * GIGABYTE,
    },
  };
  return merge(base, overrides);
}

/**
 * Completed offline analysis whose verdict and skipped-stage copy are fixed.
 *
 * @param {Partial<UiBootstrapResponse>} [overrides]
 * @returns {UiBootstrapResponse}
 */
export function completedAnalysis(overrides = {}) {
  return buildBootstrap(merge({
    capture_count: 1,
    analysis_complete: true,
    active_case_id: "case-1",
    active_case_title: "tiny.pcap",
    active_analysis_id: "analysis-1",
    dashboard: {
      risk: "HIGH",
      packets: 128,
      flows: 4,
      alerts: 2,
      yara_issues: 1,
      stages: ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan"],
      egress: {
        policy: "offline",
        rdns: { lookups: 0, skipped: 0, cache_hits: 0, timeouts: 0 },
        osint_requests: {},
        llm: { provider: "openai", endpoint_class: "cloud", attempted: false, blocked: true },
      },
    },
  }, overrides));
}

function merge(base, overrides) {
  const next = { ...base };
  for (const [key, value] of Object.entries(overrides || {})) {
    const current = base[key];
    if (isPlainObject(value) && isPlainObject(current)) next[key] = merge(current, value);
    else next[key] = value;
  }
  return next;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
