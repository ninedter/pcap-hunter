import { PIPELINE_STAGE_KEYS, STAGE_SKIP_REASON_LABELS } from "./progress.js";

/**
 * Where every value of a saved detector section sits, and what privacy view may show there.
 *
 * This mirrors the saved-analysis schema in `app/services/capture_schema.py`. Privacy view decides
 * from a value's position in this table and from nothing else: not from the fields beside it and not
 * from what the value looks like. A position this table does not name is withheld, so a field added
 * to the saved schema stays hidden in privacy view until it is given a rule here.
 *
 * The saved schema, not the code that normally writes a record, sets the rule. A field that the
 * workbench fills from a fixed list but that the schema saves as free text (an ATT&CK disposition, a
 * YARA rule name) is shown only when it has the fixed form, and is replaced whole otherwise.
 */

/** A structured value: a number, a flag, or text that gets the ordinary pattern redaction. */
const SCALAR = { kind: "scalar" };

/** A file's MD5, SHA-1 or SHA-256 in a field of its own. Privacy view finds the same hash in any other text. */
const FILE_HASH = { kind: "scalar", hash: true };

const scalars = (names) => Object.fromEntries(names.split(/\s+/).filter(Boolean).map((name) => [name, SCALAR]));
/** An object with a fixed set of fields. A field that is not listed is withheld, key included. */
const row = (names, extra = {}) => ({ kind: "row", fields: { ...scalars(names), ...extra } });
const list = (item) => ({ kind: "list", item });
/**
 * The labels our own code writes: detector and alert names, the names of the counts the pipeline
 * emits, fixed messages and warning codes. Privacy view shows these exactly as saved. Everything else
 * (text a user, a rule author, a model or the wire supplied) is redacted, tokenised or withheld.
 */
const fixedLabels = new Set();
const fixed = (values) => {
  for (const value of values) fixedLabels.add(value);
  return new Set(values);
};

/**
 * Free text an analyst, a rule author or a failing tool wrote: replaced whole, keys included.
 * `text: true` marks a position that saves one text (a note); without it the position saves a block
 * (a rule's metadata map), which the evidence store never cuts into text fragments.
 */
const withheld = (placeholder, { text = false } = {}) => ({ kind: "withheld", placeholder, text });
/** Text that is shown only when it is one of the fixed `values`; anything else is replaced whole. */
const oneOf = (values, replacement) => ({ kind: "choice", values: fixed(values), ...replacement });
/**
 * Text that is shown when it is one of the fixed `labels`, or when it matches `pattern` whole and holds
 * no identifier the ordinary redaction would replace; anything else becomes one token.
 */
const shaped = (pattern, label, labels = []) => ({ kind: "shaped", pattern, label, fixed: fixed(labels) });
/** Text that always becomes one token, such as a local file path. */
const token = (label) => ({ kind: "token", label });
/**
 * A map from a name to a count. A name the pipeline itself writes (`labels`) is shown as saved. The
 * saved schema lets any other name be any text, so it is shown only when it is a single plain word
 * with no identifier in it (a tactic, a DNS record type) and becomes one token otherwise. Each name
 * is decided on its own, so the same name gives the same result in a whole map and in a part's
 * locator, and two different names never give the same result.
 */
const counts = (labels = []) => ({ kind: "counts", labels: fixed(labels) });

export const NOTE_REDACTED = "[NOTE REDACTED]";
export const DISPOSITION_REDACTED = "[DISPOSITION REDACTED]";
export const RULE_METADATA_REDACTED = "[RULE METADATA REDACTED]";
export const ERROR_DETAIL_REDACTED = "[ERROR DETAIL REDACTED]";
/** A value at a position the saved schema does not describe. */
export const UNSTRUCTURED_REDACTED = "[UNRECOGNISED VALUE REDACTED]";
/** One fragment of a long text saved in several parts: patterns cannot be matched across the cuts. */
export const TEXT_PART_REDACTED = "[TEXT PART REDACTED]";

export const UNSTRUCTURED = withheld(UNSTRUCTURED_REDACTED);
/** A plain word: the only form in which a count name that is not one of ours is shown. */
export const COUNT_KEY = /^[A-Za-z][A-Za-z0-9-]{0,39}$/;

// The only dispositions an analyst can give an ATT&CK hypothesis (app/threat_intel/attack_mapping.py).
export const TECHNIQUE_DISPOSITIONS = ["unreviewed", "confirmed", "dismissed"];

// A tool's error text can quote a local path or a rule file. Only the fixed messages are shown.
const ERROR = oneOf([
  "File is empty", "YARA scanning not available", "YARA scan timeout", "no yara rules configured",
  "No DNS log data", "No valid DNS records",
], { placeholder: ERROR_DETAIL_REDACTED });

// YARA's own grammar for a rule name or tag, and for a string identifier.
const RULE_IDENTIFIER = shaped(/^[A-Za-z_][A-Za-z0-9_]{0,127}$/, "RULE");
const RULE_STRING = shaped(/^\$[A-Za-z0-9_]{0,127}$/, "RULE STRING");
// A rule file that did not compile, by its file name, or one of the scanner's two fixed messages.
const RULE_ERROR = oneOf(["rule file limit reached", "combined rule compilation failed"], { label: "RULE FILE" });
// The scanner's own warning codes (app/pipeline/yara_scan.py); another snake-case code is redacted like any text.
const WARNING_CODE = shaped(/^[a-z][a-z0-9_]{0,63}$/, "WARNING", ["yara_rule_compile_failed", "yara_budget_exceeded", "job_deadline"]);
const SEVERITY_COUNTS = ["critical", "high", "medium", "low", "info", "clean"];
const LOCAL_PATH = token("PATH");

const EVIDENCE = {
  evidence: list(row("source src dst uid t0 t1", { frames: list(SCALAR) })),
  evidence_sampled: SCALAR,
};

const DNS_DETECTION = "domain score reason first_seen last_seen";
const TLS_CERTIFICATE = row(
  "subject_cn subject_o issuer_cn issuer_o serial not_before not_after observed_at key_type signature_algorithm "
  + "server_name dst_ip server_ip client_ip cert_role validity_reference is_self_signed is_expired is_not_yet_valid "
  + "server_observations_truncated key_bits chain_length server_observations_cap fingerprint_sha256 fingerprint_sha1 "
  + "dst_port server_port frame_number days_until_expiry risk_score",
  {
    risk_reasons: list(SCALAR), sans: list(SCALAR), server_ips: list(SCALAR),
    server_observations: list(row("server_ip client_ip port frame_number epoch")),
  },
);
const HTTP_ROW = "src dst host uid uri";
const NOTICE = list(row("src dst note severity role subject uid proto msg ts count", EVIDENCE));

const YARA_MATCH = row("", {
  file_hash: FILE_HASH,
  file_path: LOCAL_PATH,
  rule_name: RULE_IDENTIFIER,
  rule_tags: list(RULE_IDENTIFIER),
  strings: list(row("offset data", { identifier: RULE_STRING })),
  meta: withheld(RULE_METADATA_REDACTED),
});

const TECHNIQUE = row("technique_id technique_name tactic confidence analytic_id", {
  evidence: list(SCALAR), data_components: list(SCALAR), limitations: list(SCALAR), references: list(SCALAR),
  disposition: oneOf(TECHNIQUE_DISPOSITIONS, { placeholder: DISPOSITION_REDACTED }),
  analyst_note: withheld(NOTE_REDACTED, { text: true }),
});

/**
 * One entry per saved detector section, keyed by the evidence record `type`. Each section maps its
 * top-level keys (the evidence record `value`) to the shape saved under that key.
 */
export const SECTIONS = {
  dns: {
    ...scalars("total_records records unique_domains unique_dns_servers first_record_ts last_record_ts skipped"),
    error: ERROR,
    dga_detections: list(row(`${DNS_DETECTION} consonant_ratio digit_ratio normalized_entropy entropy length analyzed_label is_dga`, EVIDENCE)),
    tunneling_detections: list(row(`${DNS_DETECTION} subdomain_count max_subdomain_length unique_subdomains query_volume avg_subdomain_length txt_record_ratio is_tunneling`, EVIDENCE)),
    fast_flux_detections: list(row(`${DNS_DETECTION} unique_ips ip_changes min_ttl avg_ttl time_window is_fast_flux`, EVIDENCE)),
    top_queried: list(row("domain count")),
    query_velocity: list(row("duration_sec window_sec qps src queries score is_suspicious", EVIDENCE)),
    high_risk_domains: list(SCALAR),
    dns_servers: list(SCALAR),
    nxdomain_analysis: row("nxdomain_count nxdomain_ratio is_suspicious", {
      sources: list(row("nxdomain_count total_queries src ratio is_suspicious", EVIDENCE)),
    }),
    alerts: row("dga_count tunneling_count fast_flux_count high_velocity_sources nxdomain_suspicious nxdomain_ratio"),
    // Record types and response codes are named by the wire, not by us.
    query_types: counts(),
    response_codes: counts(),
  },
  tls: {
    ...scalars("total_certificates unique_fingerprints self_signed expired not_yet_valid high_risk skipped "
      + "certificate_alerts_truncated timed_out tshark_scan_complete parse_failures"),
    certificates: list(TLS_CERTIFICATE),
    certificate_alerts: list(row("type severity dst_ip server_name source cert dst_port fingerprint_sha256 timestamp", EVIDENCE)),
    zeek_ssl_summary: row("total with_issues", {
      entries: list(row(
        "src dst subject issuer validation_status uid server_name not_valid_before not_valid_after version cipher curve "
        + "port client_port ts has_issues",
        { issues: list(SCALAR) },
      )),
    }),
    alerts: row("self_signed_count expired_count high_risk_count"),
  },
  yara: {
    ...scalars("scanned matched errors rule_count yara_available truncated"),
    error: ERROR,
    by_severity: counts(SEVERITY_COUNTS),
    warnings: list(WARNING_CODE),
    rule_errors: list(RULE_ERROR),
    results: list(row("severity src_ip dst_ip content_type file_size tcp_stream scan_time observed_time has_matches", {
      file_hash: FILE_HASH,
      file_path: LOCAL_PATH,
      error: ERROR,
      matches: list(YARA_MATCH),
    })),
  },
  beacon: {
    records: list(row(
      "src dst dport proto aggregation pkts connections mean_gap std_gap cv entropy dominant_interval jitter_pct "
      + "first_ts last_ts sport score",
      EVIDENCE,
    )),
  },
  attack_mapping: {
    ...scalars("attack_version kill_chain_phase overall_severity mapping_schema_version"),
    tactics_summary: counts(),
    techniques: list(TECHNIQUE),
  },
  http: {
    ip_literal_hosts: list(row(`${HTTP_ROW} method`, EVIDENCE)),
    basic_auth: list(row(`${HTTP_ROW} username password_present`, EVIDENCE)),
    suspicious_user_agents: list(row(`${HTTP_ROW} user_agent reason count`, EVIDENCE)),
    periodic_posts: list(row(`${HTTP_ROW} count sample_count score mean_gap`, EVIDENCE)),
    caps: list(row("dimension cap population retained dropped")),
    // The four alert names of app/pipeline/http_analysis.py.
    alerts: counts(["ip_literal_host_count", "suspicious_ua_count", "periodic_post_count", "basic_auth_count"]),
    truncated: SCALAR,
  },
  notice: { notices: NOTICE, findings: NOTICE, alerts: counts(SEVERITY_COUNTS) },
  files: {
    records: list(row("fuid mime_type source filename", {
      md5: FILE_HASH, sha1: FILE_HASH, sha256: FILE_HASH, hash: FILE_HASH,
      fuids: list(SCALAR), conn_uids: list(SCALAR), tx_hosts: list(SCALAR), rx_hosts: list(SCALAR), ...EVIDENCE,
    })),
  },
  ja3: { malware_ja3: list(row("src dst ja3 ja3_client", EVIDENCE)) },
};

// The workbench also carries fields outside the saved detector sections. An overlay gives
// those fields schema rules and leaves all other fields on the normal workbench redaction path.
const overlay = (fields) => ({ kind: "overlay", fields });
const vocabulary = (values) => ({ kind: "scalar", values: new Set(values) });
const stageKeys = Object.values(PIPELINE_STAGE_KEYS);
const recordedStages = list(vocabulary([
  ...stageKeys.flatMap(key => [key, `${key}_skipped`]), "http_analysis", "zeek_notice", "zeek_files",
]));
const skipReason = vocabulary(Object.keys(STAGE_SKIP_REASON_LABELS));

// Fixed codes emitted by the pipeline, job worker and analysis service. Derived warnings can
// include external text, so an unlisted warning still takes the ordinary text redaction path.
const pipelineWarnings = list(vocabulary([
  "pcap_count_unavailable", "pyshark_failed", "pyshark_no_data", "pyshark_lines_skipped", "pyshark_timeout",
  "zeek_failed", "zeek_no_logs", "zeek_rows_capped", "zeek_bad_lines", "zeek_log_scrub_failed",
  "dns_analysis_failed", "tls_certs_failed", "tls_certs_timeout", "beacon_failed", "carve_failed", "carve_timeout",
  "carve_truncated", "http_analysis_failed", "http_analysis_truncated", "zeek_notice_failed", "zeek_files_failed",
  "job_deadline", "parser_result_incomplete", "yara_failed", "yara_rules_staging_incomplete",
  "yara_rule_compile_failed", "yara_budget_exceeded", "osint_not_configured", "osint_failed", "rdns_coverage_limited",
  "llm_not_configured", "llm_failed", "llm_snapshot_mismatch", "llm_legacy_live_settings",
  "cloud_llm_blocked_by_egress_policy", "llm_env_key_withheld_base_url_changed", "analysis_persistence_failed",
  "correlation_unavailable", "attack_timeline_unavailable", "attack_mapping_unavailable", "ja3_unavailable",
  "detector_evidence_chunked_with_locators",
]));

const policy = vocabulary(["offline", "intel-only", "full"]);
const egress = overlay({ policy, capture_execution: vocabulary(["container", "in-process"]), isolation: vocabulary(["none"]) });
const flows = list(overlay({ lineage: overlay({ transport: vocabulary(["tcp", "udp"]) }) }));

export const WORKBENCH_FIELDS = {
  jobs: list(overlay({
    status: vocabulary(["queued", "running", "done", "failed", "cancelled"]),
    stage: vocabulary(Object.keys(PIPELINE_STAGE_KEYS)),
    stages: recordedStages,
    skip_reasons: row("", Object.fromEntries(stageKeys.map(key => [key, skipReason]))),
  })),
  config: overlay({ cfg_egress_policy: policy }),
  dashboard: overlay({
    stages: recordedStages, warnings: pipelineWarnings, egress, report_egress: egress,
    capture_summary: overlay({ byte_coverage: vocabulary(["complete", "partial", "unknown"]) }),
    traffic_replay: overlay({ coverage: vocabulary(["complete", "sampled", "unavailable"]) }),
    llm_report: overlay({
      outcome: vocabulary(["resolved", "insufficient_evidence", "fallback"]),
      claims: list(overlay({ severity: vocabulary(["low", "medium", "high", "critical"]), confidence: vocabulary(["low", "medium", "high"]) })),
    }),
  }),
  // Evidence pages and the assembled evidence download.
  warnings: pipelineWarnings,
  coverage: overlay({
    pipeline_stages: recordedStages,
    process_info: overlay({ reader: vocabulary(["available", "darwin_only", "unsupported", "unannotated_format"]) }),
  }),
  items: flows, raw_flows: flows,
};

/** Every label the table shows exactly as saved. */
export const FIXED_LABELS = [...fixedLabels];

/** The same sections where the workbench payload carries them whole, by the key that holds them. */
export const PAYLOAD_SECTIONS = {
  attack_mapping: "attack_mapping",
  yara_results: "yara",
  dns_analysis: "dns",
  tls_analysis: "tls",
};

/** The shape saved under `key` of the section an evidence record's `type` names, if the schema has one. */
export function sectionNode(type, key) {
  const section = Object.hasOwn(SECTIONS, type) ? SECTIONS[type] : null;
  return section && Object.hasOwn(section, key) ? section[key] : null;
}

/** A whole section as one node. */
export function sectionRow(type) {
  return { kind: "row", fields: SECTIONS[type] };
}

/** Decode a JSON Pointer into its segments, or null when the text is not a pointer. */
export function pointerSegments(locator) {
  if (typeof locator !== "string" || (locator && !locator.startsWith("/"))) return null;
  return locator.split("/").slice(1).map((segment) => segment.replace(/~1/g, "/").replace(/~0/g, "~"));
}

export function pointerFrom(segments) {
  return segments.map((segment) => `/${String(segment).replace(/~/g, "~0").replace(/\//g, "~1")}`).join("");
}
