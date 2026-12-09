// Pure presentation logic for the Findings verdict, indicator counts, and
// report evidence coverage. Everything here is derived from the bootstrap
// payload so the UI never asserts a result the analysis did not produce.

import { getLlmFieldKeys } from "./llmSettings.js";

const RISK_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const BEACON_ELEVATED_THRESHOLD = 3;

const count = (value) => Math.max(0, Math.floor(Number(value) || 0));
const plural = (value, singular, pluralForm = `${singular}s`) => `${value.toLocaleString()} ${value === 1 ? singular : pluralForm}`;

function normalizeRisk(value) {
  const risk = String(value || "").trim().toUpperCase();
  return RISK_RANK[risk] ? risk : "";
}

/**
 * Decide what the Findings verdict banner should say.
 *
 * @param {object} [input]
 * @param {boolean} [input.loading] - bootstrap request has not completed yet.
 * @param {boolean} [input.loaded] - at least one bootstrap response was applied.
 * @param {string} [input.error] - latest bootstrap error message, if any.
 * @param {boolean} [input.hasAnalysis] - a saved analysis backs the dashboard.
 * @param {Record<string, any>} [input.dashboard] - dashboard payload.
 * @returns {{ state: string, tone: string, title: string, detail: string, signals: string[], stale: boolean }}
 *   state: loading | error | empty | verdict; tone: neutral | error | low | medium | high.
 */
export function deriveFindingsVerdict({ loading = false, loaded = true, error = "", hasAnalysis = false, dashboard = {} } = {}) {
  if (error && !loaded) {
    return {
      state: "error",
      tone: "error",
      title: "Verdict unavailable",
      detail: `The analysis could not be loaded, so no risk assessment is shown. ${error}`.trim(),
      signals: [],
      stale: false,
    };
  }
  if (loading && !loaded) {
    return { state: "loading", tone: "neutral", title: "Loading analysis…", detail: "The verdict appears once the saved analysis has loaded.", signals: [], stale: false };
  }

  const serverRisk = normalizeRisk(dashboard.risk);
  if (!hasAnalysis || !serverRisk) {
    return {
      state: "empty",
      tone: "neutral",
      title: "No analysis yet",
      detail: "Analyze a capture to get a risk verdict. Nothing has been assessed, so this is not a clean result.",
      signals: [],
      stale: Boolean(error),
    };
  }

  const alerts = count(dashboard.alerts);
  const findings = dashboard.finding_counts;
  const yara = findings == null ? count(dashboard.yara_issues) : 0;
  const beacons = findings == null ? count(dashboard.beacons) : 0;
  const certs = findings == null ? count(dashboard.cert_issues) : 0;
  const warnings = Array.isArray(dashboard.warnings) ? dashboard.warnings.length : 0;

  const derivedRisk = alerts || yara ? "HIGH" : beacons >= BEACON_ELEVATED_THRESHOLD || certs ? "MEDIUM" : "LOW";
  const risk = RISK_RANK[serverRisk] >= RISK_RANK[derivedRisk] ? serverRisk : derivedRisk;

  const signals = [];
  for (const severity of ["critical", "high", "medium"]) {
    if (count(findings?.[severity])) signals.push(plural(count(findings?.[severity]), `${severity}-severity detector finding`));
  }
  const indicatorAlerts = findings == null ? alerts : 0;
  if (indicatorAlerts) signals.push(plural(indicatorAlerts, "high-severity indicator"));
  if (yara) signals.push(plural(yara, "YARA match", "YARA matches"));
  if (beacons) signals.push(plural(beacons, "beacon candidate"));
  if (certs) signals.push(plural(certs, "certificate issue"));

  const scope = `${count(dashboard.packets).toLocaleString()} packets and ${count(dashboard.flows).toLocaleString()} flows were analyzed.`;
  const caveats = [];
  if (warnings) caveats.push(`${plural(warnings, "pipeline warning")} recorded, so coverage is incomplete.`);
  if (error) caveats.push("The latest refresh failed; this is the last loaded result.");

  let title;
  let body;
  if (risk === "HIGH" || risk === "CRITICAL") {
    const label = risk === "CRITICAL" ? "Critical risk" : "High risk";
    title = signals.length ? `${label}: ${signals.slice(0, 2).join(" and ")}` : `${label} reported for this analysis`;
    body = signals.length ? `Signals: ${signals.join(", ")}. Review the evidence inventory and supporting traffic.` : `The analysis service rated this capture ${risk}. Review the evidence inventory and supporting traffic.`;
  } else if (risk === "MEDIUM") {
    title = signals.length ? `Medium risk: ${signals.slice(0, 2).join(" and ")}` : "Medium risk reported for this analysis";
    body = signals.length ? `Signals: ${signals.join(", ")}. Review them before treating this capture as clean.` : "The analysis service rated this capture MEDIUM. Review the supporting evidence.";
  } else {
    title = "No elevated risk detected";
    body = signals.length
      ? `Below the elevated threshold, but recorded: ${signals.join(", ")}.`
      : findings == null ? "No high-severity indicators, YARA matches, beacon candidates, or certificate issues were recorded by the stages that ran." : "No active detector findings of medium or higher severity.";
    if (findings == null) body += " See Threat intel for saved provider verdicts.";
  }

  return {
    state: "verdict",
    tone: risk === "CRITICAL" ? "high" : risk.toLowerCase(),
    title,
    detail: [scope, body, ...caveats].join(" "),
    signals,
    stale: Boolean(error),
  };
}

/**
 * Describe how many indicators exist versus how many rows the dashboard loaded.
 * The bootstrap payload caps `evidence` but reports the true size in `evidence_total`.
 */
export function summarizeIndicatorCount(loadedRows, evidenceTotal) {
  const loaded = Array.isArray(loadedRows) ? loadedRows.length : count(loadedRows);
  const total = Math.max(loaded, count(evidenceTotal));
  const capped = total > loaded;
  return {
    loaded,
    total,
    capped,
    label: capped ? `${loaded.toLocaleString()} of ${total.toLocaleString()}` : total.toLocaleString(),
  };
}

export const MAP_DESTINATION_CAP = 50;

/**
 * Word the map destination counter honestly: the server sends only the top
 * destinations by packet volume and (currently) no total.
 */
export function describeMappedDestinations(visibleCount, loadedCount, total) {
  const visible = count(visibleCount);
  const loaded = count(loadedCount);
  const knownTotal = count(total);
  const noun = visible === 1 ? "destination" : "destinations";
  if (knownTotal > loaded) return `${visible.toLocaleString()} mapped ${noun} · top ${loaded.toLocaleString()} of ${knownTotal.toLocaleString()} by packets`;
  if (loaded >= MAP_DESTINATION_CAP) return `${visible.toLocaleString()} mapped ${noun} · top ${loaded.toLocaleString()} destinations by packets only`;
  return `${visible.toLocaleString()} mapped ${noun}`;
}

/**
 * Header status chip. Until a bootstrap response has been applied the
 * workbench does not know whether anything is ready, so it must not say so.
 *
 * @returns {{ state: "loading"|"error"|"complete"|"ready", label: string }}
 */
export function deriveHeaderStatus({ loaded = true, error = "", analysisComplete = false } = {}) {
  if (!loaded) {
    return error ? { state: "error", label: "Workbench unavailable" } : { state: "loading", label: "Loading workbench…" };
  }
  if (analysisComplete) return { state: "complete", label: "Analysis complete" };
  return { state: "ready", label: "Ready to analyze" };
}

export function systemHealthLabel(system) {
  if (system?.healthy) return "System healthy";
  const worker = system?.tools?.find(tool => tool.name === "worker");
  if (worker?.ready === null) return "Worker status unknown";
  if (worker?.ready === false) return "Worker heartbeat stale";
  return "Tool check needed";
}

const hasStage = (stages, pattern) => stages.some((stage) => pattern.test(stage));

/**
 * Report-sidebar evidence coverage, bound to the stages and data actually
 * present in the payload. Status is one of: included | partial | skipped | missing.
 */
export function buildEvidenceCoverage(dashboard = {}) {
  const stages = (Array.isArray(dashboard.stages) ? dashboard.stages : []).map((stage) => String(stage || "").toLowerCase());
  const mapping = dashboard.attack_mapping && typeof dashboard.attack_mapping === "object" ? dashboard.attack_mapping : {};
  const dns = hasStage(stages, /^dns/);
  const tls = hasStage(stages, /^tls/);
  const yaraRan = stages.some((stage) => /^yara/.test(stage) && !/skip/.test(stage));
  const yaraSkipped = hasStage(stages, /^yara.*skip/);
  const status = (included) => (included ? "included" : "missing");
  return [
    { label: "Traffic & flows", status: status(hasStage(stages, /^(pyshark|zeek)/) || count(dashboard.flows) > 0) },
    { label: "DNS & TLS", status: dns && tls ? "included" : dns || tls ? "partial" : "missing", note: dns && !tls ? "DNS only" : tls && !dns ? "TLS only" : "" },
    { label: "Beaconing", status: status(hasStage(stages, /^beacon/)) },
    { label: "YARA", status: yaraRan ? "included" : yaraSkipped ? "skipped" : "missing" },
    { label: "OSINT", status: dashboard.egress?.policy === "offline" ? "skipped" : status(hasStage(stages, /^osint/) || (Array.isArray(dashboard.osint_rows) && dashboard.osint_rows.length > 0)), note: dashboard.egress?.policy === "offline" ? "Offline policy" : "" },
    { label: "MITRE mapping", status: status(Array.isArray(mapping.techniques)) },
  ];
}

export const COVERAGE_STATUS_LABELS = {
  included: "Included",
  partial: "Partial",
  skipped: "Skipped",
  missing: "Not recorded",
};

const LLM_PROVIDER_LABELS = { lmstudio: "LM Studio", openai: "OpenAI", anthropic: "Anthropic" };
const EGRESS_LABELS = { offline: "Offline", "intel-only": "Intel only", full: "Full" };

function policyValue(value) {
  return value === "intel-only" || value === "full" ? value : "offline";
}

function isLocalLlmEndpoint(value) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return false;
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (["localhost", "host.docker.internal", "::1"].includes(host)) return true;
    const ipv4 = host.split(".").map(Number);
    if (ipv4.length === 4 && ipv4.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) {
      return ipv4[0] === 127 || ipv4[0] === 10 || (ipv4[0] === 172 && ipv4[1] >= 16 && ipv4[1] <= 31) || (ipv4[0] === 192 && ipv4[1] === 168);
    }
    return /^f[cd][0-9a-f]{0,2}:/i.test(host);
  } catch {
    return false;
  }
}

export function describeEgressSkippedStages(dashboard = {}) {
  const policy = policyValue(dashboard.egress?.policy);
  if (!dashboard.egress?.policy) return [];
  const skipped = [];
  if (policy === "offline") {
    skipped.push("OSINT skipped by Offline policy.");
    skipped.push("rDNS skipped by Offline policy.");
  }
  if (dashboard.egress?.llm?.blocked || dashboard.warnings?.includes("cloud_llm_blocked_by_egress_policy")) {
    skipped.push(`Cloud AI report skipped by ${EGRESS_LABELS[policy]} policy.`);
  }
  return skipped;
}

export function shouldShowEgressPolicyNotice(config = {}, dismissed = false) {
  return Boolean(config.egress_policy_upgrade_notice && !dismissed);
}

/**
 * Run-setup summary rows bound to the saved configuration. Rows whose value
 * cannot be derived from the config are omitted rather than guessed.
 *
 * @param {Record<string, any>} [config]
 * @param {{ includeLlm?: boolean, totalStages?: number, egressPolicy?: string }} [options]
 */
export function describeRunSetup(config = {}, { includeLlm = true, totalStages = 10, egressPolicy } = {}) {
  const rows = [];
  const policy = policyValue(egressPolicy ?? config.cfg_egress_policy);
  const policyLabel = EGRESS_LABELS[policy];
  const provider = String(config.cfg_llm_provider || "");
  const { modelKey, usesSubscription } = getLlmFieldKeys(config);
  const model = config[modelKey];
  const providerLabel = LLM_PROVIDER_LABELS[provider] || provider;
  const localLlm = provider === "lmstudio"
    ? isLocalLlmEndpoint(config.cfg_llm_endpoint || "http://localhost:1234/v1")
    : provider === "openai" && !usesSubscription && isLocalLlmEndpoint(config.cfg_openai_base_url);
  const cloudLlmBlocked = includeLlm && Boolean(provider) && !localLlm && policy !== "full";
  const osintAllowed = policy !== "offline";
  const llmAllowed = includeLlm && !cloudLlmBlocked;
  const skippedStages = [!osintAllowed && "OSINT", (includeLlm && cloudLlmBlocked) && "cloud AI report"].filter(Boolean);
  if (config.cfg_pyshark_limit !== undefined && config.cfg_pyshark_limit !== null && config.cfg_pyshark_limit !== "") {
    const limit = count(config.cfg_pyshark_limit);
    const profile = limit === 0 ? "Deep inspection" : limit <= 50000 ? "Fast triage" : "Balanced";
    rows.push({ label: "Profile", value: `${profile} · ${limit === 0 ? "no packet limit" : `first ${limit.toLocaleString()} packets`}` });
  }
  rows.push({ label: "Network policy", value: policyLabel });
  const activeStages = totalStages - (osintAllowed ? 0 : 1) - (llmAllowed ? 0 : 1);
  rows.push({ label: "Pipeline", value: `${activeStages} stages${skippedStages.length ? ` · ${skippedStages.join(" and ")} skipped` : includeLlm ? "" : " · AI report off"}` });
  if (!osintAllowed) {
    rows.push({ label: "OSINT", value: `Skipped by ${policyLabel} policy` });
  } else if (config.cfg_osint_top_ips !== undefined && config.cfg_osint_top_ips !== null && config.cfg_osint_top_ips !== "") {
    const top = count(config.cfg_osint_top_ips);
    rows.push({ label: "OSINT", value: top === 0 ? "All public IPs" : `Top ${top.toLocaleString()} public IPs` });
  } else {
    rows.push({ label: "OSINT", value: "Enabled" });
  }
  rows.push({ label: "rDNS", value: osintAllowed ? "Enabled · top 50 public IPs" : `Skipped by ${policyLabel} policy` });
  rows.push({ label: "AI report", value: !includeLlm ? "Off for this run" : cloudLlmBlocked ? `Cloud AI report skipped by ${policyLabel} policy` : provider ? "Enabled" : "Requested · provider set in Settings" });
  rows.push({ label: "Output", value: "Autosave to case" });

  const llmHint = cloudLlmBlocked
    ? `Cloud AI report skipped by ${policyLabel} policy. Select Full or a local endpoint in Settings.`
    : !provider
    ? "Uses the provider saved in Settings"
    : usesSubscription
      ? [providerLabel, "subscription", model || "CLI default", config.cfg_llm_language].filter(Boolean).join(" · ")
      : [providerLabel, model, config.cfg_llm_language].filter(Boolean).join(" · ");
  return { rows, llmHint, llmAllowed, osintAllowed };
}
