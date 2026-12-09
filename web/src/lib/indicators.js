// Pure helpers for the Investigate evidence drill-down. Everything here reads
// the already-loaded dashboard payload; flow lookups happen in the component.

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+$/i;
const HASH = /^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\.?$/i;

/** Best-effort indicator type for a bare value (used when only a search term is known). */
export function inferIndicatorType(value) {
  const text = String(value || "").trim();
  if (!text) return "";
  if (IPV4.test(text) || (text.includes(":") && IPV6.test(text))) return "ip";
  if (HASH.test(text)) return "hash";
  if (DOMAIN.test(text)) return "domain";
  return "indicator";
}

export function isIpIndicator(indicator) {
  return String(indicator?.type || "").toLowerCase() === "ip" || inferIndicatorType(indicator?.value) === "ip";
}

/** RFC 1918, loopback, link-local, CGNAT and IPv6 local ranges. */
export function isPrivateAddress(value) {
  const text = String(value || "").trim().toLowerCase();
  if (IPV4.test(text)) {
    const [a, b] = text.split(".").map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a === 0;
  }
  return text === "::1" || text.startsWith("fe80:") || text.startsWith("fc") || text.startsWith("fd");
}

const SEVERITY_LABELS = ["Info", "Low", "Medium", "High", "Critical"];

function severityLabel(value) {
  if (typeof value === "number") return SEVERITY_LABELS[Math.max(0, Math.min(4, Math.round(value)))];
  const text = String(value || "").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1).toLowerCase() : "Info";
}

/**
 * Everything the loaded dashboard already knows about one indicator value.
 * @param {Record<string, any>} dashboard
 * @param {string} value
 */
export function collectIndicatorContext(dashboard = {}, value = "") {
  const needle = String(value || "").trim();
  const lower = needle.toLowerCase();
  const location = (dashboard.map_flows || []).find((row) => row?.ip === needle) || null;
  const volume = (dashboard.endpoint_ranking || []).find((row) => row?.ip === needle) || null;
  const osint = (dashboard.osint_rows || []).find((row) => String(row?.value || "").toLowerCase() === lower) || null;
  const evidence = (dashboard.evidence || []).find((row) => String(row?.value || "").toLowerCase() === lower) || null;
  const detections = (dashboard.attack_timeline || [])
    .filter((event) => [event?.source_ip, event?.dest_ip, event?.domain, event?.indicator, ...(Array.isArray(event?.iocs) ? event.iocs : [])]
      .some((item) => String(item || "").toLowerCase() === lower))
    .map((event) => ({
      type: String(event.event_type || "observation").replaceAll("_", " "),
      description: String(event.description || ""),
      severity: severityLabel(event.severity_label || event.severity),
      timestamp: event.time_observed === false ? "" : String(event.timestamp || ""),
    }));
  const dns = dashboard.dns_analysis || {};
  const queried = (dns.top_queried || []).find((row) => String(row?.domain || row?.name || row?.query || "").toLowerCase() === lower) || null;
  const dga = (dns.dga_detections || []).find((row) => String(row?.domain || row?.query || "").toLowerCase() === lower) || null;
  const replayEvents = dashboard.traffic_replay?.events || [];
  const peers = new Map();
  for (const event of replayEvents) {
    const src = event?.src || event?.source;
    const dst = event?.dst || event?.destination;
    const peer = src === needle ? dst : dst === needle ? src : null;
    if (peer) peers.set(peer, (peers.get(peer) || 0) + (Number(event.sampled_length ?? event.length ?? event.bytes) || 0));
  }
  return {
    location,
    volume,
    osint,
    hostname: evidence?.hostname || osint?.hostname || null,
    detections,
    dns: queried || dga ? { queried, dga } : null,
    topPeers: [...peers.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([ip, bytes]) => ({ ip, bytes })),
  };
}

/**
 * Merge source- and destination-side flow pages for one IP, busiest first.
 * @param {Array<Record<string, any>>} outbound
 * @param {Array<Record<string, any>>} inbound
 */
export function mergeIndicatorFlows(outbound = [], inbound = [], limit = 25) {
  const seen = new Set();
  return [...(outbound || []), ...(inbound || [])]
    .filter((row) => {
      const key = row?.id || `${row?.src}|${row?.sport}|${row?.dst}|${row?.dport}|${row?.proto}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => (Number(b?.bytes) || 0) - (Number(a?.bytes) || 0) || (Number(b?.count) || 0) - (Number(a?.count) || 0))
    .slice(0, limit);
}
