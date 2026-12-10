// Pure summaries for the Dashboard "Traffic at a glance" strip. They read the
// bootstrap dashboard payload only; no extra requests.

// The shared series colours from app/web/state.py (_SERIES_COLORS) plus one more, so
// the default limit of five protocols can always be given distinct colours.
const FALLBACK_COLORS = ["#2b8de0", "#7d46c8", "#2fac55", "#f3aa35", "#5f6f89", "#e8578a"];
export const OTHER_PROTOCOLS = "Other";

/**
 * Top protocols by parsed bytes, with the remainder folded into "Other".
 * @param {Array<{name?: string, bytes?: number}>} distribution
 * @param {Array<{name?: string, color?: string}>} colors flow-count rows that carry the shared protocol colours
 * @param {number} limit
 */
export function summarizeProtocolMix(distribution = [], colors = [], limit = 5) {
  const palette = new Map((colors || []).map((row) => [row?.name, row?.color]));
  const rows = (distribution || [])
    .map((row) => ({ name: String(row?.name || "Unknown"), bytes: Math.max(0, Number(row?.bytes) || 0) }))
    .filter((row) => row.bytes > 0)
    .sort((a, b) => b.bytes - a.bytes);
  const total = rows.reduce((sum, row) => sum + row.bytes, 0);
  if (!total) return { total: 0, items: [] };
  const head = rows.slice(0, limit);
  const restBytes = rows.slice(limit).reduce((sum, row) => sum + row.bytes, 0);
  // The shared colours cycle by flow-count rank, so two listed protocols can arrive
  // with the same one. Keep a protocol's shared colour unless a busier protocol
  // already took it.
  const used = new Set();
  const items = head.map((row, index) => {
    const shared = palette.get(row.name);
    const color =
      shared && !used.has(shared)
        ? shared
        : FALLBACK_COLORS.find((candidate) => !used.has(candidate)) || FALLBACK_COLORS[index % FALLBACK_COLORS.length];
    used.add(color);
    return { ...row, percent: (row.bytes / total) * 100, color };
  });
  if (restBytes > 0) {
    items.push({ name: OTHER_PROTOCOLS, bytes: restBytes, percent: (restBytes / total) * 100, color: "#c3ccd9" });
  }
  return { total, items };
}

/**
 * Public map destinations grouped by country, busiest first.
 * @param {Array<{ip?: string, country?: string, packets?: number, byte_count?: number}>} mapFlows
 * @param {number} limit
 */
export function summarizeCountries(mapFlows = [], limit = 5) {
  const byCountry = new Map();
  for (const flow of mapFlows || []) {
    const country = String(flow?.country || "").trim() || "Unknown location";
    const current = byCountry.get(country) || { country, packets: 0, bytes: 0, endpoints: new Set() };
    current.packets += Math.max(0, Number(flow?.packets) || 0);
    current.bytes += Math.max(0, Number(flow?.byte_count) || 0);
    if (flow?.ip) current.endpoints.add(flow.ip);
    byCountry.set(country, current);
  }
  return [...byCountry.values()]
    .sort((a, b) => b.packets - a.packets || a.country.localeCompare(b.country))
    .slice(0, limit)
    .map((row) => ({ country: row.country, packets: row.packets, bytes: row.bytes, endpoints: row.endpoints.size }));
}

/**
 * Busiest endpoints with their sent/received split as percentages of their own volume.
 * @param {Array<{ip?: string, bytes?: number, sent_bytes?: number, received_bytes?: number}>} endpoints
 * @param {number} limit
 */
export function summarizeHosts(endpoints = [], limit = 5) {
  return (endpoints || []).slice(0, limit).flatMap((row) => {
    if (!row?.ip) return [];
    const sent = Math.max(0, Number(row.sent_bytes) || 0);
    const received = Math.max(0, Number(row.received_bytes) || 0);
    const bytes = Math.max(0, Number(row.bytes) || 0) || sent + received;
    const split = sent + received;
    return [{
      ip: row.ip,
      bytes,
      sent,
      received,
      sentPercent: split ? (sent / split) * 100 : 0,
      receivedPercent: split ? (received / split) * 100 : 0,
    }];
  });
}

/**
 * Human duration for a capture window, in the largest sensible unit. A non-breaking
 * space joins number and unit so a narrow heading never wraps the unit on its own.
 */
export function formatCaptureDuration(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value < 0) return "";
  if (value < 120) return `${value.toLocaleString(undefined, { maximumFractionDigits: 1 })}\u00a0s`;
  if (value < 7200) return `${(value / 60).toLocaleString(undefined, { maximumFractionDigits: 1 })}\u00a0min`;
  if (value < 172800) return `${(value / 3600).toLocaleString(undefined, { maximumFractionDigits: 1 })}\u00a0h`;
  return `${(value / 86400).toLocaleString(undefined, { maximumFractionDigits: 1 })}\u00a0days`;
}

/** "first – last · duration" for the Dashboard heading, or "" when the window is unknown. */
export function describeCaptureWindow(summary = {}) {
  const asDate = (value) => new Date(typeof value === "number" ? value * 1000 : value);
  const { first_seen: first, last_seen: last } = summary || {};
  if (first === null || first === undefined || last === null || last === undefined) return "";
  const start = asDate(first);
  const end = asDate(last);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return "";
  const duration = formatCaptureDuration(summary.duration_seconds);
  return [`${start.toLocaleString()} – ${end.toLocaleString()}`, duration].filter(Boolean).join(" · ");
}
