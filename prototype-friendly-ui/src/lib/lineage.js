// @ts-check

/** @typedef {import("../generated/ui-api").components["schemas"]["LineageQuery"]} LineageQuery */

/** @type {Record<string, LineageQuery["log"]>} */
const LOG_BY_SOURCE = {
  "zeek.conn": "conn.log",
  "zeek.dns": "dns.log",
  "zeek.http": "http.log",
  "zeek.ssl": "ssl.log",
  "zeek.files": "files.log",
  "zeek.notice": "notice.log",
};

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/**
 * @param {unknown} value
 * @returns {string | null}
 */
function ipAddress(value) {
  if (typeof value !== "string" || value.length > 45 || /[\s"'\\&|;{}]/.test(value)) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    const parts = value.split(".");
    if (parts.every((part) => Number(part) <= 255)) return value;
    return null;
  }
  const colons = value.match(/:/g);
  if (!colons || colons.length < 2 || !/^[0-9a-fA-F:]+$/.test(value)) return null;
  return value;
}

/**
 * @param {unknown} value
 * @returns {number | null}
 */
function portNumber(value) {
  if (typeof value === "boolean" || value == null || value === "") return null;
  const text = String(value).trim();
  if (!/^\d+$/.test(text)) return null;
  const number = Number(text);
  return number <= 65535 ? number : null;
}

/**
 * @param {unknown} value
 * @returns {number[] | null}
 */
function frameNumbers(value) {
  if (!Array.isArray(value)) return null;
  /** @type {number[]} */
  const frames = [];
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== "number" || !Number.isInteger(item) || item < 1) continue;
    if (seen.has(item)) continue;
    seen.add(item);
    frames.push(item);
    if (frames.length >= 10000) break;
  }
  return frames.length ? frames : null;
}

/**
 * @param {unknown} value
 * @returns {string | null}
 */
function cleanUid(value) {
  return typeof value === "string" && /^[A-Za-z0-9]{1,20}$/.test(value) ? value : null;
}

/**
 * @param {unknown} value
 * @returns {number | null}
 */
function epoch(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/**
 * @param {unknown} value
 * @returns {LineageQuery["log"] | null}
 */
function zeekLog(value) {
  if (
    value === "conn.log" ||
    value === "dns.log" ||
    value === "http.log" ||
    value === "ssl.log" ||
    value === "files.log" ||
    value === "notice.log"
  ) {
    return value;
  }
  return null;
}

/**
 * Saved evidence stores the detector payload on `context`. A chunked part is `{locator, data}`.
 *
 * @param {unknown} record
 * @returns {unknown}
 */
function contextPayload(record) {
  if (!isRecord(record)) return null;
  const context = record.context;
  if (isRecord(context) && Object.prototype.hasOwnProperty.call(context, "data")) return context.data;
  return context ?? null;
}

/**
 * Build a lineage request from one flow or detection object.
 *
 * Only validated fields are returned. Free text, including a display filter, is never copied through.
 *
 * @param {unknown} record
 * @returns {{ query: LineageQuery, canExport: boolean } | null}
 */
function queryFromFields(record) {
  const row = isRecord(record) ? record : null;
  if (!row) return null;
  const evidence = Array.isArray(row.evidence) ? row.evidence.find(isRecord) : null;
  const source = evidence && typeof evidence.source === "string" ? evidence.source : "";
  const src = ipAddress(row.src) || (evidence ? ipAddress(evidence.src) : null);
  const dst = ipAddress(row.dst) || (evidence ? ipAddress(evidence.dst) : null);
  const protoText = typeof row.proto === "string" ? row.proto.toLowerCase() : "";
  const proto = protoText === "tcp" || protoText === "udp" ? protoText : null;
  const sport = portNumber(row.sport);
  const dport = portNumber(row.dport);
  const frames = frameNumbers(row.frames) || (evidence ? frameNumbers(evidence.frames) : null);
  const uid = cleanUid(row.uid) || (evidence ? cleanUid(evidence.uid) : null);
  const log = zeekLog(row.log) || zeekLog(LOG_BY_SOURCE[source] || null);
  const t0 = epoch(row.first_ts) ?? epoch(row.t0) ?? (evidence ? epoch(evidence.t0) : null);
  const t1 = epoch(row.last_ts) ?? epoch(row.t1) ?? (evidence ? epoch(evidence.t1) : null);

  /** @type {LineageQuery} */
  const query = {};
  if (src) query.src = src;
  if (dst) query.dst = dst;
  if (proto && (sport != null || dport != null)) {
    query.proto = proto;
    if (sport != null) query.sport = sport;
    if (dport != null) query.dport = dport;
  }
  if (t0 != null) query.t0 = t0;
  if (t1 != null) query.t1 = t1;
  if (frames) query.frames = frames;
  if (uid && log) {
    query.uid = uid;
    query.log = log;
  }
  const canExport = Boolean(
    query.frames || query.src || query.dst || query.sport != null || query.dport != null || query.t0 != null || query.t1 != null,
  );
  if (!canExport && !query.uid) return null;
  return { query, canExport };
}

/**
 * Build a lineage request from a saved flow or evidence row.
 *
 * Detector evidence is stored as the row `context` (a detection, a list of them, or a
 * chunk `{locator, data}`). A list uses the first entry that yields a validated query.
 * Indicator strings are not turned into filters.
 *
 * @param {unknown} record
 * @returns {{ query: LineageQuery, canExport: boolean } | null}
 */
export function lineageQueryFromRecord(record) {
  const direct = queryFromFields(record);
  if (direct) return direct;
  const payload = contextPayload(record);
  if (Array.isArray(payload)) {
    for (const item of payload) {
      const built = queryFromFields(item);
      if (built) return built;
    }
    return null;
  }
  return queryFromFields(payload);
}
