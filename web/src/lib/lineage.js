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

/** @typedef {{ query: LineageQuery, canExport: boolean, framesSampled: boolean, evidenceSampled: boolean }} LineageSelection */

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
  if (!colons || colons.length < 2 || !/^[0-9a-fA-F:.]+$/.test(value)) return null;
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
    if (typeof item !== "number" || !Number.isInteger(item) || item < 1 || item > 0xffffffff) continue;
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
 * @param {Record<string, unknown> | null} evidence
 * @returns {LineageSelection | null}
 */
function queryFromFields(record, evidence) {
  const row = isRecord(record) ? record : null;
  if (!row) return null;
  const sidecar = isRecord(row.lineage) ? row.lineage : null;
  const source = evidence?.source ?? row.source;
  const sourceLog = typeof source === "string"
    ? source.startsWith("zeek:") ? source.slice(5) : LOG_BY_SOURCE[source] ?? (source === "flow" ? "conn.log" : null)
    : null;
  const src = ipAddress(evidence?.src) || ipAddress(row.src);
  const dst = ipAddress(evidence?.dst) || ipAddress(row.dst);
  const protoValue = sidecar?.transport ?? row.transport ?? row.proto;
  const protoText = typeof protoValue === "string" ? protoValue.toLowerCase() : "";
  const proto = protoText === "tcp" || protoText === "udp" ? protoText : null;
  const sport = portNumber(row.sport);
  const dport = portNumber(row.dport);
  const frames = frameNumbers(evidence?.frames) || frameNumbers(sidecar?.frames ?? row.frames);
  const uid = cleanUid(evidence?.uid ?? sidecar?.uid ?? row.uid);
  const log = zeekLog(sourceLog) ?? zeekLog(row.log) ?? (sidecar?.uid ? "conn.log" : null);
  const t0 = epoch(evidence?.t0) ?? epoch(row.first_ts) ?? epoch(row.t0);
  const t1 = epoch(evidence?.t1) ?? epoch(row.last_ts) ?? epoch(row.t1);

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
  return {
    query,
    canExport,
    framesSampled: Boolean(frames && sidecar?.frames_sampled === true),
    evidenceSampled: row.evidence_sampled === true,
  };
}

/**
 * Build selectable lineage requests from one saved flow or evidence row.
 *
 * @param {unknown} record
 * @returns {LineageSelection[]}
 */
export function lineageQueriesFromRecord(record) {
  if (Array.isArray(record)) return record.flatMap(lineageQueriesFromRecord);
  if (!isRecord(record)) return [];
  const refs = record.evidence ?? record.evidence_refs;
  const selections = Array.isArray(refs) ? refs.filter(isRecord).flatMap((ref) => queryFromFields(record, ref) ?? []) : [];
  const context = isRecord(record.context) ? record.context : null;
  const fileUids = record.type === "files" && typeof context?.locator === "string" && /\/conn_uids(?:\/\d+)?$/.test(context.locator)
    ? context.data : record.conn_uids;
  const observed = new Set(selections.filter(({ query }) => query.log === "files.log").map(({ query }) => query.uid));
  for (const raw of Array.isArray(fileUids) ? fileUids : [fileUids]) {
    const uid = cleanUid(raw);
    if (!uid || observed.has(uid)) continue;
    observed.add(uid);
    selections.push({
      query: { uid, log: "files.log" }, canExport: false, framesSampled: false, evidenceSampled: record.evidence_sampled === true,
    });
  }
  if (selections.length) {
    const unique = new Map(selections.map((selection) => [JSON.stringify(selection.query), selection]));
    return [...unique.values()];
  }
  const direct = queryFromFields(record, null);
  if (direct) return [direct];
  return lineageQueriesFromRecord(contextPayload(record) ?? record.sources);
}

/** @param {unknown} record */
export function lineageQueryFromRecord(record) {
  return lineageQueriesFromRecord(record)[0] ?? null;
}
