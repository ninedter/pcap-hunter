// @ts-check
// Saved per-tab perspective for the process connections map.

import { LEVELS } from "./model.js";

/**
 * @typedef {{ x: number, y: number }} Point
 * @typedef {{
 *   order: string[],
 *   hidden: string[],
 *   expanded: Record<string, string[]>,
 *   positions: Record<string, Record<string, Point>>,
 * }} Perspective
 */

const KEY_PREFIX = "pcap-hunter.process-map.v1.";
const MAX_POSITIONS_PER_KEY = 2000;
const MAX_ORDER_KEYS = 8;
const RESERVED_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** Old workbench versions persisted endpoint identities across browser sessions. */
export function clearLegacyPerspectives() {
  try {
    const storage = window.localStorage;
    for (const key of Object.keys(storage)) {
      if (key.startsWith(KEY_PREFIX)) storage.removeItem(key);
    }
  } catch {
    // Storage can be disabled by the browser.
  }
}

/**
 * Machine ids in their given order: swapping First and Second capture puts each machine on the other side,
 * so that orientation gets its own saved view.
 * @param {string[]} machineIds
 */
export function perspectiveKey(machineIds) {
  return KEY_PREFIX + machineIds.join(":");
}

/** @param {string[]} order @param {string[]} hidden */
export function orderKey(order, hidden) {
  const visible = order.filter((level) => !hidden.includes(level));
  return visible.length ? visible.join(">") : "machine";
}

/** @returns {Perspective} */
export function defaultPerspective() {
  return { order: [...LEVELS], hidden: [], expanded: {}, positions: {} };
}

/** @param {unknown} value @returns {value is Record<string, any>} */
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** @param {unknown} list @param {boolean} fill */
function levelList(list, fill) {
  /** @type {string[]} */
  const out = [];
  if (Array.isArray(list)) {
    for (const item of list) if (LEVELS.includes(item) && !out.includes(item)) out.push(item);
  }
  if (fill) for (const level of LEVELS) if (!out.includes(level)) out.push(level);
  return out;
}

/** @param {unknown} raw @returns {Perspective} */
export function sanitizePerspective(raw) {
  const result = defaultPerspective();
  if (!isRecord(raw)) return result;
  result.order = levelList(raw.order, true);
  result.hidden = levelList(raw.hidden, false);
  if (isRecord(raw.expanded)) {
    for (const key of Object.keys(raw.expanded).filter((key) => !RESERVED_KEYS.has(key)).slice(0, MAX_ORDER_KEYS)) {
      const ids = raw.expanded[key];
      if (Array.isArray(ids)) {
        result.expanded[key] = [...new Set(ids.filter((id) => typeof id === "string"))].slice(0, MAX_POSITIONS_PER_KEY);
      }
    }
  }
  if (isRecord(raw.positions)) {
    for (const key of Object.keys(raw.positions).filter((key) => !RESERVED_KEYS.has(key)).slice(0, MAX_ORDER_KEYS)) {
      const nodes = raw.positions[key];
      if (!isRecord(nodes)) continue;
      /** @type {Record<string, Point>} */
      const kept = {};
      let count = 0;
      for (const id of Object.keys(nodes)) {
        if (count >= MAX_POSITIONS_PER_KEY) break;
        if (RESERVED_KEYS.has(id)) continue;
        const p = nodes[id];
        if (isRecord(p) && Number.isFinite(p.x) && Number.isFinite(p.y)) {
          kept[id] = { x: p.x, y: p.y };
          count += 1;
        }
      }
      result.positions[key] = kept;
    }
  }
  return result;
}

/** @param {{getItem: Function}} storage @param {string} key @returns {Perspective} */
export function loadPerspective(storage, key) {
  try {
    const text = storage.getItem(key);
    if (!text) return defaultPerspective();
    return sanitizePerspective(JSON.parse(text));
  } catch {
    return defaultPerspective();
  }
}

/** @param {{setItem: Function}} storage @param {string} key @param {Perspective} perspective */
export function savePerspective(storage, key, perspective) {
  try {
    storage.setItem(key, JSON.stringify(sanitizePerspective(perspective)));
  } catch {
    // Storage may be unavailable or full; the view simply is not remembered.
  }
}

/** @param {{removeItem: Function}} storage @param {string} key */
export function clearPerspective(storage, key) {
  try {
    storage.removeItem(key);
  } catch {
    // ignore
  }
}
