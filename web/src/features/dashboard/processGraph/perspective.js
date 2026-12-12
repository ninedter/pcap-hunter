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
// Saved views, most recently used first. Its name does not start with KEY_PREFIX, so it is never read as a view.
const INDEX_KEY = "pcap-hunter.process-map-index.v1";
/**
 * Capture-pair views kept per tab. Opening or changing a view makes it the most recent; saving one more evicts
 * the least recently used. A view holds at most MAX_ORDER_KEYS orders of MAX_POSITIONS_PER_KEY positions.
 */
export const MAX_SAVED_VIEWS = 20;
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

/**
 * @typedef {{
 *   getItem: (key: string) => string | null,
 *   setItem: (key: string, value: string) => void,
 *   removeItem: (key: string) => void,
 *   key?: (index: number) => string | null,
 *   length?: number,
 * }} ViewStorage
 */

/** Every saved view's key in the storage, in storage order. @param {ViewStorage} storage */
function storedViews(storage) {
  /** @type {string[]} */
  const keys = [];
  if (typeof storage.key !== "function" || typeof storage.length !== "number") return keys;
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (key?.startsWith(KEY_PREFIX)) keys.push(key);
  }
  return keys;
}

/** True for a saved view's key; pruning never touches any other key in the storage. @param {unknown} key */
function isViewKey(key) {
  return typeof key === "string" && key.startsWith(KEY_PREFIX);
}

/** Remove a saved view, and only a saved view. @param {ViewStorage} storage @param {string} key */
function removeView(storage, key) {
  if (isViewKey(key)) storage.removeItem(key);
}

/**
 * Saved views, most recently used first. Views the index does not list (saved before it existed) count as the
 * least recently used; listed views that are gone, and listed keys that are not views, are dropped.
 * @param {ViewStorage} storage
 */
function viewsByUse(storage) {
  /** @type {unknown} */
  let listed = [];
  try {
    listed = JSON.parse(storage.getItem(INDEX_KEY) ?? "[]");
  } catch {
    listed = [];
  }
  /** @type {string[]} */
  const order = [];
  if (Array.isArray(listed))
    for (const key of listed)
      if (isViewKey(key) && !order.includes(key) && storage.getItem(key) !== null) order.push(key);
  for (const key of storedViews(storage)) if (!order.includes(key)) order.push(key);
  return order;
}

/**
 * Make a saved view the most recently used and evict the least recently used views past the cap.
 * A view that is not saved is not added.
 * @param {ViewStorage} storage
 * @param {string} key
 * @param {number} [cap]
 */
export function touchView(storage, key, cap = MAX_SAVED_VIEWS) {
  try {
    const order = viewsByUse(storage).filter((item) => item !== key);
    if (isViewKey(key) && storage.getItem(key) !== null) order.unshift(key);
    for (const old of order.splice(Math.max(1, cap))) removeView(storage, old);
    storage.setItem(INDEX_KEY, JSON.stringify(order));
  } catch {
    // Storage may be unavailable or full; views are then simply not pruned.
  }
}

/** @param {unknown} error */
function isQuotaError(error) {
  const { name, code } = /** @type {{ name?: string, code?: number }} */ (error ?? {});
  return name === "QuotaExceededError" || name === "NS_ERROR_DOM_QUOTA_REACHED" || code === 22 || code === 1014;
}

/**
 * Remove the least recently used saved view other than `keep`. True when one was removed.
 * @param {ViewStorage} storage
 * @param {string} keep
 */
function evictOldest(storage, keep) {
  try {
    const victim = viewsByUse(storage)
      .filter((item) => item !== keep)
      .pop();
    if (!isViewKey(victim)) return false;
    removeView(storage, victim);
    return true;
  } catch {
    return false;
  }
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

/**
 * Save a view and make it the most recently used. When the storage is full, the least recently used other
 * views make room, one at a time.
 * @param {ViewStorage} storage @param {string} key @param {Perspective} perspective
 */
export function savePerspective(storage, key, perspective) {
  let text;
  try {
    text = JSON.stringify(sanitizePerspective(perspective));
  } catch {
    return;
  }
  for (;;) {
    try {
      storage.setItem(key, text);
      break;
    } catch (error) {
      // Storage may be unavailable or full; the view is then simply not remembered. Only a full storage evicts.
      if (!isQuotaError(error) || !evictOldest(storage, key)) return;
    }
  }
  touchView(storage, key);
}

/** @param {ViewStorage} storage @param {string} key */
export function clearPerspective(storage, key) {
  try {
    storage.removeItem(key);
  } catch {
    // ignore
  }
  touchView(storage, key);
}
