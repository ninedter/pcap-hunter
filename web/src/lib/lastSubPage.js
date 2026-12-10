// @ts-check
// The sub-page last shown for each section in this browser tab, so a bare section link returns to it.
import { getSection } from "../routes.js";

const STORAGE_KEY = "pcap-hunter:last-subpages";

/** @param {string} section @param {unknown} subPage @returns {subPage is string} */
function isSubPage(section, subPage) {
  return typeof subPage === "string" && Boolean(getSection(section)?.subPages.some((page) => page.id === subPage));
}

/** @returns {Record<string, unknown>} */
function readAll() {
  try {
    const parsed = JSON.parse(window.sessionStorage.getItem(STORAGE_KEY) || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** @param {string} section @returns {string | null} */
export function lastSubPage(section) {
  const all = readAll();
  const value = Object.hasOwn(all, section) ? all[section] : null;
  return isSubPage(section, value) ? value : null;
}

/** @param {string} section @param {string} subPage */
export function rememberSubPage(section, subPage) {
  if (!isSubPage(section, subPage)) return;
  try {
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ ...readAll(), [section]: subPage }));
  } catch {
    // Storage may be unavailable; the section's first sub-page is used instead.
  }
}
