// @ts-check
// Pure route table for the workbench sections and sub-pages. No DOM, window or storage access.

/** @typedef {{ id: string, label: string }} SubPage */
/** @typedef {{ id: string, label: string, placement: "main" | "foot", subPages: SubPage[] }} Section */

/** @type {Section[]} */
export const SECTIONS = [
  {
    id: "analyze",
    label: "Analyze",
    placement: "main",
    subPages: [
      { id: "upload", label: "Upload & configure" },
      { id: "run-queue", label: "Run queue" },
    ],
  },
  { id: "dashboard", label: "Dashboard", placement: "main", subPages: [] },
  {
    id: "visualizations",
    label: "Visualizations",
    placement: "main",
    subPages: [
      { id: "sankey-flow", label: "Sankey flow" },
      { id: "network-graph", label: "Network graph" },
      { id: "process-connections", label: "Process connections" },
      { id: "packet-sizes", label: "Packet sizes" },
      { id: "inter-arrival-times", label: "Inter-arrival times" },
      { id: "traffic-heatmap", label: "Traffic heatmap" },
      { id: "attack-timeline", label: "Attack timeline" },
    ],
  },
  { id: "findings", label: "Findings", placement: "main", subPages: [] },
  {
    id: "investigate",
    label: "Investigate",
    placement: "main",
    subPages: [
      { id: "evidence", label: "Evidence" },
      { id: "traffic", label: "Traffic" },
      { id: "mitre-attack", label: "MITRE ATT&CK" },
      { id: "threat-intel", label: "Threat intel" },
      { id: "raw-data", label: "Raw data" },
    ],
  },
  {
    id: "reports",
    label: "Reports",
    placement: "main",
    subPages: [
      { id: "full-report", label: "Full report" },
      { id: "ai-report", label: "AI threat report" },
      { id: "exports", label: "Exports" },
    ],
  },
  { id: "cases", label: "Cases", placement: "main", subPages: [] },
  {
    id: "settings",
    label: "Settings",
    placement: "foot",
    subPages: [
      { id: "llm", label: "LLM & reports" },
      { id: "threat-intelligence", label: "Threat intelligence" },
      { id: "analysis-pipeline", label: "Analysis pipeline" },
      { id: "tools-yara", label: "Tools & YARA" },
      { id: "map-location", label: "Map & location" },
      { id: "api-access", label: "API access" },
      { id: "agent-access", label: "Agent access" },
      { id: "data-retention", label: "Data & retention" },
      { id: "runtime-logs", label: "Runtime logs" },
    ],
  },
];

const DEFAULT_SECTION = "analyze";

/** Legacy `/dashboard#hash` anchors that moved to a visualization page. */
export const LEGACY_DASHBOARD_HASHES = {
  "sankey-flow": "sankey-flow",
  "network-graph": "network-graph",
  "process-connections": "process-connections",
  "attack-timeline": "attack-timeline",
  "packet-size-histogram": "packet-sizes",
  "inter-arrival-histogram": "inter-arrival-times",
  "traffic-heatmap": "traffic-heatmap",
  "dashboard-deep-dives": "sankey-flow",
};

/** Hashes that stay on the Dashboard page. */
const DASHBOARD_HASHES = new Set(["world-flow-map", "top-10-analysis"]);

/** Old `history.state.investigateTab` values mapped to Investigate sub-page ids. */
const LEGACY_INVESTIGATE_TABS = {
  evidence: "evidence",
  traffic: "traffic",
  mitre: "mitre-attack",
  intel: "threat-intel",
  raw: "raw-data",
};

/** @param {string} id @returns {Section | null} */
export function getSection(id) {
  return SECTIONS.find((section) => section.id === id) || null;
}

/** @param {string} sectionId @returns {string | null} */
export function defaultSubPage(sectionId) {
  return getSection(sectionId)?.subPages[0]?.id ?? null;
}

/** @param {string | undefined | null} search */
function normaliseSearch(search) {
  const raw = String(search || "").replace(/^\?/, "");
  return raw ? `?${raw}` : "";
}

/**
 * @param {string} section
 * @param {string | null} [subPage]
 * @param {string} [search]
 */
export function buildRoutePath(section, subPage = null, search = "") {
  const sub = subPage ?? defaultSubPage(section);
  return `/${section}${sub ? `/${sub}` : ""}${normaliseSearch(search)}`;
}

/** @param {string} target @returns {{ section: string, subPage: string | null }} */
export function splitTarget(target) {
  const [section, ...rest] = String(target || "").split("/");
  return { section, subPage: rest.length ? rest.join("/") : null };
}

/**
 * @param {string} pathname
 * @param {string} [search]
 * @param {string} [hash]
 * @param {Record<string, any> | null} [state]
 * @returns {{ section: string, subPage: string | null, redirect: string | null }}
 */
export function parseRoute(pathname, search = "", hash = "", state = null) {
  const rawParams = new URLSearchParams(String(search || "").replace(/^\?/, ""));
  const legacyView = rawParams.get("view");
  const hasLegacyView = rawParams.has("view");
  if (hasLegacyView) {
    // The legacy `view` param never survives a redirect; other params are kept.
    rawParams.delete("view");
    search = rawParams.toString();
  }
  const segments = String(pathname || "").split("/").filter(Boolean);
  // Trailing or doubled slashes name the same page; they are redirected to the canonical path.
  const tidy = pathname === `/${segments.join("/")}`;
  const requested = segments[0] || "";
  const section = getSection(requested);
  const canonical = (/** @type {string} */ id, /** @type {string | null} */ sub, query = search, keepHash = "") => ({
    section: id,
    subPage: sub,
    redirect: `${buildRoutePath(id, sub, query)}${keepHash}`,
  });
  // A valid URL is served as it is, unless its path is untidy or it still carries the legacy `view` param.
  const valid = (/** @type {string} */ id, /** @type {string | null} */ sub, keepHash = "") =>
    hasLegacyView || !tidy ? canonical(id, sub, search, keepHash) : { section: id, subPage: sub, redirect: null };

  if (!section) {
    const sub = !requested && legacyView === "runs" ? "run-queue" : defaultSubPage(DEFAULT_SECTION);
    return canonical(DEFAULT_SECTION, sub);
  }

  const hashId = String(hash || "").replace(/^#/, "");
  if (section.id === "dashboard") {
    const legacy = Object.hasOwn(LEGACY_DASHBOARD_HASHES, hashId) ? LEGACY_DASHBOARD_HASHES[hashId] : null;
    if (legacy) return canonical("visualizations", legacy);
    const anchor = DASHBOARD_HASHES.has(hashId) ? `#${hashId}` : "";
    if (segments.length > 1) return canonical("dashboard", null, search, anchor);
    return valid("dashboard", null, anchor);
  }

  if (section.id === "analyze" && segments.length === 1) {
    if (legacyView === "runs") return canonical("analyze", "run-queue");
  }

  if (!section.subPages.length) {
    if (segments.length > 1) return canonical(section.id, null);
    return valid(section.id, null);
  }

  const requestedSub = segments[1] || "";
  if (segments.length === 2 && section.subPages.some((page) => page.id === requestedSub)) {
    return valid(section.id, requestedSub);
  }

  let target = defaultSubPage(section.id);
  if (section.id === "investigate" && segments.length === 1) {
    const tab = state?.investigateTab;
    if (typeof tab === "string" && Object.hasOwn(LEGACY_INVESTIGATE_TABS, tab)) target = LEGACY_INVESTIGATE_TABS[tab];
  }
  return canonical(section.id, target);
}
