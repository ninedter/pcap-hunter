/**
 * Serious color-contrast nodes already present in the production UI.
 * A node is ignored only when its axe target and contrast fingerprint both
 * match an entry. Any other serious or critical node fails the smoke.
 *
 * @type {Array<{
 *   id: string,
 *   target: string[],
 *   fgColor: string,
 *   bgColor: string,
 *   contrastRatio: number,
 *   fontSize: string,
 *   fontWeight: string,
 *   reason: string,
 * }>}
 */
const MUTED_ON_WHITE = {
  fgColor: "#8b96aa",
  bgColor: "#ffffff",
  contrastRatio: 2.98,
  fontSize: "7.5pt (10px)",
  fontWeight: "normal",
};

/** Existing --subtle caption. Recorded from the bootstrap axe run. */
function mutedCaption(target, reason) {
  return { id: "color-contrast", target, ...MUTED_ON_WHITE, reason };
}

export const AXE_ALLOWLIST = [
  {
    id: "color-contrast",
    target: ['button[aria-current="page"] > span'],
    fgColor: "#ff2d35",
    bgColor: "#fff7f7",
    contrastRatio: 3.5,
    fontSize: "11.3pt (15px)",
    fontWeight: "normal",
    reason: "Active navigation label uses the existing --red token on the tinted active background.",
  },
  mutedCaption(
    ["div > small"],
    "Sidebar version line uses the existing --subtle token on white.",
  ),
  {
    id: "color-contrast",
    target: [".drop-zone > small"],
    fgColor: "#8b96aa",
    bgColor: "#f9fbfd",
    contrastRatio: 2.87,
    fontSize: "8.3pt (11px)",
    fontWeight: "normal",
    reason: "Drop-zone size hint uses the existing --subtle token on the drop surface.",
  },
  mutedCaption(
    [".setup-summary > div:nth-child(1) > span"],
    "Analyze setup caption Profile uses the existing --subtle token on white.",
  ),
  mutedCaption(
    [".setup-summary > div:nth-child(2) > span"],
    "Analyze setup caption Network policy uses the existing --subtle token on white.",
  ),
  mutedCaption(
    ["div:nth-child(3) > span"],
    "Analyze setup caption Pipeline uses the existing --subtle token on white.",
  ),
  mutedCaption(
    [".setup-summary > div:nth-child(4) > span"],
    "Analyze setup caption OSINT uses the existing --subtle token on white.",
  ),
  mutedCaption(
    ["div:nth-child(5) > span"],
    "Analyze setup caption rDNS uses the existing --subtle token on white.",
  ),
  mutedCaption(
    [".setup-summary > div:nth-child(6) > span"],
    "Analyze setup caption AI report uses the existing --subtle token on white.",
  ),
  mutedCaption(
    ["div:nth-child(7) > span"],
    "Analyze setup caption Output uses the existing --subtle token on white.",
  ),
  {
    id: "color-contrast",
    target: [".active > span"],
    fgColor: "#ff2d35",
    bgColor: "#fff7f7",
    contrastRatio: 3.5,
    fontSize: "11.3pt (15px)",
    fontWeight: "normal",
    reason: "Active navigation label on Findings uses the existing --red token on the tinted active background.",
  },
  mutedCaption(
    ["small"],
    "Sidebar version line on Findings uses the existing --subtle token on white.",
  ),
  {
    id: "color-contrast",
    target: [".coverage-badge"],
    fgColor: "#12934b",
    bgColor: "#ecf8f1",
    contrastRatio: 3.63,
    fontSize: "8.3pt (11px)",
    fontWeight: "bold",
    reason: "Findings coverage badge uses the existing --green token on --green-soft.",
  },
  {
    id: "color-contrast",
    target: [".primary"],
    fgColor: "#ffffff",
    bgColor: "#ff2d35",
    contrastRatio: 3.69,
    fontSize: "9.8pt (13px)",
    fontWeight: "bold",
    reason: "Primary button label uses white on the existing --red token.",
  },
  {
    id: "color-contrast",
    target: [".chart-panel:nth-child(2) > .chart-heading > span"],
    fgColor: "#8b96aa",
    bgColor: "#ffffff",
    contrastRatio: 2.98,
    fontSize: "9.0pt (12px)",
    fontWeight: "normal",
    reason: "Findings chart caption uses the existing --subtle token on white.",
  },
  {
    id: "color-contrast",
    target: [".timeline-panel > .chart-heading > span"],
    fgColor: "#8b96aa",
    bgColor: "#ffffff",
    contrastRatio: 2.98,
    fontSize: "9.0pt (12px)",
    fontWeight: "normal",
    reason: "Findings timeline caption uses the existing --subtle token on white.",
  },
];

/**
 * @param {{ id: string, nodes: Array<{ target: string[], any?: Array<{data?: object}>, all?: Array<{data?: object}>, none?: Array<{data?: object}> }> }} violation
 * @param {{ target: string[], any?: Array<{data?: object}>, all?: Array<{data?: object}>, none?: Array<{data?: object}> }} node
 */
export function allowlistedContrastNode(violation, node) {
  const fingerprint = contrastFingerprint(node);
  return AXE_ALLOWLIST.some((entry) => (
    entry.id === violation.id
    && sameTarget(entry.target, node.target)
    && entry.fgColor === fingerprint.fgColor
    && entry.bgColor === fingerprint.bgColor
    && entry.contrastRatio === fingerprint.contrastRatio
    && entry.fontSize === fingerprint.fontSize
    && entry.fontWeight === fingerprint.fontWeight
  ));
}

/**
 * @param {string[] | undefined} expected
 * @param {string[] | undefined} actual
 */
function sameTarget(expected, actual) {
  return JSON.stringify(expected || []) === JSON.stringify(actual || []);
}

/**
 * @param {{ any?: Array<{data?: object}>, all?: Array<{data?: object}>, none?: Array<{data?: object}> }} node
 */
export function contrastFingerprint(node) {
  const checks = [...(node.any || []), ...(node.all || []), ...(node.none || [])];
  const data = checks.map((check) => check.data || {}).find((item) => item.fgColor || item.contrastRatio) || {};
  return {
    fgColor: data.fgColor || "",
    bgColor: data.bgColor || "",
    contrastRatio: roundRatio(data.contrastRatio),
    fontSize: data.fontSize || "",
    fontWeight: data.fontWeight || "",
  };
}

function roundRatio(value) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.round(number * 100) / 100 : null;
}
