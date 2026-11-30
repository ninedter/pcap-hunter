/**
 * Known serious contrast failures in the production UI. An exception requires
 * the scanned screen, a specific DOM element and the recorded contrast values.
 */
const SMOKE_SCREENS = ["analyze", "findings", "investigate"];

const MUTED_ON_WHITE = {
  fgColor: "#8b96aa",
  bgColor: "#ffffff",
  contrastRatio: 2.98,
  fontSize: "7.5pt (10px)",
  fontWeight: "normal",
};

const CHART_CAPTION = { ...MUTED_ON_WHITE, fontSize: "9.0pt (12px)" };

const AXE_ALLOWLIST = [
  {
    screens: SMOKE_SCREENS,
    selector: 'aside.sidebar nav[aria-label="Primary navigation"] > button[aria-current="page"] > span',
    texts: ["Analyze", "Findings", "Investigate"],
    fgColor: "#ff2d35",
    bgColor: "#fff7f7",
    contrastRatio: 3.5,
    fontSize: "11.3pt (15px)",
    fontWeight: "normal",
    reason: "Active navigation label uses the existing red token on the tinted background.",
  },
  {
    screens: SMOKE_SCREENS,
    selector: "aside.sidebar > .sidebar-foot > .system-health > div > small",
    ...MUTED_ON_WHITE,
    reason: "Sidebar version line uses the existing subtle token on white.",
  },
  {
    screens: ["analyze"],
    selector: ".analyze-layout > .upload-panel > .drop-zone > small",
    fgColor: "#8b96aa",
    bgColor: "#f9fbfd",
    contrastRatio: 2.87,
    fontSize: "8.3pt (11px)",
    fontWeight: "normal",
    reason: "Drop-zone limit hint uses the existing subtle token on the drop surface.",
  },
  {
    screens: ["analyze"],
    selector: ".analysis-setup > .panel > .panel-title + .setup-summary > div > span",
    texts: ["Profile", "Network policy", "Pipeline", "OSINT", "rDNS", "AI report", "Output"],
    ...MUTED_ON_WHITE,
    reason: "Run setup summary captions use the existing subtle token on white.",
  },
  {
    screens: ["findings"],
    selector: ".findings-screen > .risk-summary > .coverage-badge",
    fgColor: "#12934b",
    bgColor: "#ecf8f1",
    contrastRatio: 3.63,
    fontSize: "8.3pt (11px)",
    fontWeight: "bold",
    reason: "Findings coverage badge uses the existing green token on the green-tinted background.",
  },
  {
    screens: ["findings"],
    selector: ".findings-screen .recommended-list > .recommended-row:first-child > button.primary",
    texts: ["Review coverage"],
    fgColor: "#ffffff",
    bgColor: "#ff2d35",
    contrastRatio: 3.69,
    fontSize: "9.8pt (13px)",
    fontWeight: "bold",
    reason: "The Findings Review coverage button uses white text on the red background.",
  },
  {
    screens: ["findings"],
    selector: ".findings-screen .traffic-card > .chart-panel:nth-child(2) > .chart-heading > span",
    texts: ["By total bytes"],
    ...CHART_CAPTION,
    reason: "Top talkers caption uses the existing subtle token on white.",
  },
  {
    screens: ["findings"],
    selector: ".findings-screen .traffic-card > .timeline-panel > .chart-heading > span",
    texts: ["Flows per minute"],
    ...CHART_CAPTION,
    reason: "Traffic over time caption uses the existing subtle token on white.",
  },
];

export async function allowlistedContrastNode(violation, node, screen, page) {
  if (violation.id !== "color-contrast" || violation.impact !== "serious") return false;
  const [target] = node.target;
  if (node.target.length !== 1 || typeof target !== "string") return false;

  const fingerprint = contrastFingerprint(node);
  const scopes = AXE_ALLOWLIST
    .filter((entry) => entry.screens.includes(screen)
      && Object.entries(fingerprint).every(([key, value]) => entry[key] === value))
    .map(({ selector, texts }) => ({ selector, texts }));
  if (!scopes.length) return false;

  // Axe can report compact targets such as ".primary". Resolve the actual
  // element and require it to be the known element in its component.
  return page.evaluate(({ target, scopes }) => {
    const matches = document.querySelectorAll(target);
    if (matches.length !== 1) return false;
    const [element] = matches;
    return scopes.some(({ selector, texts }) => element.matches(selector)
      && (!texts || texts.includes(element.textContent.trim())));
  }, { target, scopes });
}

export function contrastFingerprint(node) {
  const checks = [...(node.any || []), ...(node.all || []), ...(node.none || [])];
  const data = checks.map((check) => check.data || {}).find((item) => item.fgColor || item.contrastRatio) || {};
  const ratio = Number(data.contrastRatio);
  return {
    fgColor: data.fgColor || "",
    bgColor: data.bgColor || "",
    contrastRatio: Number.isFinite(ratio) ? Math.round(ratio * 100) / 100 : null,
    fontSize: data.fontSize || "",
    fontWeight: data.fontWeight || "",
  };
}
