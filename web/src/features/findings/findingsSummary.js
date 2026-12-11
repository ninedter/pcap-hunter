// Pure grouping for the Findings overview chart.

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_COLORS = {
  critical: "#b4232a",
  high: "#e5484d",
  medium: "#f0a326",
  low: "#3d9bea",
  info: "#94a3b8",
};

export function normalizeSeverity(value) {
  const text = String(value || "").trim().toLowerCase();
  if (text === "informational") return "info";
  return SEVERITY_ORDER.includes(text) ? text : "info";
}

const rank = (severity) => SEVERITY_ORDER.indexOf(normalizeSeverity(severity));

/**
 * Counts by severity (fixed order, empty buckets dropped) and by detector (busiest first,
 * each with its worst severity).
 * @param {Array<{severity?: string, detector?: string}>} findings
 */
export function summarizeFindings(findings = []) {
  const severity = new Map();
  const detectors = new Map();
  for (const finding of findings || []) {
    const level = normalizeSeverity(finding?.severity);
    severity.set(level, (severity.get(level) || 0) + 1);
    const name = String(finding?.detector || "Unknown detector");
    const current = detectors.get(name) || { detector: name, count: 0, worst: "info" };
    current.count += 1;
    if (rank(level) < rank(current.worst)) current.worst = level;
    detectors.set(name, current);
  }
  return {
    total: (findings || []).length,
    bySeverity: SEVERITY_ORDER.filter((level) => severity.has(level)).map((level) => ({ severity: level, count: severity.get(level) })),
    byDetector: [...detectors.values()].sort((a, b) => b.count - a.count || rank(a.worst) - rank(b.worst) || a.detector.localeCompare(b.detector)),
  };
}
