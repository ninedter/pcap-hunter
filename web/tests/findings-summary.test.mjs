import assert from "node:assert/strict";
import test from "node:test";

import { normalizeSeverity, summarizeFindings } from "../src/features/findings/findingsSummary.js";

test("findings group by severity in a fixed order and by detector busiest first", () => {
  const summary = summarizeFindings([
    { detector: "beacon", severity: "high" },
    { detector: "beacon", severity: "medium" },
    { detector: "dns", severity: "LOW" },
    { detector: "tls", severity: "critical" },
    { severity: "unexpected" },
  ]);
  assert.equal(summary.total, 5);
  assert.deepEqual(summary.bySeverity, [
    { severity: "critical", count: 1 },
    { severity: "high", count: 1 },
    { severity: "medium", count: 1 },
    { severity: "low", count: 1 },
    { severity: "info", count: 1 },
  ]);
  assert.deepEqual(summary.byDetector.map((row) => [row.detector, row.count, row.worst]), [
    ["beacon", 2, "high"],
    ["tls", 1, "critical"],
    ["dns", 1, "low"],
    ["Unknown detector", 1, "info"],
  ]);
  assert.equal(normalizeSeverity("Informational"), "info");
  assert.deepEqual(summarizeFindings([]), { total: 0, bySeverity: [], byDetector: [] });
});
