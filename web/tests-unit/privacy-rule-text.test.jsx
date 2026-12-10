import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { InvestigateScreen } from "../src/features/investigate/InvestigateScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { RULE_METADATA_REDACTED, resetPrivacyRegistry } from "../src/privacy.js";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage, evidenceRecord } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderScreen } from "./render.jsx";

// The re-review's synthetic analyst note on an ATT&CK hypothesis and description in a custom YARA rule.
const TECHNIQUE_NOTE = "Private technique memo near 25.05, 121.53.";
const RULE_DESCRIPTION = "Local rule description near 48.8566, 2.3522.";
// A custom metadata key and its value, which privacy view withholds too.
const CUSTOM_META = { site_contact_note: "Ask the Lyon office before sharing" };
const NOTE_FRAGMENTS = ["Private technique memo", "25.05", "121.53"];
const RULE_FRAGMENTS = ["Local rule description", "48.8566", "2.3522", "site_contact_note", "Lyon office"];

const technique = {
  technique_id: "T1071.001", technique_name: "Web Protocols", tactic: "command-and-control", confidence: 0.7,
  evidence: ["Beaconing detected with score 0.91"], analytic_id: null, data_components: ["Network Traffic Flow"],
  limitations: ["Network evidence only."], references: [], disposition: "confirmed", analyst_note: TECHNIQUE_NOTE,
};
const yaraMatch = {
  rule_name: "Local_Beacon_Config", rule_tags: ["suspicious", "local"],
  meta: { description: RULE_DESCRIPTION, severity: 3, ...CUSTOM_META },
  strings: [{ offset: 12, identifier: "$cfg", data: "6265616b6f6e" }], file_path: "/srv/carved/payload.bin", file_hash: "",
};
const yaraResults = {
  scanned: 2, matched: 1, errors: 0, rule_count: 4, yara_available: true, by_severity: { high: 1, clean: 1 },
  results: [{ file_path: "/srv/carved/payload.bin", severity: "high", has_matches: true, matches: [yaraMatch] }],
};

/** A completed analysis whose saved ATT&CK mapping carries an analyst note and whose YARA match carries rule metadata. */
function savedAnalysis() {
  return completedAnalysis({
    dashboard: { attack_mapping: { overall_severity: "high", tactics_summary: { "command-and-control": 1 }, techniques: [technique] }, yara_results: yaraResults },
  });
}

/** The saved evidence records for the same sections, as the evidence API returns them. */
function serveEvidence(call) {
  if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
  const kind = new URL(call.url, "http://127.0.0.1").searchParams.get("kind");
  return jsonResponse(evidencePage({ items: kind === "flows" ? [] : [
    evidenceRecord({ id: "ev-attack", type: "attack_mapping", value: "techniques", context: [technique], severity: "observed" }),
    evidenceRecord({ id: "ev-yara", type: "yara", value: "results", context: yaraResults.results, severity: "observed" }),
  ] }));
}

let downloads;

beforeEach(() => {
  resetPrivacyRegistry();
  downloads = [];
  let pending = null;
  vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
    pending = blob;
    return "blob:privacy-test";
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function recordDownload() {
    if (this.download && pending) downloads.push({ name: this.download, blob: pending });
    pending = null;
  });
});

afterEach(() => vi.restoreAllMocks());

async function downloaded(name) {
  await waitFor(() => expect(downloads.map((item) => item.name)).toContain(name));
  const text = await downloads.find((item) => item.name === name).blob.text();
  downloads = downloads.filter((item) => item.name !== name);
  return text;
}

function expectAbsent(text, fragments, label) {
  for (const fragment of fragments) expect(text.includes(fragment), `${label} contains ${fragment}`).toBe(false);
}

function exportCard(title) {
  return /** @type {HTMLElement} */ (screen.getByRole("heading", { name: title }).closest("article"));
}

async function exportDashboard() {
  const view = await renderScreen(DashboardScreen, {}, savedAnalysis(), serveEvidence);
  await view.user.click(screen.getByRole("button", { name: "Export dashboard" }));
  const text = await downloaded("pcap-hunter-dashboard.json");
  view.unmount();
  return text;
}

async function exportTechniqueEvidence() {
  const view = await renderScreen(InvestigateScreen, { subPage: "mitre-attack", onOpenTrafficView: vi.fn() }, savedAnalysis(), serveEvidence);
  await view.user.click(screen.getByRole("tab", { name: "Exports" }));
  await view.user.click(within(exportCard("Technique evidence JSON")).getByRole("button", { name: /Download/ }));
  const text = await downloaded("pcap-hunter-attack-evidence.json");
  view.unmount();
  return text;
}

async function exportAnalysisEvidence() {
  const view = await renderScreen(ReportsScreen, { subPage: "exports" }, savedAnalysis(), serveEvidence);
  await view.user.click(within(exportCard("Analysis evidence · JSON")).getByRole("button", { name: /Download/ }));
  const text = await downloaded("pcap-hunter-evidence.json");
  view.unmount();
  return text;
}

describe("privacy view withholds analyst notes and rule metadata from downloads", () => {
  beforeEach(() => window.history.replaceState(null, "", "/dashboard?privacy=1"));

  it("withholds the ATT&CK analyst note from Export dashboard and keeps the hypothesis", async () => {
    const text = await exportDashboard();
    expectAbsent(text, NOTE_FRAGMENTS, "Dashboard JSON");
    const [saved] = JSON.parse(text).dashboard.attack_mapping.techniques;
    expect(saved).toMatchObject({ technique_id: "T1071.001", disposition: "confirmed", confidence: 0.7, analyst_note: "[NOTE REDACTED]" });
  });

  it("withholds the ATT&CK analyst note from the Technique evidence JSON", async () => {
    window.history.replaceState(null, "", "/investigate/mitre-attack?privacy=1");
    const text = await exportTechniqueEvidence();
    expectAbsent(text, NOTE_FRAGMENTS, "Technique evidence JSON");
    const [saved] = JSON.parse(text).techniques;
    expect(saved).toMatchObject({ technique_id: "T1071.001", disposition: "confirmed", confidence: 0.7, analyst_note: "[NOTE REDACTED]" });
    expectAbsent(document.body.textContent || "", NOTE_FRAGMENTS, "MITRE ATT&CK page");
  });

  it("withholds custom YARA rule metadata from Export dashboard and keeps the rule name, tags and match counts", async () => {
    const text = await exportDashboard();
    expectAbsent(text, RULE_FRAGMENTS, "Dashboard JSON");
    const { yara_results: yara } = JSON.parse(text).dashboard;
    const [row] = yara.results;
    expect(row.matches).toHaveLength(1);
    expect(row.matches[0]).toMatchObject({ rule_name: "Local_Beacon_Config", rule_tags: ["suspicious", "local"], meta: RULE_METADATA_REDACTED });
    expect({ scanned: yara.scanned, matched: yara.matched, rule_count: yara.rule_count, by_severity: yara.by_severity })
      .toEqual({ scanned: 2, matched: 1, rule_count: 4, by_severity: { high: 1, clean: 1 } });
  });

  it("withholds both from the saved evidence records in Analysis evidence JSON", async () => {
    window.history.replaceState(null, "", "/reports/exports?privacy=1");
    const text = await exportAnalysisEvidence();
    expectAbsent(text, [...NOTE_FRAGMENTS, ...RULE_FRAGMENTS], "Evidence JSON");
    const [attack, yara] = JSON.parse(text).items;
    expect(attack.context[0]).toMatchObject({ technique_id: "T1071.001", disposition: "confirmed", analyst_note: "[NOTE REDACTED]" });
    expect(yara.context[0].matches[0]).toMatchObject({ rule_name: "Local_Beacon_Config", meta: RULE_METADATA_REDACTED });
  });
});

describe("outside privacy view the note and rule metadata download as saved", () => {
  it("keeps them in Export dashboard", async () => {
    window.history.replaceState(null, "", "/dashboard");
    const { dashboard } = JSON.parse(await exportDashboard());
    expect(dashboard.attack_mapping.techniques[0].analyst_note).toBe(TECHNIQUE_NOTE);
    expect(dashboard.yara_results.results[0].matches[0].meta).toEqual({ description: RULE_DESCRIPTION, severity: 3, ...CUSTOM_META });
  });

  it("keeps the note in the Technique evidence JSON", async () => {
    window.history.replaceState(null, "", "/investigate/mitre-attack");
    expect(JSON.parse(await exportTechniqueEvidence()).techniques[0].analyst_note).toBe(TECHNIQUE_NOTE);
  });

  it("keeps both in Analysis evidence JSON", async () => {
    window.history.replaceState(null, "", "/reports/exports");
    const [attack, yara] = JSON.parse(await exportAnalysisEvidence()).items;
    expect(attack.context[0].analyst_note).toBe(TECHNIQUE_NOTE);
    expect(yara.context[0].matches[0].meta.description).toBe(RULE_DESCRIPTION);
  });
});
