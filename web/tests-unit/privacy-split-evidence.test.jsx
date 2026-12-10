import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { InvestigateScreen } from "../src/features/investigate/InvestigateScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { resetPrivacyRegistry } from "../src/privacy.js";
import {
  CUSTOM_META_KEY, FREE_TEXT_DISPOSITION, FREE_TEXT_FRAGMENTS, RULE_DESCRIPTION, TECHNIQUE_NOTE, isPart, reassemble, savedEvidence,
} from "../tests/helpers/saved-evidence.mjs";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderScreen } from "./render.jsx";

// Records written by the real EvidenceStore.prepare (tests/test_privacy_evidence_fixture.py): the same
// ATT&CK mapping and YARA results saved whole, and saved in parts addressed by JSON Pointer.
const SAVED = savedEvidence();
const FORMS = /** @type {const} */ (["whole", "split"]);

function savedAnalysis(form) {
  const { attack_mapping, yara_results } = SAVED[form];
  return completedAnalysis({ dashboard: { attack_mapping, yara_results } });
}

const serveEvidence = (form) => (call) => {
  if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
  const kind = new URL(call.url, "http://127.0.0.1").searchParams.get("kind");
  return jsonResponse(evidencePage({ items: kind === "flows" ? [] : SAVED[form].evidence }));
};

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

function expectAbsent(text, label) {
  for (const fragment of FREE_TEXT_FRAGMENTS) expect(text.includes(fragment), `${label} contains ${fragment}`).toBe(false);
}

function exportCard(title) {
  return /** @type {HTMLElement} */ (screen.getByRole("heading", { name: title }).closest("article"));
}

/** Both downloads of Reports → Exports that are built from the saved evidence records. */
async function exportEvidence(form) {
  const view = await renderScreen(ReportsScreen, { subPage: "exports" }, savedAnalysis(form), serveEvidence(form));
  await view.user.click(within(exportCard("Analysis evidence · JSON")).getByRole("button", { name: /Download/ }));
  const json = await downloaded("pcap-hunter-evidence.json");
  await view.user.click(within(exportCard("IOC inventory · CSV")).getByRole("button", { name: /Download/ }));
  const csv = await downloaded("pcap-hunter-iocs.csv");
  view.unmount();
  return { json, csv };
}

async function exportDashboard(form) {
  const view = await renderScreen(DashboardScreen, {}, savedAnalysis(form), serveEvidence(form));
  await view.user.click(screen.getByRole("button", { name: "Export dashboard" }));
  const text = await downloaded("pcap-hunter-dashboard.json");
  view.unmount();
  return text;
}

async function exportTechniqueEvidence(form) {
  const view = await renderScreen(InvestigateScreen, { subPage: "mitre-attack", onOpenTrafficView: vi.fn() }, savedAnalysis(form), serveEvidence(form));
  await view.user.click(screen.getByRole("tab", { name: "Exports" }));
  await view.user.click(within(exportCard("Technique evidence JSON")).getByRole("button", { name: /Download/ }));
  const text = await downloaded("pcap-hunter-attack-evidence.json");
  view.unmount();
  return text;
}

describe("privacy view withholds analyst and rule text from saved evidence, whole or split into parts", () => {
  beforeEach(() => window.history.replaceState(null, "", "/reports/exports?privacy=1"));

  it.each(FORMS)("keeps it out of both evidence downloads when the records are saved %s", async (form) => {
    const { json, csv } = await exportEvidence(form);
    expectAbsent(json, `Evidence JSON (${form})`);
    expectAbsent(csv, `IOC CSV (${form})`);
    const values = reassemble(JSON.parse(json).items);
    const [first, second] = values["attack_mapping/techniques"];
    // A disposition the workbench does not offer is withheld; one it offers stays, with the hypothesis.
    expect(first).toMatchObject({ technique_id: "T1071.001", confidence: 0.7, disposition: "[DISPOSITION REDACTED]", analyst_note: "[NOTE REDACTED]" });
    expect(second).toMatchObject({ technique_id: "T1041", disposition: "confirmed", analyst_note: "[NOTE REDACTED]" });
    expect(values["yara/results"][0].matches[0]).toMatchObject({ rule_name: "Local_Beacon_Config", rule_tags: ["suspicious", "local"], meta: "[RULE METADATA REDACTED]" });
    expect(csv).toContain("[DISPOSITION REDACTED]");
    expect(csv).toContain("[RULE METADATA REDACTED]");
    expect(csv).toContain("confirmed");
  });

  it("writes the same redaction for a split record as for the whole one, locators included", async () => {
    const whole = JSON.parse((await exportEvidence("whole")).json);
    resetPrivacyRegistry();
    const split = JSON.parse((await exportEvidence("split")).json);
    expect(reassemble(split.items)).toEqual(reassemble(whole.items));
    const locators = split.items.filter((item) => isPart(item.context)).map((item) => item.context.locator);
    expect(locators).toContain("/0/disposition");
    expect(locators.filter((locator) => locator.includes("meta"))).toEqual(Array(6).fill("/0/matches/0/meta"));
    for (const locator of locators) expect(locator).toMatch(/^(?:\/(?:\d+|[a-z][a-z0-9_]*))*$/);
  });

  it.each(FORMS)("keeps it out of Export dashboard and the Technique evidence JSON (%s analysis)", async (form) => {
    window.history.replaceState(null, "", "/dashboard?privacy=1");
    const dashboardText = await exportDashboard(form);
    expectAbsent(dashboardText, "Dashboard JSON");
    const { attack_mapping: mapping, yara_results: yara } = JSON.parse(dashboardText).dashboard;
    expect(mapping.techniques.map((item) => item.disposition)).toEqual(["[DISPOSITION REDACTED]", "confirmed"]);
    expect(mapping.tactics_summary).toEqual({ "command-and-control": 2 });
    expect(yara.results[0].matches[0]).toMatchObject({ rule_name: "Local_Beacon_Config", meta: "[RULE METADATA REDACTED]" });
    expect(yara).toMatchObject({ scanned: 1, matched: 1, rule_count: 4, by_severity: { high: 1 } });

    window.history.replaceState(null, "", "/investigate/mitre-attack?privacy=1");
    const techniqueText = await exportTechniqueEvidence(form);
    expectAbsent(techniqueText, "Technique evidence JSON");
    expect(JSON.parse(techniqueText).techniques.map((item) => item.disposition)).toEqual(["[DISPOSITION REDACTED]", "confirmed"]);
    expectAbsent(document.body.textContent || "", "MITRE ATT&CK page");
  });
});

describe("outside privacy view the same records download as saved", () => {
  it.each(FORMS)("keeps the analyst and rule text in both evidence downloads (%s)", async (form) => {
    window.history.replaceState(null, "", "/reports/exports");
    const { json, csv } = await exportEvidence(form);
    expect(JSON.parse(json).items).toEqual(SAVED[form].evidence);
    for (const text of [json, csv]) {
      expect(text).toContain(FREE_TEXT_DISPOSITION);
      expect(text).toContain(TECHNIQUE_NOTE);
      expect(text).toContain(RULE_DESCRIPTION);
      expect(text).toContain(form === "split" ? "handover~1site 43.60, 1.44" : CUSTOM_META_KEY);
    }
  });

  it("keeps it in Export dashboard and the Technique evidence JSON", async () => {
    window.history.replaceState(null, "", "/dashboard");
    const { dashboard } = JSON.parse(await exportDashboard("whole"));
    expect(dashboard.attack_mapping).toEqual(SAVED.whole.attack_mapping);
    expect(dashboard.yara_results).toEqual(SAVED.whole.yara_results);
    window.history.replaceState(null, "", "/investigate/mitre-attack");
    const [first] = JSON.parse(await exportTechniqueEvidence("whole")).techniques;
    expect(first).toMatchObject({ disposition: FREE_TEXT_DISPOSITION, analyst_note: TECHNIQUE_NOTE });
  });
});
