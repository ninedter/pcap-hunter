import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { privateCaseId, resetPrivacyRegistry } from "../src/privacy.js";
import {
  HTTP_ALERT_NAMES, REPRO_META_NUMBERS, REPRO_META_TEXT, isPart, numberDifferences, qualifiedName, qualifiedString, qualifiedTag, reassemble,
  savedEvidence, savedIdentifiers, savedRepros, savedYaraIds, total,
} from "../tests/helpers/saved-evidence.mjs";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderScreen } from "./render.jsx";

// Records written by the real EvidenceStore.prepare (tests/test_privacy_evidence_fixture.py), whole and
// split into parts: the round-5 re-review repros, and the earlier analyst and rule text fixture.
const REPROS = savedRepros();
// The follow-up repro: the case ID and the sample hash inside a longer rule name, tag and string identifier.
const YARA_IDS = savedYaraIds();
const labelled = (label, forms) => Object.fromEntries(Object.entries(forms).map(([form, saved]) => [`${label} ${form}`, saved]));
const SAVED = { ...labelled("text", savedEvidence()), ...REPROS, ...labelled("yara ids", YARA_IDS), ...labelled("identifiers", savedIdentifiers()) };
const FORMS = /** @type {const} */ (["whole", "split"]);
const SECTIONS = ["attack_mapping", "yara_results", "dns_analysis"];

const sectionsOf = (saved) => Object.fromEntries(SECTIONS.filter((key) => saved[key]).map((key) => [key, saved[key]]));

function savedAnalysis(saved) {
  return completedAnalysis({ active_case_id: saved.case_id || "case-1", dashboard: sectionsOf(saved) });
}

const serveEvidence = (saved) => (call) => {
  if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
  const kind = new URL(call.url, "http://127.0.0.1").searchParams.get("kind");
  return jsonResponse(evidencePage({ items: kind === "flows" ? [] : saved.evidence }));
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

function exportCard(title) {
  return /** @type {HTMLElement} */ (screen.getByRole("heading", { name: title }).closest("article"));
}

/** Reports → Exports: Analysis evidence · JSON and IOC inventory · CSV. */
async function exportEvidence(saved, search) {
  window.history.replaceState(null, "", `/reports/exports${search}`);
  const view = await renderScreen(ReportsScreen, { subPage: "exports" }, savedAnalysis(saved), serveEvidence(saved));
  await view.user.click(within(exportCard("Analysis evidence · JSON")).getByRole("button", { name: /Download/ }));
  const json = await downloaded("pcap-hunter-evidence.json");
  await view.user.click(within(exportCard("IOC inventory · CSV")).getByRole("button", { name: /Download/ }));
  const csv = await downloaded("pcap-hunter-iocs.csv");
  view.unmount();
  return { json, csv };
}

/** Dashboard → Export dashboard. */
async function exportDashboard(saved, search) {
  window.history.replaceState(null, "", `/dashboard${search}`);
  const view = await renderScreen(DashboardScreen, {}, savedAnalysis(saved), serveEvidence(saved));
  await view.user.click(screen.getByRole("button", { name: "Export dashboard" }));
  const text = await downloaded("pcap-hunter-dashboard.json");
  view.unmount();
  return text;
}

const contextOf = (items, type, value) => items.find((item) => item.type === type && item.value === value && !isPart(item.context)).context;

function expectAbsent(text, fragments, label) {
  for (const fragment of fragments) expect(text.includes(fragment), `${label} contains ${fragment}`).toBe(false);
}

describe.each(FORMS)("privacy view downloads of the re-review repros, records saved %s", (form) => {
  const saved = REPROS[form];
  const secrets = [saved.case_id, saved.sample_sha256, ...REPRO_META_NUMBERS, REPRO_META_TEXT];

  it("keeps rule metadata numbers, the case ID and the sample hash out of both evidence downloads", async () => {
    const { json, csv } = await exportEvidence(saved, "?privacy=1");
    expectAbsent(json, secrets, "Evidence JSON");
    expectAbsent(csv, secrets, "IOC CSV");
    const [named, ordinary] = reassemble(JSON.parse(json).items)["yara/results"][0].matches;
    expect(named.rule_name).toMatch(/^\[ID \d{2}\]$/);
    expect(named.rule_tags[0]).toMatch(/^\[HASH \d{2}\]$/);
    expect(named.rule_tags[1]).toBe("local");
    expect(named.meta).toBe("[RULE METADATA REDACTED]");
    // An ordinary rule name and its tag stay.
    expect(ordinary).toMatchObject({ rule_name: "LocalRule", rule_tags: ["suspicious"] });
    expect(csv).toContain("LocalRule");
    expect(csv).toContain("[RULE METADATA REDACTED]");
  });

  it("keeps the detector's own count names and every count in both evidence downloads", async () => {
    const { json, csv } = await exportEvidence(saved, "?privacy=1");
    const { items } = JSON.parse(json);
    expect(contextOf(items, "http", "alerts")).toEqual(contextOf(saved.evidence, "http", "alerts"));
    for (const name of HTTP_ALERT_NAMES) expect(csv).toContain(name);
    // "No Error" 5, "NO ERROR" 4 and NXDOMAIN 2 stay three counts that total 11.
    const codes = contextOf(items, "dns", "response_codes");
    expect(Object.keys(codes)).toHaveLength(3);
    expect(total(codes)).toBe(11);
    expect(codes.NXDOMAIN).toBe(2);
    // Whole count maps with counts named "locator" and "data".
    expect(contextOf(items, "dns", "query_types")).toEqual({ A: 5, AAAA: 3, locator: 1, data: 2 });
    expect(contextOf(items, "notice", "alerts")).toEqual({ locator: 1, data: 2 });
    expect(csv).not.toContain("[UNRECOGNISED VALUE REDACTED]");
  });

  it("keeps the same out of, and the same counts in, Export dashboard", async () => {
    const text = await exportDashboard(saved, "?privacy=1");
    expectAbsent(text, secrets, "Dashboard JSON");
    const { dashboard } = JSON.parse(text);
    const [named, ordinary] = dashboard.yara_results.results[0].matches;
    expect(named.rule_name).toMatch(/^\[ID \d{2}\]$/);
    // The tag that repeats the sample hash gets the token the hash field gets.
    expect(named.rule_tags).toEqual([dashboard.yara_results.results[0].file_hash, "local"]);
    expect(named.rule_tags[0]).toMatch(/^\[HASH \d{2}\]$/);
    expect(ordinary.rule_name).toBe("LocalRule");
    expect(dashboard.yara_results.warnings).toEqual(["job_deadline"]);
    expect(Object.keys(dashboard.dns_analysis.response_codes)).toHaveLength(3);
    expect(total(dashboard.dns_analysis.response_codes)).toBe(11);
    expect(dashboard.dns_analysis.query_types).toEqual({ A: 5, AAAA: 3, locator: 1, data: 2 });
    expect(numberDifferences(sectionsOf(saved), Object.fromEntries(SECTIONS.map((key) => [key, dashboard[key]])))).toEqual([]);
  });

  it("downloads the records as saved outside privacy view", async () => {
    const { json, csv } = await exportEvidence(saved, "");
    expect(JSON.parse(json).items).toEqual(saved.evidence);
    for (const text of [json, csv]) for (const secret of secrets) expect(text).toContain(secret);
    const { dashboard } = JSON.parse(await exportDashboard(saved, ""));
    expect(dashboard.yara_results).toEqual(saved.yara_results);
    expect(dashboard.dns_analysis).toEqual(saved.dns_analysis);
  });
});

describe.each(FORMS)("privacy view downloads of a longer rule name and tag holding the case ID and hash, records saved %s", (form) => {
  const saved = YARA_IDS[form];
  const secrets = [saved.case_id, saved.sample_sha256];

  it("keeps the case ID and the sample hash out of both evidence downloads, as the tokens their own fields get", async () => {
    const { json, csv } = await exportEvidence(saved, "?privacy=1");
    expectAbsent(json, secrets, "Evidence JSON");
    expectAbsent(csv, secrets, "IOC CSV");
    const [row] = reassemble(JSON.parse(json).items)["yara/results"];
    // The token the active case's ID field got in this session, and the record's own file-hash field.
    const caseToken = privateCaseId(saved.case_id);
    expect(caseToken).toMatch(/^\[ID \d{2}\]$/);
    expect(row.file_hash).toMatch(/^\[HASH \d{2}\]$/);
    const [named, plain] = row.matches;
    expect(named.rule_name).toBe(qualifiedName(caseToken));
    expect(named.rule_tags).toEqual([qualifiedTag(row.file_hash), "local"]);
    expect(named.strings[0].identifier).toBe(qualifiedString(caseToken));
    // An ordinary rule name and its tag stay.
    expect(plain).toMatchObject({ rule_name: "LocalRule", rule_tags: ["suspicious"] });
    for (const text of [qualifiedName(caseToken), qualifiedTag(row.file_hash), "LocalRule"]) expect(csv).toContain(text);
  });

  it("keeps the same out of Export dashboard, as the tokens of its case-ID and file-hash fields", async () => {
    const text = await exportDashboard(saved, "?privacy=1");
    expectAbsent(text, secrets, "Dashboard JSON");
    const { case_id: caseToken, dashboard } = JSON.parse(text);
    const [row] = dashboard.yara_results.results;
    expect(caseToken).toMatch(/^\[ID \d{2}\]$/);
    expect(row.file_hash).toMatch(/^\[HASH \d{2}\]$/);
    const [named, plain] = row.matches;
    expect(named.rule_name).toBe(qualifiedName(caseToken));
    expect(named.rule_tags).toEqual([qualifiedTag(row.file_hash), "local"]);
    expect(named.strings[0].identifier).toBe(qualifiedString(caseToken));
    expect(plain).toMatchObject({ rule_name: "LocalRule", rule_tags: ["suspicious"] });
  });

  it("downloads the longer names as saved outside privacy view", async () => {
    const { json, csv } = await exportEvidence(saved, "");
    expect(JSON.parse(json).items).toEqual(saved.evidence);
    const originals = [qualifiedName(saved.case_id), qualifiedTag(saved.sample_sha256), qualifiedString(saved.case_id)];
    for (const text of [json, csv]) for (const original of originals) expect(text).toContain(original);
    const exported = JSON.parse(await exportDashboard(saved, ""));
    expect(exported.case_id).toBe(saved.case_id);
    expect(exported.dashboard.yara_results).toEqual(saved.yara_results);
  });
});

describe("privacy view never changes a number, a total or an entry count", () => {
  it.each(Object.keys(SAVED))("in the evidence and dashboard downloads of schema-valid records (%s)", async (name) => {
    const saved = SAVED[name];
    const ordinary = JSON.parse((await exportEvidence(saved, "")).json).items;
    const shown = JSON.parse((await exportEvidence(saved, "?privacy=1")).json).items;
    expect(JSON.stringify(shown)).not.toContain("[UNRECOGNISED VALUE REDACTED]");
    expect(shown).toHaveLength(ordinary.length);
    const differences = ordinary.flatMap((record, index) => {
      const context = shown[index].context;
      if (isPart(record.context) !== isPart(context)) return [`${record.type}/${record.value}: whole and split confused`];
      if (!isPart(context)) return numberDifferences(record.context, context, `${record.type}/${record.value}`);
      const [data, shownData] = [record.context.data, context.data];
      // A fragment of a long text: its numbering is what stays.
      if (shownData && typeof shownData === "object" && "text_fragment" in shownData) return numberDifferences([data.part, data.parts], [shownData.part, shownData.parts], record.context.locator);
      return numberDifferences(data, shownData, `${record.type}/${record.value}${record.context.locator.slice(0, 24)}`);
    });
    expect(differences).toEqual([]);
    // Every count of a map saved in parts keeps a locator of its own.
    const locators = (items) => new Set(items.filter((item) => item.value === "tactics_summary" && isPart(item.context)).map((item) => item.context.locator)).size;
    expect(locators(shown)).toBe(locators(ordinary));
    expect(total(shown.filter((item) => item.value === "tactics_summary").map((item) => item.context))).toBe(total(ordinary.filter((item) => item.value === "tactics_summary").map((item) => item.context)));

    const privateDashboard = JSON.parse(await exportDashboard(saved, "?privacy=1")).dashboard;
    const ordinaryDashboard = JSON.parse(await exportDashboard(saved, "")).dashboard;
    for (const key of SECTIONS.filter((section) => saved[section])) expect(numberDifferences(ordinaryDashboard[key], privateDashboard[key], key)).toEqual([]);
  });
});
