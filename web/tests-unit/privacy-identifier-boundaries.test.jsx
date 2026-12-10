import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { privateCaseId, resetPrivacyRegistry } from "../src/privacy.js";
import { identifiersOf, identifiersShown, joined, numberDifferences, reassemble, savedIdentifiers } from "../tests/helpers/saved-evidence.mjs";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderScreen, renderWorkbench } from "./render.jsx";

// Records written by the real EvidenceStore.prepare (tests/test_privacy_evidence_fixture.py), whole, split
// into parts and with the scan's two files in the other order, with the findings the detector adapters
// wrote for them. Every string joins the case ID or a file hash to other text by an underscore or a letter.
const SAVED = savedIdentifiers();
const FORMS = /** @type {const} */ (["whole", "split", "reversed"]);
const SECTIONS = ["yara_results", "dns_analysis"];
const HASH_TOKEN = /^\[HASH \d{2}\]$/;

const sectionsOf = (saved) => Object.fromEntries(SECTIONS.map((key) => [key, saved[key]]));
const savedAnalysis = (saved) => completedAnalysis({ active_case_id: saved.case_id, dashboard: sectionsOf(saved) });

const serve = (saved) => (call) => {
  if (call.method !== "GET") return undefined;
  if (call.url.includes("/findings")) return jsonResponse({ findings: saved.findings });
  if (!call.url.includes("/evidence")) return undefined;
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

/** The bytes of a download, read as text. */
async function downloaded(name) {
  await waitFor(() => expect(downloads.map((item) => item.name)).toContain(name));
  const text = await downloads.find((item) => item.name === name).blob.text();
  downloads = downloads.filter((item) => item.name !== name);
  return text;
}

const exportCard = (title) => /** @type {HTMLElement} */ (screen.getByRole("heading", { name: title }).closest("article"));

/** Reports → Exports: Analysis evidence · JSON and IOC inventory · CSV. */
async function exportEvidence(saved, search) {
  window.history.replaceState(null, "", `/reports/exports${search}`);
  const view = await renderScreen(ReportsScreen, { subPage: "exports" }, savedAnalysis(saved), serve(saved));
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
  const view = await renderScreen(DashboardScreen, {}, savedAnalysis(saved), serve(saved));
  await view.user.click(screen.getByRole("button", { name: "Export dashboard" }));
  const text = await downloaded("pcap-hunter-dashboard.json");
  view.unmount();
  return text;
}

/** The whole text of a page of the workbench, once `ready` is on it. */
async function pageText(saved, path, ready) {
  window.history.replaceState(null, "", path);
  await renderWorkbench(savedAnalysis(saved), serve(saved));
  await ready();
  const text = document.body.textContent;
  cleanup();
  return text;
}

const findingsPage = (saved, search) => pageText(saved, `/findings${search}`, () => screen.findAllByRole("heading", { level: 3, name: /^YARA match/ }));
const evidencePageText = (saved, search) => pageText(saved, `/investigate/evidence${search}`, () => screen.findByText(/^seen_in_/));

/** The token of a file's hash field in a sanitised list of scan results, by the digest saved there. */
const fileToken = (saved, rows) => (digest) => rows[saved.yara_results.results.findIndex((row) => row.file_hash === digest)].file_hash;

describe.each(FORMS)("privacy view of identifiers joined to other text, records saved %s", (form) => {
  const saved = SAVED[form];

  it("keeps every case ID and file hash out of both evidence downloads, as the tokens their own fields get", async () => {
    const { json, csv } = await exportEvidence(saved, "?privacy=1");
    expect(identifiersShown(json, saved), "Evidence JSON").toEqual([]);
    expect(identifiersShown(csv, saved), "IOC CSV").toEqual([]);
    const { items } = JSON.parse(json);
    const records = reassemble(items);
    const caseToken = privateCaseId(saved.case_id);
    const token = fileToken(saved, records["yara/results"]);
    const [first, second] = [token(saved.sample_sha256), token(saved.second_sha256)];
    const [file] = records["files/records"];
    for (const value of [first, second, file.md5, file.sha1]) expect(value).toMatch(HASH_TOKEN);
    expect(new Set([first, second, file.md5, file.sha1]).size).toBe(4);
    expect([file.sha256, file.hash]).toEqual([first, first]);
    // One rule over two files: an MD5 no field holds is one token, and `sha256` + digest gets the second file's token.
    for (const row of records["yara/results"]) {
      const [match] = row.matches;
      expect(match.rule_name).toBe(joined.ruleName(caseToken));
      expect(match.rule_tags[0]).toMatch(HASH_TOKEN);
      expect(match.rule_tags).toEqual(joined.tags(match.rule_tags[0], second, file.sha1, saved.meta_case_id));
      expect(match.meta).toBe("[RULE METADATA REDACTED]");
    }
    // The notice message, the IOC context, the queried domain and the glued count names.
    expect(records["notice/notices"][0].msg).toBe(joined.noticeMsg(caseToken, first));
    expect(items.find((item) => item.type === "domain").context).toBe(joined.iocContext(caseToken, first));
    expect(records["dns/top_queried"][0].domain.startsWith(`x_${caseToken}_[HOST `)).toBe(true);
    const types = records["dns/query_types"];
    expect(Object.values(types)).toEqual(Object.values(saved.dns_analysis.query_types));
    expect(Object.keys(types).filter((name) => /^\[KEY \d{2}\]$/.test(name))).toHaveLength(2);
    expect(types.A).toBe(5);
    for (const text of [joined.ruleName(caseToken), `sha256${second}`, joined.noticeMsg(caseToken, first), joined.iocContext(caseToken, first)]) expect(csv).toContain(text);
  });

  it("keeps the same out of Export dashboard, with every count", async () => {
    const text = await exportDashboard(saved, "?privacy=1");
    expect(identifiersShown(text, saved), "Dashboard JSON").toEqual([]);
    const { case_id: caseToken, dashboard } = JSON.parse(text);
    const rows = dashboard.yara_results.results;
    const second = fileToken(saved, rows)(saved.second_sha256);
    expect(second).toMatch(HASH_TOKEN);
    for (const row of rows) {
      const [match] = row.matches;
      expect(match.rule_name).toBe(joined.ruleName(caseToken));
      expect(match.rule_tags[0]).toMatch(HASH_TOKEN);
      expect(match.rule_tags[1]).toBe(`sha256${second}`);
      expect(match.rule_tags[3]).toBe(`ref_${saved.meta_case_id}`);
    }
    expect(dashboard.dns_analysis.top_queried[0].domain.startsWith(`x_${caseToken}_[HOST `)).toBe(true);
    expect(Object.values(dashboard.dns_analysis.query_types)).toEqual(Object.values(saved.dns_analysis.query_types));
    expect(Object.keys(dashboard.dns_analysis.query_types).filter((name) => /^\[KEY \d{2}\]$/.test(name))).toHaveLength(2);
    expect(numberDifferences(sectionsOf(saved), Object.fromEntries(SECTIONS.map((key) => [key, dashboard[key]])))).toEqual([]);
  });

  it("keeps the same out of the Findings page, where the detectors repeat the rule name and the notice message", async () => {
    const text = await findingsPage(saved, "?privacy=1");
    expect(identifiersShown(text, saved), "Findings page").toEqual([]);
    const caseToken = privateCaseId(saved.case_id);
    expect(text).toContain(`YARA match: ${joined.ruleName(caseToken)}`);
    expect(text).toContain(`Rule ${joined.ruleName(caseToken)} matched`);
    expect(text).toMatch(new RegExp(`upload_${caseToken.replace(/[[\]]/g, "\\$&")}_\\[HASH \\d{2}\\]_done`));
  });

  it("keeps the same out of the Evidence page", async () => {
    const text = await evidencePageText(saved, "?privacy=1");
    expect(identifiersShown(text, saved), "Evidence page").toEqual([]);
    expect(text).toMatch(new RegExp(`seen_in_${privateCaseId(saved.case_id).replace(/[[\]]/g, "\\$&")}_sample_\\[HASH \\d{2}\\]`));
  });

  it("shows and downloads every identifier as saved outside privacy view", async () => {
    const { json, csv } = await exportEvidence(saved, "");
    expect(JSON.parse(json).items).toEqual(saved.evidence);
    for (const text of [json, csv]) expect(identifiersShown(text, saved)).toEqual(identifiersOf(saved));
    const exported = JSON.parse(await exportDashboard(saved, ""));
    expect(exported.case_id).toBe(saved.case_id);
    for (const key of SECTIONS) expect(exported.dashboard[key]).toEqual(saved[key]);
    const findings = await findingsPage(saved, "");
    for (const original of [`YARA match: ${joined.ruleName(saved.case_id)}`, joined.noticeMsg(saved.case_id, saved.sample_sha256)]) expect(findings).toContain(original);
    expect(await evidencePageText(saved, "")).toContain(joined.iocContext(saved.case_id, saved.sample_sha256));
  });
});
