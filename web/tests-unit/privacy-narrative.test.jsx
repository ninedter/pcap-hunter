import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { InvestigateScreen } from "../src/features/investigate/InvestigateScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { NARRATIVE_REDACTED, resetPrivacyRegistry } from "../src/privacy.js";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage, evidenceRecord } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderScreen } from "./render.jsx";

// Synthetic positions in a saved narrative, written the ways the re-review showed a pattern misses.
const DECIMAL = "From 25.0478°N, 121.5319°E packets reached the collector.";
const DEGREES_MINUTES = "From 25°02.87′N, 121°31.91′E packets reached the collector.";
const REPORT = `## Summary\n\n${DECIMAL}\n\n${DEGREES_MINUTES}\n`;
const NARRATIVE_FRAGMENTS = ["25.0478", "121.5319", "25°02.87", "121°31.91", "reached the collector"];

/** A completed analysis whose saved narrative, AI summary and claim all quote the positions. */
function narrativeAnalysis() {
  return completedAnalysis({
    dashboard: {
      report: REPORT,
      llm_report: {
        schema_version: 1, snapshot_id: "snap-1", outcome: "resolved", prompted_evidence_count: 1, dropped_claims: 0,
        summary: DECIMAL,
        claims: [{
          statement: DEGREES_MINUTES, severity: "high", confidence: "medium", techniques: ["T1071"], evidence_ids: ["ev-1"],
          evidence: [{ id: "ev-1", type: "ip", value: "203.0.113.10", investigate_url: "/investigate?evidence_id=ev-1" }],
        }],
      },
    },
  });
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
  return downloads.find((item) => item.name === name).blob.text();
}

function expectNoNarrative(text, label) {
  for (const fragment of NARRATIVE_FRAGMENTS) expect(text.includes(fragment), `${label} contains ${fragment}`).toBe(false);
}

function exportCard(title) {
  return /** @type {HTMLElement} */ (screen.getByRole("heading", { name: title }).closest("article"));
}

describe("privacy view withholds narrative prose", () => {
  it("hides the narrative and claim text on the AI report page and withholds the Markdown download", async () => {
    window.history.replaceState(null, "", "/reports/ai-report?privacy=1");
    const { user, show } = await renderScreen(ReportsScreen, { subPage: "ai-report" }, narrativeAnalysis());
    const report = /** @type {HTMLElement} */ (document.querySelector(".report-document"));
    expect(await within(report).findByText("The AI narrative is hidden in privacy view.")).toBeVisible();
    expect(within(report).getByText("Claim statements and citation details are hidden in privacy view.")).toBeVisible();
    // Structured, already-sanitised report data stays.
    expect(report).toHaveTextContent("Evidence citations resolved");
    expect(report.textContent).not.toContain(NARRATIVE_REDACTED);
    expectNoNarrative(document.body.textContent || "", "AI report page");

    show("exports");
    const markdown = exportCard("Markdown investigation report");
    expect(markdown).toHaveTextContent("The saved narrative is hidden in privacy view.");
    const download = within(markdown).getByRole("button", { name: /Download/ });
    expect(download).toBeDisabled();
    await user.click(download);
    expect(downloads).toEqual([]);
    expect(exportCard("PDF report with dashboard")).toHaveTextContent("hidden in privacy view");
  });

  it("exports a privacy-view dashboard without the narrative but with the report's structure", async () => {
    window.history.replaceState(null, "", "/dashboard?privacy=1");
    const { user } = await renderScreen(DashboardScreen, {}, narrativeAnalysis());
    await user.click(screen.getByRole("button", { name: "Export dashboard" }));

    const text = await downloaded("pcap-hunter-dashboard.json");
    expectNoNarrative(text, "Dashboard JSON");
    const { dashboard } = JSON.parse(text);
    expect(dashboard.report).toBe(NARRATIVE_REDACTED);
    expect(dashboard.llm_report.summary).toBe(NARRATIVE_REDACTED);
    expect(dashboard.llm_report.claims[0]).toMatchObject({ statement: NARRATIVE_REDACTED, severity: "high", confidence: "medium", techniques: ["T1071"] });
    expect(dashboard.llm_report.claims[0].evidence[0].value).toMatch(/^\[IP \d{2}\]$/);
    expect(dashboard.llm_report.outcome).toBe("resolved");
    expect(dashboard.packets).toBe(128);
  });

  it("says no narrative was generated when there is none, as outside privacy view", async () => {
    window.history.replaceState(null, "", "/reports/ai-report?privacy=1");
    await renderScreen(ReportsScreen, { subPage: "ai-report" }, completedAnalysis({ dashboard: { report: "", egress: null } }));
    const report = /** @type {HTMLElement} */ (document.querySelector(".report-document"));
    expect(await within(report).findByText(/^No AI narrative has been generated/)).toBeVisible();
    expect(within(report).queryByText("The AI narrative is hidden in privacy view.")).not.toBeInTheDocument();
  });
});

describe("outside privacy view the narrative is unchanged", () => {
  it("shows the narrative and claims on the AI report page and downloads it as written", async () => {
    window.history.replaceState(null, "", "/reports/ai-report");
    const { user, show } = await renderScreen(ReportsScreen, { subPage: "ai-report" }, narrativeAnalysis());
    const report = /** @type {HTMLElement} */ (document.querySelector(".report-document"));
    expect(await within(report).findByText(DECIMAL)).toBeVisible();
    expect(within(report).getByText(DEGREES_MINUTES, { selector: "p" })).toBeVisible();
    expect(within(report).getByText(DEGREES_MINUTES, { selector: "strong" })).toBeVisible();
    expect(within(report).queryByText(/hidden in privacy view/)).not.toBeInTheDocument();

    show("exports");
    const download = within(exportCard("Markdown investigation report")).getByRole("button", { name: /Download/ });
    expect(download).toBeEnabled();
    await user.click(download);
    expect(await downloaded("pcap-hunter-report.md")).toBe(REPORT);
  });

  it("exports the dashboard with the narrative as written", async () => {
    window.history.replaceState(null, "", "/dashboard");
    const { user } = await renderScreen(DashboardScreen, {}, narrativeAnalysis());
    await user.click(screen.getByRole("button", { name: "Export dashboard" }));

    const { dashboard } = JSON.parse(await downloaded("pcap-hunter-dashboard.json"));
    expect(dashboard.report).toBe(REPORT);
    expect(dashboard.llm_report.summary).toBe(DECIMAL);
    expect(dashboard.llm_report.claims[0].statement).toBe(DEGREES_MINUTES);
  });
});

it("replaces a whole email address with one token on the Evidence page and in both JSON downloads", async () => {
  const CONTEXT = "SMTP MAIL FROM april@lon01.example.org";
  const REDACTED = "SMTP MAIL FROM [EMAIL 01]";
  const bootstrap = completedAnalysis({
    dashboard: {
      evidence: [{ value: "203.0.113.10", type: "IP", context: CONTEXT, status: "Review", source: "tiny.pcap", hostname: null }],
      evidence_total: 1,
    },
  });
  const serveEvidence = (call) => {
    if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
    const kind = new URL(call.url, "http://127.0.0.1").searchParams.get("kind");
    return jsonResponse(evidencePage({ items: kind === "flows" ? [] : [evidenceRecord({ context: CONTEXT })] }));
  };
  const expectWholeToken = (text, label) => {
    for (const fragment of ["april", "lon01", "example.org", "[COORDINATES]"]) expect(text.includes(fragment), `${label} contains ${fragment}`).toBe(false);
  };

  window.history.replaceState(null, "", "/investigate/evidence?privacy=1");
  const evidence = await renderScreen(InvestigateScreen, { subPage: "evidence", onOpenTrafficView: vi.fn() }, bootstrap, serveEvidence);
  expect(await screen.findByText(REDACTED)).toBeVisible();
  expectWholeToken(document.body.textContent || "", "Evidence page");
  evidence.unmount();

  window.history.replaceState(null, "", "/dashboard?privacy=1");
  const dashboard = await renderScreen(DashboardScreen, {}, bootstrap, serveEvidence);
  await dashboard.user.click(screen.getByRole("button", { name: "Export dashboard" }));
  const dashboardJson = await downloaded("pcap-hunter-dashboard.json");
  expectWholeToken(dashboardJson, "Dashboard JSON");
  expect(JSON.parse(dashboardJson).dashboard.evidence[0].context).toBe(REDACTED);
  dashboard.unmount();

  window.history.replaceState(null, "", "/reports/exports?privacy=1");
  const reports = await renderScreen(ReportsScreen, { subPage: "exports" }, bootstrap, serveEvidence);
  await reports.user.click(within(exportCard("Analysis evidence · JSON")).getByRole("button", { name: /Download/ }));
  const evidenceJson = await downloaded("pcap-hunter-evidence.json");
  expectWholeToken(evidenceJson, "Evidence JSON");
  expect(JSON.parse(evidenceJson).items[0].context).toBe(REDACTED);
});

it("preserves pipeline warning codes in Dashboard JSON and evidence JSON", async () => {
  const warnings = ["dns_analysis_failed", "http_analysis_failed", "http_analysis_truncated", "job_deadline"];
  const bootstrap = completedAnalysis({ dashboard: { warnings } });
  const serve = (call) => call.url.includes("/evidence")
    ? jsonResponse({ ...evidencePage({ items: [] }), warnings }) : undefined;

  window.history.replaceState(null, "", "/dashboard?privacy=1");
  const dashboard = await renderScreen(DashboardScreen, {}, bootstrap);
  await dashboard.user.click(screen.getByRole("button", { name: "Export dashboard" }));
  const dashboardJson = JSON.parse(await downloaded("pcap-hunter-dashboard.json"));
  dashboard.unmount();

  window.history.replaceState(null, "", "/reports/exports?privacy=1");
  const reports = await renderScreen(ReportsScreen, { subPage: "exports" }, bootstrap, serve);
  await reports.user.click(within(exportCard("Analysis evidence · JSON")).getByRole("button", { name: /Download/ }));
  const evidenceJson = JSON.parse(await downloaded("pcap-hunter-evidence.json"));
  expect.soft(dashboardJson.dashboard.warnings).toEqual(warnings);
  expect(evidenceJson.warnings).toEqual(warnings);
});
