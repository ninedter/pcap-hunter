import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { jsonResponse } from "./fetch.js";
import { renderWorkbench, fileOf } from "./render.jsx";
import { ThreatIntelWorkspace } from "../src/features/investigate/ThreatIntelWorkspace.jsx";
import { deriveFindingsVerdict } from "../src/verdict.js";

it("explains the active severity behind a reputation alert", () => {
  const verdict = deriveFindingsVerdict({
    hasAnalysis: true,
    dashboard: { risk: "HIGH", alerts: 1, finding_counts: { high: 1 } },
  });
  expect(verdict.title).toMatch(/high.severity detector finding/i);
  expect(verdict.signals.join(" ")).not.toMatch(/indicator/);
});

it("joins coverage only to the observed indicator that was queried", async () => {
  const user = userEvent.setup();
  const ip = "198.51.100.7";
  const data = {
    evidence: [
      { type: "IP", value: ip },
      { type: "IP", value: "203.0.113.9" },
      { type: "Domain", value: "unqueried.example" },
    ],
    osint_rows: [
      { kind: "IP", value: ip, verdict: "Malicious", score: 87, providers: { AbuseIPDB: "ok", Shodan: "skipped" } },
    ],
  };
  render(<ThreatIntelWorkspace data={data} config={{}} lookupWhois={vi.fn()} />);
  expect(screen.getByRole("button", { name: /203.0.113.9/ })).toHaveTextContent("Observed only");
  const enriched = screen.getByRole("button", { name: /198.51.100.7/ });
  expect(enriched).toHaveTextContent(/AbuseIPDB · answered/);
  expect(enriched).toHaveTextContent(/Shodan.*skipped/i);
  await user.click(screen.getByRole("button", { name: "Domains" }));
  expect(screen.getByRole("button", { name: /unqueried.example/ })).toHaveTextContent("Observed only");
});

it.each(["Findings", "Dashboard", "Reports"])("names the selected capture beside the %s metrics", async (name) => {
  const hash = "ab".repeat(32);
  const data = completedAnalysis({
    capture_count: 2,
    active_capture_name: "Office traffic.pcapng",
    active_case_title: "Two-site investigation",
    dashboard: { evidence: [{ type: "Hash", value: hash, context: "Observed in capture", status: "Medium", source: "Office traffic.pcapng" }] },
  });
  const { user } = await renderWorkbench(data);
  await user.click(screen.getByRole("button", { name, exact: true }));
  await screen.findByRole("heading", { name, level: 1 }, { timeout: 8000 });
  if (name === "Reports") await user.click(screen.getByRole("tab", { name: "AI threat report" }));
  const scope = document.querySelector(name === "Reports" ? ".report-head p" : ".page-heading p");
  expect(scope).toHaveTextContent("Office traffic.pcapng");
  expect(scope).not.toHaveTextContent("2 captures");
  if (name === "Dashboard") expect(scope).toHaveTextContent("Two-site investigation");
  if (name === "Findings") {
    await user.selectOptions(screen.getByRole("combobox", { name: "Evidence type" }), "Hash");
    expect(screen.getByRole("button", { name: `Open ${hash} in the evidence workspace` })).toBeVisible();
  }
});

it("keeps names out of the private upload queue, rejection reasons and accessible names", async () => {
  window.history.replaceState(null, "", "/?privacy=1");
  const { user } = await renderWorkbench(completedAnalysis());
  const zone = screen.getByRole("button", { name: /Drop PCAP or PCAPNG/ });
  fireEvent.drop(zone, { dataTransfer: { files: [fileOf("Client Alpha.pcap", 8), fileOf("Client Secret.doc", 1)] } });
  await user.type(screen.getByRole("textbox", { name: /Allowed container/ }), "/data/Client Beta.pcap");
  await user.click(screen.getByRole("button", { name: "Add path" }));
  expect(screen.getByRole("alert")).toHaveTextContent(/not a .pcap or .pcapng file/);
  expect(document.body.textContent).not.toMatch(/Client (Alpha|Beta|Secret)/);
  expect(screen.queryByRole("button", { name: /Remove .*Client/ })).toBeNull();
  expect(screen.getAllByRole("button", { name: /Remove/ })).toHaveLength(2);
});

it("sends only edited private settings", async () => {
  window.history.replaceState(null, "", "/?privacy=1");
  const bodies = [];
  const { user } = await renderWorkbench(completedAnalysis(), (call) => {
    if (call.method === "PUT") {
      bodies.push(JSON.parse(call.body));
      return jsonResponse({ saved: true });
    }
  });
  await user.click(screen.getByRole("button", { name: "Open settings" }));
  await user.click(await screen.findByRole("button", { name: /Threat intelligence/ }));
  const input = screen.getByRole("spinbutton", { name: /Top public IPs/ });
  await user.clear(input);
  await user.type(input, "40");
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  expect(bodies).toEqual([{ cfg_osint_top_ips: 40 }]);
});

it("blocks every raw document action in private reports", async () => {
  window.history.replaceState(null, "", "/?privacy=1");
  const data = completedAnalysis();
  const { user } = await renderWorkbench(data);
  await user.click(screen.getByRole("button", { name: "Reports" }));
  expect(await screen.findByRole("button", { name: /Download PDF/ })).toBeDisabled();
  expect(screen.queryByTitle("Full analysis report")).toBeNull();
  await user.click(screen.getByRole("tab", { name: "AI threat report" }));
  expect(screen.getByRole("button", { name: /Download PDF/ })).toBeDisabled();
  await user.click(screen.getByRole("tab", { name: "Exports" }));
  const card = screen.getByRole("heading", { name: /PDF report/ }).closest("article");
  expect(within(card).getByRole("button", { name: "Download" })).toBeDisabled();
});

it("opens a newly created private case and posts a note with its real resource id", async () => {
  window.history.replaceState(null, "", "/?privacy=1");
  const data = completedAnalysis();
  const id = "abc012ef";
  const { user, calls } = await renderWorkbench(data, (call) => {
    if (call.url === "/api/ui/cases" && call.method === "POST") {
      data.cases.push({
        id,
        title: "Client Alpha",
        description: "",
        severity: "low",
        status: "open",
        tags: [],
        analyses: [],
        notes: [],
        updated_at: "2026-12-01",
        analysis_count: 0,
        note_count: 0,
        ioc_count: 0,
      });
      return jsonResponse({ id }, 201);
    }
    if (call.url.endsWith("/notes")) return jsonResponse({ saved: true }, 201);
  });
  await user.click(screen.getByRole("button", { name: "Cases", exact: true }));
  await user.click(await screen.findByRole("button", { name: "New case" }));
  await user.click(await screen.findByRole("tab", { name: "Notes" }));
  await user.type(screen.getByPlaceholderText("Add an investigation note…"), "Follow up");
  await user.click(screen.getByRole("button", { name: "Add note" }));
  await waitFor(() =>
    expect(calls.some((call) => call.url === "/api/ui/cases/abc012ef/notes" && call.method === "POST")).toBe(true),
  );
  expect(document.body.textContent).not.toMatch(/abc012ef|Client Alpha/);
});

it("replaces the empty domain table with a capture-scoped message", async () => {
  const { user } = await renderWorkbench(completedAnalysis());
  await user.click(screen.getByRole("button", { name: "Dashboard", exact: true }));
  await user.click(await screen.findByRole("button", { name: "Domain view" }));
  expect(screen.getByText(/no domains were observed/i)).toBeVisible();
  expect(document.querySelector(".top-table-head")).toBeNull();
});

it("explains that the citation details are hidden while the narrative remains visible", async () => {
  window.history.replaceState(null, "", "/?privacy=1");
  const { user } = await renderWorkbench(
    completedAnalysis({
      dashboard: {
        report: "Saved claim",
        llm_report: { outcome: "resolved", claims: [{ statement: "Saved claim", evidence: [] }], dropped_claims: 0 },
      },
    }),
  );
  await user.click(screen.getByRole("button", { name: "Reports" }));
  await user.click(await screen.findByRole("tab", { name: "AI threat report" }));
  expect(screen.getByText("Saved claim")).toBeVisible();
  expect(screen.getByText("Citation details are hidden in privacy view.")).toBeVisible();
});

it("keeps a partially edited masked endpoint out of the settings request", async () => {
  window.history.replaceState(null, "", "/?privacy=1");
  const { user, calls } = await renderWorkbench(completedAnalysis());
  await user.click(screen.getByRole("button", { name: "Open settings" }));
  const endpoint = await screen.findByRole("textbox", { name: "OpenAI-compatible base URL" });
  await user.type(endpoint, "/models");
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/privacy placeholder/);
  expect(calls.some((call) => call.method === "PUT")).toBe(false);
});

it("removes endpoint paths saved by older map versions while preserving other preferences at workbench startup", async () => {
  localStorage.setItem(
    "pcap-hunter.process-map.v1.old-pair",
    JSON.stringify({ expanded: { process: ['["mac",["process","InternalAgent"]]'] } }),
  );
  localStorage.setItem("unrelated", "keep");
  await renderWorkbench(completedAnalysis());
  expect(localStorage.getItem("pcap-hunter.process-map.v1.old-pair")).toBeNull();
  expect(localStorage.getItem("unrelated")).toBe("keep");
});

it("downloads the selected capture from all three report tabs", async () => {
  const downloads = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function () {
    downloads.push(this.getAttribute("href"));
  });
  const { user } = await renderWorkbench(completedAnalysis({ active_analysis_id: "first", capture_count: 2 }));
  await user.click(screen.getByRole("button", { name: "Reports" }));
  await user.click(await screen.findByRole("button", { name: "Download PDF" }));
  await user.click(screen.getByRole("tab", { name: "AI threat report" }));
  await user.click(screen.getByRole("button", { name: "Download PDF" }));
  await user.click(screen.getByRole("tab", { name: "Exports" }));
  const card = screen.getByRole("heading", { name: /PDF report/ }).closest("article");
  await user.click(within(card).getByRole("button", { name: "Download" }));
  expect(downloads).toEqual(Array(3).fill("/api/ui/cases/case-1/report.pdf?analysis_id=first"));
});
