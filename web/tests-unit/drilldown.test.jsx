import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage, evidenceRecord, flowRecord } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderWorkbench } from "./render.jsx";

const IP = "203.0.113.10";

function analysisWithContext() {
  return completedAnalysis({
    dashboard: {
      map_flows: [{ ip: IP, city: "Paris", country: "France", continent: "Europe", coordinates: [2.35, 48.85], packets: 40, byte_count: 4800, bytes: "4.7 KiB", protocols: ["TCP", "TLS"] }],
      endpoint_ranking: [{ ip: IP, bytes: 4800, packets: 40, flow_count: 2, sent_bytes: 800, received_bytes: 4000 }],
      osint_rows: [{ value: IP, hostname: null, kind: "IP", verdict: "Malicious", organization: "Example Hosting", score: 0 }],
      attack_timeline: [{
        timestamp: "2026-07-14 08:16:06+00:00", time_observed: true, event_type: "c2_beacon",
        description: `C2 beaconing to ${IP}:443 (score: 0.91)`, severity: 3, severity_label: "high",
        source_ip: "10.0.0.8", dest_ip: IP, iocs: [IP],
      }],
    },
  });
}

describe("evidence drill-down", () => {
  it("opens an IP with its location, intel, detections and related flows, then jumps to its traffic", async () => {
    const { user, calls } = await renderWorkbench(analysisWithContext(), (call) => {
      if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
      const params = new URL(call.url, "http://127.0.0.1").searchParams;
      if (params.get("kind") === "evidence") return jsonResponse(evidencePage({ items: [evidenceRecord({ value: IP })] }));
      if (params.get("kind") === "flows" && params.get("source") === IP) {
        return jsonResponse(evidencePage({ items: [flowRecord({ id: "flow-out", src: IP, dst: "10.0.0.8", sport: 443, dport: 51514, bytes: 9000 })], totalMatching: 1 }));
      }
      if (params.get("kind") === "flows" && params.get("destination") === IP) {
        return jsonResponse(evidencePage({ items: [flowRecord()], totalMatching: 3 }));
      }
      return undefined;
    });

    await user.click(screen.getByRole("button", { name: "Investigate" }));
    expect(await screen.findByRole("heading", { name: "Drill-down" })).toBeVisible();
    await user.click(await screen.findByRole("button", { name: new RegExp(IP.replaceAll(".", "\\.")) }));

    const panel = (await screen.findByRole("heading", { level: 2, name: IP })).closest("section");
    expect(within(panel).getByText("Paris, France")).toBeVisible();
    expect(within(panel).getByText("Malicious")).toBeVisible();
    expect(within(panel).getByText("Example Hosting · score 0")).toBeVisible();
    expect(within(panel).getByText(`C2 beaconing to ${IP}:443 (score: 0.91)`)).toBeVisible();
    expect(await within(panel).findByText("2 busiest of 4")).toBeVisible();
    expect(within(panel).getAllByRole("button", { name: "Drill into 10.0.0.8" })).toHaveLength(2);
    const flowCalls = calls.filter((call) => call.url.includes("kind=flows"));
    expect(flowCalls.map((call) => new URL(call.url, "http://127.0.0.1").searchParams.get("limit"))).toEqual(["25", "25"]);

    await user.click(within(panel).getByRole("button", { name: "Open in traffic replay" }));
    expect(await screen.findByRole("tab", { name: "Traffic", selected: true })).toBeVisible();
    expect(await screen.findByLabelText("Filter traffic by IP", {}, { timeout: 5_000 })).toHaveValue(IP);
  });

  it("keeps related flows to five compact columns so the table fits the side panel", async () => {
    const { user } = await renderWorkbench(analysisWithContext(), (call) => {
      if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
      const params = new URL(call.url, "http://127.0.0.1").searchParams;
      if (params.get("kind") === "evidence") return jsonResponse(evidencePage({ items: [evidenceRecord({ value: IP })] }));
      if (params.get("kind") === "flows" && params.get("source") === IP) {
        return jsonResponse(evidencePage({ items: [flowRecord({ id: "flow-out", src: IP, dst: "10.0.0.8", sport: 443, dport: 51514, count: 1200, bytes: 9000 })] }));
      }
      if (params.get("kind") === "flows") return jsonResponse(evidencePage({ items: [] }));
      return undefined;
    });

    await user.click(screen.getByRole("button", { name: "Investigate" }));
    await user.click(await screen.findByRole("button", { name: new RegExp(IP.replaceAll(".", "\\.")) }));
    const panel = (await screen.findByRole("heading", { level: 2, name: IP })).closest("section");
    const table = await within(panel).findByRole("table");

    expect(within(table).getAllByRole("columnheader").map((cell) => cell.textContent)).toEqual(["Peer", "Ports", "Protocol", "Traffic", "First seen"]);
    const [, row] = within(table).getAllByRole("row");
    const [peer, ports, , traffic] = within(row).getAllByRole("cell");
    expect(peer).toHaveTextContent("Out");
    // In a narrow panel the ports wrap; the arrow stays with the destination port.
    expect(ports.textContent).toBe("443 → 51514");
    expect(within(peer).getByRole("button", { name: "Drill into 10.0.0.8" })).toBeVisible();
    expect(traffic).toHaveTextContent("8.8 KiB");
    expect(traffic).toHaveTextContent("1,200 pkts");
  });
});

describe("full report", () => {
  it("shows the PDF content as a sandboxed, framed HTML report next to the PDF download", async () => {
    const { user } = await renderWorkbench(completedAnalysis());
    await user.click(screen.getByRole("button", { name: "Reports" }));

    expect(await screen.findByRole("tab", { name: "Full report", selected: true })).toBeVisible();
    const frame = screen.getByTitle("Full analysis report");
    expect(frame.getAttribute("src")).toBe("/api/ui/cases/case-1/report.html?analysis_id=analysis-1");
    expect(frame.getAttribute("sandbox")).toBe("");
    expect(screen.getByRole("link", { name: /Open in new tab/ })).toHaveAttribute("href", "/api/ui/cases/case-1/report.html?analysis_id=analysis-1");
    expect(screen.getAllByRole("button", { name: /Download PDF/ })[0]).toBeEnabled();

    await user.click(screen.getByRole("button", { name: /Re-render/ }));
    await waitFor(() => expect(screen.getByTitle("Full analysis report").getAttribute("src")).toBe("/api/ui/cases/case-1/report.html?analysis_id=analysis-1&render=1"));
  });
});

describe("findings chart", () => {
  it("filters the detector findings by severity and detector", async () => {
    const findings = [
      { id: "f1", title: "Beacon to C2", detector: "beacon", severity: "high", summary: "Periodic callbacks", suppressed: false },
      { id: "f2", title: "Second beacon", detector: "beacon", severity: "high", summary: "Periodic callbacks", suppressed: false },
      { id: "f3", title: "Odd DNS", detector: "dns", severity: "low", summary: "Long labels", suppressed: true },
    ];
    const { user } = await renderWorkbench(completedAnalysis(), ({ url }) => (url.endsWith("/findings?include_processes=true") ? jsonResponse({ findings }) : undefined));
    await user.click(screen.getByRole("button", { name: "Findings" }));

    const severity = await screen.findByRole("list", { name: "Filter findings by severity" });
    const chart = screen.getByRole("img", { name: "3 findings by severity" });
    expect(chart).toHaveTextContent("3findings");
    await user.click(within(severity).getByRole("button", { name: /high/ }));
    expect(screen.getByText(/Showing 2 of 3 findings/)).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Odd DNS" })).not.toBeInTheDocument();

    const detectors = screen.getByRole("list", { name: "Filter findings by detector" });
    await user.click(within(detectors).getByRole("button", { name: /dns/ }));
    expect(screen.getByText("No findings match the chart filters.")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Clear chart filters" }));
    expect(screen.getByRole("heading", { name: "Odd DNS" })).toBeVisible();
    await user.selectOptions(screen.getByRole("combobox", { name: "Status" }), "suppressed");
    expect(screen.getByRole("img", { name: "1 finding by severity" })).toHaveTextContent("1finding");
    expect(within(severity).getAllByRole("button")).toHaveLength(1);
    expect(within(severity).getByRole("button", { name: "low 1" })).toBeVisible();
    expect(screen.queryByText(/Traffic overview/)).not.toBeInTheDocument();
  });
});
