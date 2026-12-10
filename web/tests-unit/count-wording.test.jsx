// A count of one reads in the singular ("1 packet", "1 flow") wherever the
// workbench prints a count beside its noun.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { CaptureScope } from "../src/components/CaptureMetrics.jsx";
import { ProtocolByteDistribution } from "../src/components/ProtocolByteDistribution.jsx";
import { ChartTooltip, TrafficOverview } from "../src/components/TrafficOverview.jsx";
import { AnalyzeScreen } from "../src/features/analyze/AnalyzeScreen.jsx";
import { CaseDetail } from "../src/features/cases/CaseDetail.jsx";
import { CasesScreen } from "../src/features/cases/CasesScreen.jsx";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { FlowDestinationTree } from "../src/features/dashboard/FlowDestinationTree.jsx";
import { FindingsScreen } from "../src/features/findings/FindingsScreen.jsx";
import { FlowDrilldown, IndicatorDrilldown } from "../src/features/investigate/IndicatorDrilldown.jsx";
import { TrafficWorkspace } from "../src/features/investigate/TrafficWorkspace.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { LlmSettings } from "../src/features/settings/LlmSettings.jsx";
import { LogsSettings } from "../src/features/settings/LogsSettings.jsx";
import { NetworkGraph } from "../src/features/visualizations/NetworkGraph.jsx";
import { buildBootstrap, completedAnalysis, emptySettings } from "./fixtures/bootstrap.js";
import { evidencePage, flowRecord } from "./fixtures/evidence.js";
import { installWorkbenchFetch, jsonResponse } from "./fetch.js";
import { fileOf, renderScreen, renderWorkbench } from "./render.jsx";

const UPDATED = "2026-12-09T00:00:00Z";
const paris = (ip, packets) => ({
  ip, city: "Paris", country: "France", continent: "Europe", coordinates: [2.35, 48.85],
  packets, byte_count: 512, bytes: "512 B", protocols: ["TCP"], traffic_slices: [],
});

describe("dashboard", () => {
  it("reads one alert, beacon, issue, protocol, destination and packet in the singular", async () => {
    installWorkbenchFetch();
    const data = completedAnalysis({
      dashboard: {
        alerts: 1, beacons: 1, yara_issues: 1, cert_issues: 0,
        protocol_distribution: [{ name: "TCP", bytes: 512, packets: 1, flow_count: 1, percent: 100 }],
        map_flows: [paris("198.51.100.7", 1)],
      },
    });
    render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "analysis-1" }} onNavigate={vi.fn()} />);

    const status = screen.getByRole("region", { name: "Detection status" });
    expect(within(status).getByText("1 alert")).toBeVisible();
    expect(within(status).getByText("1 beacon")).toBeVisible();
    expect(within(status).getByText("1 YARA / certificate issue")).toBeVisible();
    expect(screen.getByRole("button", { name: "All 1 protocol in Investigate" })).toBeVisible();
    await waitFor(() => expect(screen.getByLabelText(/^World map showing network flow paths from Home to 1 public destination, /)).toBeInTheDocument(), { timeout: 5000 });
    expect(screen.getByRole("button", { name: /, 1 endpoint, 1 packet, / })).toBeInTheDocument();
  });

  it("lists a one-packet endpoint inside a city group in the singular", () => {
    const flows = [paris("198.51.100.7", 1), paris("198.51.100.8", 3)];
    render(<FlowDestinationTree flows={flows} selected={flows[0]} onSelect={vi.fn()} />);

    expect(screen.getByRole("button", { name: /198\.51\.100\.7\s*1 packet\b/ })).toBeVisible();
    expect(screen.getByRole("button", { name: /198\.51\.100\.8\s*3 packets\b/ })).toBeVisible();
  });
});

describe("traffic", () => {
  it("labels one flow in the protocol legend and the timeline tooltip", () => {
    render(<TrafficOverview data={{ protocols: [{ name: "TCP", value: 1 }], top_talkers: [], traffic: [] }} />);
    expect(screen.getByTitle("TCP: 1 flow")).toBeVisible();

    render(<ChartTooltip active payload={[{ value: 1 }]} label="12:00" />);
    expect(screen.getByText("1 flow")).toBeVisible();
  });

  it("describes a one-packet, one-second capture scope in the singular", () => {
    render(<CaptureScope
      summary={{ parsed_traffic_bytes: 0, parsed_packet_count: 1, duration_seconds: 1, first_seen: null, last_seen: null }}
      replay={{ returned_event_count: 1, sampled_event_count: 1 }}
    />);
    const scope = screen.getByRole("region", { name: "Current capture scope" });
    // Exact text: a substring match would also accept "1 seconds".
    expect(within(scope).getByText("Time range unavailable · 1 second", { selector: "small" })).toBeVisible();
    expect(scope).toHaveTextContent("Parsed byte total unavailable · 1 parsed packet ·");
    expect(scope).toHaveTextContent(/1 returned replay event from 1 sampled event(?!s)/);
  });

  it("picks the duration noun from the digits shown", () => {
    for (const seconds of [0.94, 0.95, 0.96, 1, 1.04, 1.05, 1.5]) {
      const { unmount } = render(<CaptureScope summary={{ duration_seconds: seconds, first_seen: null, last_seen: null }} />);
      const shown = seconds.toLocaleString(undefined, { maximumFractionDigits: 1 });
      const expected = `Time range unavailable · ${shown} ${shown === "1" ? "second" : "seconds"}`;
      // Whitespace normalized as Testing Library does, so a non-breaking space before the unit still matches.
      expect(document.querySelector(".capture-scope-head small").textContent.replace(/\s+/g, " ")).toBe(expected);
      unmount();
    }
  });

  it("counts one protocol and one smaller protocol in the singular", () => {
    const row = (name, bytes) => ({ name, bytes, packets: 1, flow_count: 1, percent: 50 });
    const { unmount } = render(<ProtocolByteDistribution protocols={[row("TCP", 10)]} />);
    expect(screen.getByText("1 protocol ranked by parsed bytes")).toBeVisible();
    unmount();

    render(<ProtocolByteDistribution protocols={[row("TCP", 10), row("UDP", 5)]} defaultVisibleCount={1} />);
    expect(screen.getByText("Top 1 protocol by parsed bytes · 1 smaller protocol available")).toBeVisible();
  });

  it("counts one replay event beside the replay filters", async () => {
    const user = userEvent.setup();
    const event = {
      timestamp: 1796803200, offset_seconds: 0, flow_id: "flow-1", src: "10.0.0.2", sport: 52000, src_scope: "private",
      dst: "192.0.2.5", dport: 443, dst_scope: "public", protocol: "TCP", sampled_length: 1024,
    };
    const { dashboard } = completedAnalysis({ dashboard: { traffic_replay: {
      events: [event], coverage: "complete", returned_event_count: 1, sampled_event_count: 1, max_events: 2000, truncated: false,
      sampled_flow_count: 1, total_flow_count: 1, represented_packet_count: 1, total_packet_count: 1,
      first_seen: event.timestamp, last_seen: event.timestamp,
    } } });
    render(<TrafficWorkspace data={dashboard} onOpenTrafficView={vi.fn()} onChangeTab={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: "Protocol" }));
    expect(screen.getByText("1 replay event · 2 endpoints")).toBeVisible();
  });

  it("counts one weighted connection on the network graph", () => {
    render(<NetworkGraph data={{ network: [{ name: "10.0.0.2", size: 1, private: true, x: 1, y: 1 }] }} />);
    expect(screen.getByText("1 weighted connection")).toBeVisible();
  });
});

describe("cases", () => {
  const item = {
    id: "case-1", title: "Sample case", status: "open", severity: "low", description: "", tags: [], notes: [],
    analysis_count: 1, ioc_count: 1, note_count: 1, created_at: UPDATED, updated_at: UPDATED,
    analyses: [{ id: "analysis-1", name: "sample.pcap", analyzed_at: UPDATED, flow_count: 1, packet_count: 1, ioc_count: 1 }],
  };

  it("lists a case with one capture and one IOC in the singular", () => {
    render(<CasesScreen workbench={{ cases: [item] }} onNavigate={vi.fn()} />);
    expect(screen.getByText("1 capture · 1 IOC")).toBeVisible();
  });

  it("summarizes a case and its one-packet analysis in the singular", () => {
    render(<CaseDetail item={item} workbench={completedAnalysis()} onBack={vi.fn()} />);
    const meta = document.querySelector(".case-meta");
    expect(meta).toHaveTextContent(/1 capture(?!s)/);
    expect(meta).toHaveTextContent(/1 IOC(?!s)/);
    expect(meta).toHaveTextContent(/1 note(?!s)/);
    expect(screen.getByText(/^1 packet · 1 flow · analyzed /)).toBeVisible();
    expect(screen.getByText("1 IOC", { selector: ".analysis-row > span" })).toBeVisible();
  });
});

describe("screens", () => {
  const single = completedAnalysis({
    dashboard: {
      packets: 1, flows: 1, stages: ["pcap_count"], evidence_total: 1,
      evidence: [{ type: "IP", value: "192.0.2.5", hostname: null, context: "Observed endpoint", status: "Observed", source: "Flow analysis" }],
    },
  });

  it("titles one capture, flow and indicator in the AI report header", async () => {
    await renderScreen(ReportsScreen, { subPage: "ai-report" }, single);
    expect(screen.getByText(/· 1 packet · 1 flow · 1 indicator$/)).toBeVisible();
  });

  it("counts one recorded stage and one observed indicator on Findings", async () => {
    await renderScreen(FindingsScreen, {}, single);
    expect(screen.getByText(/· 1 stage recorded$/)).toBeVisible();
    expect(screen.getByRole("heading", { name: "Enrich the 1 observed indicator" })).toBeVisible();
  });

  it("counts one queued capture and a one-file batch limit", async () => {
    const { user } = await renderScreen(AnalyzeScreen, { subPage: "upload" }, buildBootstrap({
      upload_limits: { maxFiles: 1, maxFileBytes: 2048, maxTotalBytes: 3000 },
    }));
    expect(screen.getByText("Up to 1 file · 2.0 KB each · 2.9 KB total")).toBeVisible();
    await user.upload(document.querySelector("input[type=file]"), fileOf("sample.pcap", 128));
    expect(screen.getByText("1 file", { selector: ".count-pill" })).toBeVisible();
  });

  it("counts one recent queue entry in Runtime logs", () => {
    render(<LogsSettings jobs={[{ submitted_at: UPDATED, status: "done", name: "sample.pcap", stage: "complete" }]} />);
    expect(screen.getByText("Showing 1 recent queue entry")).toBeVisible();
  });
});

describe("investigate", () => {
  const IP = "203.0.113.10";
  const noFlows = (call) => (call.url.includes("/evidence") ? jsonResponse(evidencePage({ items: [] })) : undefined);
  const drilldown = (dashboard) => <IndicatorDrilldown analysisId="analysis-1" indicator={{ value: IP, type: "ip" }} dashboard={dashboard}
    lookupWhois={vi.fn()} onClose={vi.fn()} onOpenTraffic={vi.fn()} onSelectIndicator={vi.fn()} onSelectFlow={vi.fn()} />;

  it("reads one packet and one flow in an indicator's traffic volume", () => {
    installWorkbenchFetch({}, noFlows);
    render(drilldown({ endpoint_ranking: [{ ip: IP, bytes: 512, packets: 1, flow_count: 1, sent_bytes: 0, received_bytes: 512 }] }));
    expect(screen.getByText("1 packet · 1 flow")).toBeVisible();
  });

  it("reads one packet to a mapped destination", () => {
    installWorkbenchFetch({}, noFlows);
    render(drilldown({ map_flows: [{ ...paris(IP, 1) }] }));
    expect(screen.getByText("1 packet to this destination")).toBeVisible();
  });

  it("offers one sampled frame for a capture-host process", () => {
    installWorkbenchFetch({}, noFlows);
    const flow = flowRecord({ processes: [{ pid: 20, name: "receiver", count: 3, frames: [7], role: "native", section: 1, interface: 0, start_time: null }] });
    render(<FlowDrilldown analysisId="analysis-1" flow={flow} onClose={vi.fn()} onSelectIndicator={vi.fn()} />);
    expect(screen.getByRole("button", { name: "View 1 sampled frame" })).toBeVisible();
  });

  it("reads process metadata on one examined frame in the singular", async () => {
    window.history.replaceState(null, "", "/investigate/raw-data");
    await renderWorkbench(completedAnalysis(), (call) => {
      if (call.method !== "GET" || !call.url.includes("kind=flows")) return undefined;
      const page = evidencePage({ items: [flowRecord({ count: 1 })] });
      return jsonResponse({ ...page, coverage: { ...page.coverage, process_info: { reader: "pcapng", marked: 1, examined: 1, partial: false } } });
    });
    expect(await screen.findByText("Process metadata on 1 of 1 examined frame.", {}, { timeout: 5000 })).toBeVisible();
  });
});

describe("findings and settings", () => {
  it("notes one of one finding after a chart filter", async () => {
    const findings = [{ id: "f1", title: "Beacon to C2", detector: "beacon", severity: "high", summary: "Periodic callbacks", suppressed: false }];
    const { user } = await renderWorkbench(completedAnalysis(), ({ url }) => (url.endsWith("/findings?include_processes=true") ? jsonResponse({ findings }) : undefined));
    await user.click(screen.getByRole("button", { name: "Findings" }));
    const severity = await screen.findByRole("list", { name: "Filter findings by severity" });
    await user.click(within(severity).getByRole("button", { name: /high/ }));
    expect(screen.getByText(/^Showing 1 of 1 finding\b/)).toBeVisible();
  });

  it("offers one available model after discovery", async () => {
    installWorkbenchFetch();
    const user = userEvent.setup();
    render(<LlmSettings config={emptySettings()} onChange={vi.fn()} discoverModels={async () => ["local-model"]} checkSubscription={vi.fn()} discoveryReset={0} />);
    await user.click(screen.getByRole("button", { name: "Load model list" }));
    expect(await screen.findByText(/Choose one of 1 available model or enter a custom model name\./)).toBeVisible();
  });
});
