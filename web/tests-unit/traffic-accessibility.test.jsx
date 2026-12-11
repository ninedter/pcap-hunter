import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { TrafficReplay } from "../src/TrafficReplay.jsx";
import { CaptureScope } from "../src/components/CaptureMetrics.jsx";
import { ScrollableDataTable } from "../src/components/ScrollableDataTable.jsx";
import { CaseDetail } from "../src/features/cases/CaseDetail.jsx";
import { MitreWorkspace } from "../src/features/investigate/MitreWorkspace.jsx";
import { ThreatIntelWorkspace } from "../src/features/investigate/ThreatIntelWorkspace.jsx";
import { TrafficWorkspace } from "../src/features/investigate/TrafficWorkspace.jsx";
import { TrafficHeatmap } from "../src/features/visualizations/TrafficHeatmap.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";

const firstEvent = {
  timestamp: 1796803200, offset_seconds: 0, flow_id: "flow-1",
  src: "10.0.0.2", sport: 52000, src_scope: "private",
  dst: "192.0.2.5", dport: 443, dst_scope: "public", protocol: "TCP", sampled_length: 1024,
};
const replay = {
  events: [firstEvent, {
    ...firstEvent, timestamp: firstEvent.timestamp + 1, offset_seconds: 1, flow_id: "flow-2",
    dst: "192.0.2.8", sport: 52001, dport: 53, protocol: "DNS", sampled_length: 512,
  }],
  coverage: "complete", returned_event_count: 2, sampled_event_count: 2, max_events: 2000,
  truncated: false, sampled_flow_count: 2, total_flow_count: 2, represented_packet_count: 2,
  total_packet_count: 2, first_seen: firstEvent.timestamp, last_seen: firstEvent.timestamp + 1,
};
const evidence = {
  type: "IP", value: "192.0.2.5", hostname: null, context: "Observed endpoint",
  status: "Observed", source: "Flow analysis",
};

it("keeps the capture-scope duration's number and unit on one line", () => {
  render(<CaptureScope summary={{ first_seen: 1796803200, last_seen: 1796803294, duration_seconds: 94 }} />);
  const scope = screen.getByRole("region", { name: "Current capture scope" });
  // A non-breaking space stops "seconds" wrapping away from "94" at 390 px.
  expect(scope.querySelector(".capture-scope-head small").textContent).toMatch(/ · 94\u00a0seconds$/);
});

it("exposes the profiling heatmap as a named table of time-labelled rows with a caption describing how to read it", () => {
  const { dashboard } = completedAnalysis({
    dashboard: { heatmap: Array.from({ length: 48 }, (_, i) => i % 6), heatmap_window: { start_offset_seconds: 0, span_seconds: 94 } },
  });
  render(<TrafficHeatmap data={dashboard} />);
  const heatmap = screen.getByRole("table", { name: "Traffic timeline heatmap · sampled packet activity" });
  expect(heatmap).toHaveAccessibleDescription(
    "Rows run left to right from capture start, each labelled with the time span it covers. Brighter cells indicate more sampled packets in that interval.",
  );
  expect(within(heatmap).getAllByRole("rowheader")).toHaveLength(4);
  expect(within(heatmap).getAllByRole("cell")).toHaveLength(48);
  expect(heatmap.querySelector("button, a, [tabindex]")).toBeNull();
});

it("groups replay markers and keeps the keyboard instructions, stepping and playback on the stage", async () => {
  const user = userEvent.setup();
  render(<TrafficReplay replay={replay} />);
  const stage = screen.getByRole("group", {
    name: "2 chronological communication events. Use left and right arrows to step; space plays or pauses.",
  });
  expect(stage.tabIndex).toBe(0);
  expect(within(stage).getAllByRole("button")).toHaveLength(2);
  stage.focus();
  await user.keyboard("{ArrowRight}");
  expect(screen.getByText("Flow flow-2")).toBeVisible();
  await user.keyboard("{ArrowLeft}");
  expect(screen.getByText("Flow flow-1")).toBeVisible();
  await user.keyboard(" ");
  expect(screen.getByRole("button", { name: "Pause", pressed: true })).toBeVisible();
  await user.keyboard(" ");
  expect(screen.getByRole("button", { name: "Play", pressed: false })).toBeVisible();
});

it("names endpoint and shortcut buttons from their visible contents and preserves their actions", async () => {
  const user = userEvent.setup();
  const changeTab = vi.fn();
  const { dashboard } = completedAnalysis({ dashboard: { traffic_replay: replay, beacons: 2 } });
  render(<TrafficWorkspace data={dashboard} onOpenTrafficView={vi.fn()} onChangeTab={changeTab} />);
  const endpoint = screen.getByRole("button", { name: /^10\.0\.0\.2\s*, 1\.5\u00a0KiB\s*, 2 packets\s*, 2 flows — filter replay by this IP$/ });
  await user.click(endpoint);
  expect(screen.getByDisplayValue("10.0.0.2")).toBeVisible();
  for (const [name, tab] of [
    [/^Cross-file correlation\s*\. Review shared indicators across captures — open Evidence$/, "evidence"],
    [/^Beacon candidates\s*\. 2 candidates detected — open MITRE ATT&CK$/, "mitre-attack"],
    [/^Flow anomalies\s*\. Inspect exact packets, ports, and timestamps — open Raw data$/, "raw-data"],
  ]) {
    const button = screen.getByRole("button", { name });
    expect(button).not.toHaveAttribute("aria-label");
    await user.click(button);
    expect(changeTab).toHaveBeenLastCalledWith(tab);
  }
});

it("tabs into the Case IOCs region when its read-only rows overflow and drops the stop when they fit", async () => {
  const user = userEvent.setup();
  let resize;
  vi.stubGlobal("ResizeObserver", class {
    constructor(callback) { resize = callback; }
    observe() {}
    disconnect() {}
  });
  const width = vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(1040);
  const workbench = completedAnalysis({ dashboard: { evidence: [evidence] } });
  const updated = "2026-12-09T00:00:00Z";
  const item = {
    id: workbench.active_case_id, title: "Sample case", status: "open", severity: "low", description: "",
    tags: [], notes: [], analysis_count: 1, ioc_count: 1, note_count: 0, created_at: updated, updated_at: updated,
    analyses: [{ id: workbench.active_analysis_id, name: "sample.pcap", analyzed_at: updated, flow_count: 2, packet_count: 2, ioc_count: 1 }],
  };
  render(<CaseDetail item={item} workbench={workbench} onBack={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "IOCs" }));
  const region = screen.getByRole("region", { name: "Case IOCs" });
  expect(within(region).getByText(evidence.value)).toBeVisible();
  await user.tab();
  expect(region).toHaveFocus();
  width.mockReturnValue(region.clientWidth);
  act(() => resize());
  expect(region).not.toHaveAttribute("tabindex");
  expect(region).not.toHaveAttribute("role");
  expect(region).not.toHaveAttribute("aria-label");
});

it("keeps one observer while content changes and disconnects it on unmount", () => {
  const observe = vi.fn();
  const disconnect = vi.fn();
  vi.stubGlobal("ResizeObserver", class {
    observe = observe;
    disconnect = disconnect;
  });
  const width = vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(1040);
  const view = render(<ScrollableDataTable label="Indicators">Long record</ScrollableDataTable>);
  const table = screen.getByRole("region", { name: "Indicators" });
  expect(observe).toHaveBeenCalledWith(table);
  width.mockReturnValue(table.clientWidth);
  view.rerender(<ScrollableDataTable label="Indicators">Short</ScrollableDataTable>);
  expect(table).not.toHaveAttribute("tabindex");
  expect(table).not.toHaveAttribute("aria-label");
  expect(table).not.toHaveAttribute("role");
  expect(observe).toHaveBeenCalledTimes(1);
  expect(disconnect).not.toHaveBeenCalled();
  view.unmount();
  expect(disconnect).toHaveBeenCalledTimes(1);
});

it("measures on mount and window resize when ResizeObserver is unavailable", () => {
  vi.stubGlobal("ResizeObserver", undefined);
  const width = vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(1040);
  render(<ScrollableDataTable label="Indicators">Record</ScrollableDataTable>);
  const table = screen.getByRole("region", { name: "Indicators" });
  expect(table.tabIndex).toBe(0);
  width.mockReturnValue(table.clientWidth);
  act(() => window.dispatchEvent(new Event("resize")));
  expect(table).not.toHaveAttribute("tabindex");
  expect(table).not.toHaveAttribute("aria-label");
  expect(table).not.toHaveAttribute("role");
});

it("uses row buttons for MITRE and threat-intel navigation and makes overflowing empty tables reachable", async () => {
  const user = userEvent.setup();
  vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(1040);
  const { dashboard, config } = completedAnalysis({ dashboard: { evidence: [evidence], attack_mapping: {
    techniques: [{ technique_id: "T1071", technique_name: "Application Layer Protocol", tactic: "Command and Control", confidence: 0.6 }],
  } } });
  const mitre = render(<MitreWorkspace data={dashboard} />);
  expect(screen.getByRole("button", { name: /T1071/ }).tabIndex).toBe(0);
  expect(screen.queryByRole("region", { name: "MITRE ATT&CK hypotheses" })).not.toBeInTheDocument();
  mitre.rerender(<MitreWorkspace data={{ ...dashboard, attack_mapping: {} }} />);
  expect(screen.getByRole("region", { name: "MITRE ATT&CK hypotheses" }).tabIndex).toBe(0);

  render(<ThreatIntelWorkspace data={dashboard} config={config} lookupWhois={vi.fn()} />);
  expect(screen.getByRole("button", { name: /192\.0\.2\.5/ }).tabIndex).toBe(0);
  expect(screen.queryByRole("region", { name: "IOC triage" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Domains" }));
  const intel = screen.getByRole("region", { name: "IOC triage" });
  expect(intel.tabIndex).toBe(0);
  await user.click(screen.getByRole("button", { name: "IPs" }));
  expect(intel).not.toHaveAttribute("tabindex");
  expect(intel).not.toHaveAttribute("role");
  expect(intel).not.toHaveAttribute("aria-label");
});
