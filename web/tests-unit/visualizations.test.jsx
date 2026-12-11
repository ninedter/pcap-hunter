import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { downloadText } from "../src/lib/download.js";
import { trafficViewTools } from "../src/trafficViews.js";
import VisualizationsScreen from "../src/features/visualizations/VisualizationsScreen.jsx";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { TrafficWorkspace } from "../src/features/investigate/TrafficWorkspace.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { installWorkbenchFetch } from "./fetch.js";

vi.mock("../src/lib/download.js", () => ({ downloadText: vi.fn() }));

// Production-shape chart rows, as app/web/state.py (_sankey, _network, _attack_timeline_chart_rows)
// and app/contracts/bootstrap.py (packet_sample_charts) build them.
const chartData = {
  sankey: {
    nodes: [
      { name: "10.0.0.8", layer: "source" },
      { name: "443 / TCP", layer: "service" },
      { name: "192.0.2.5", layer: "destination" },
      { name: "53 / UDP", layer: "service" },
      { name: "198.51.100.53", layer: "destination" },
    ],
    links: [
      { source: 0, target: 1, value: 12 },
      { source: 1, target: 2, value: 12 },
      { source: 0, target: 3, value: 4 },
      { source: 3, target: 4, value: 4 },
    ],
  },
  network: [
    { x: 86, y: 50, size: 16, name: "10.0.0.8", private: true },
    { x: 32, y: 81.18, size: 12, name: "192.0.2.5", private: false },
    { x: 32, y: 18.82, size: 4, name: "198.51.100.53", private: false },
  ],
  packet_sizes: [
    { bucket: "60.0", count: 10 },
    { bucket: "236.25", count: 3 },
    { bucket: "412.5", count: 1 },
  ],
  inter_arrivals: [
    { bucket: "0.0", count: 8 },
    { bucket: "0.42", count: 2 },
  ],
  heatmap: Array.from({ length: 48 }, (_, index) => index % 6),
  heatmap_window: { start_offset_seconds: 0, span_seconds: 94 },
  attack_timeline: [{
    timestamp: "2026-07-14 08:16:06+00:00", time_observed: true, event_type: "c2_beacon",
    description: "C2 beaconing to 192.0.2.5:443 (score: 0.91)", severity: 3, severity_label: "high",
    source_ip: "10.0.0.8", dest_ip: "192.0.2.5", iocs: ["192.0.2.5"], time: 4.2, size: 4,
  }],
};

function workbenchWith(dashboard = chartData) {
  const data = completedAnalysis({ dashboard });
  return { ...data, activeResourceId: () => data.active_analysis_id };
}

function renderPage(subPage, workbench = workbenchWith()) {
  return render(<VisualizationsScreen workbench={workbench} subPage={subPage} onNavigate={vi.fn()} />);
}

const chartPages = [
  {
    subPage: "sankey-flow", label: "Sankey flow", id: "sankey-flow",
    region: "Traffic flow · client → service → server", data: chartData.sankey,
    marks: (region) => expect(region.querySelectorAll(".recharts-sankey-link").length).toBe(4),
  },
  {
    subPage: "network-graph", label: "Network graph", id: "network-graph",
    region: "Network communication graph", data: chartData.network,
    marks: (region) => {
      expect(region.querySelectorAll(".recharts-scatter-symbol").length).toBe(3);
      expect(within(region).getByText("16 weighted connections")).toBeVisible();
    },
  },
  {
    subPage: "packet-sizes", label: "Packet sizes", id: "packet-size-histogram",
    region: "Packet size distribution", data: chartData.packet_sizes,
    marks: (region) => expect(region.querySelectorAll(".recharts-bar-rectangle").length).toBe(3),
  },
  {
    subPage: "inter-arrival-times", label: "Inter-arrival times", id: "inter-arrival-histogram",
    region: "Inter-arrival distribution", data: chartData.inter_arrivals,
    marks: (region) => expect(region.querySelectorAll(".recharts-bar-rectangle").length).toBe(2),
  },
  {
    subPage: "traffic-heatmap", label: "Traffic heatmap", id: "traffic-heatmap",
    region: "Traffic timeline heatmap · sampled packet activity", data: chartData.heatmap,
    marks: (region) => {
      const heatmap = within(region).getByRole("table", { name: "Traffic timeline heatmap · sampled packet activity" });
      expect(heatmap).toHaveAccessibleDescription(
        "Rows run left to right from capture start, each labelled with the time span it covers. Brighter cells indicate more sampled packets in that interval.",
      );
      expect(within(heatmap).getAllByRole("rowheader")).toHaveLength(4);
      expect(within(heatmap).getAllByRole("cell")).toHaveLength(48);
      expect(heatmap.querySelector("button, a, [tabindex]")).toBeNull();
    },
  },
  {
    subPage: "attack-timeline", label: "Attack timeline", id: "attack-timeline",
    region: "Attack timeline", data: chartData.attack_timeline,
    marks: (region) => expect(region.querySelectorAll(".recharts-scatter-symbol").length).toBe(1),
  },
];

beforeEach(() => {
  vi.mocked(downloadText).mockClear();
});

describe("visualization pages", () => {
  it.each(chartPages)("$label renders its heading and its chart region", ({ subPage, label, id, region, marks }) => {
    renderPage(subPage);
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
    expect(screen.getByRole("heading", { level: 1, name: label })).toBeVisible();
    const chart = screen.getByRole("region", { name: region });
    expect(chart.id).toBe(id);
    expect(chart).toHaveClass("dashboard-view-target");
    expect(chart.tabIndex).toBe(-1);
    marks(chart);
  });

  it.each(chartPages)("export uses the sub-page name on $label", async ({ subPage, data }) => {
    const user = userEvent.setup();
    renderPage(subPage);
    await user.click(screen.getByRole("button", { name: "Export current chart" }));
    expect(downloadText).toHaveBeenCalledTimes(1);
    const [filename, content, type] = vi.mocked(downloadText).mock.calls[0];
    expect(filename).toBe(`pcap-hunter-${subPage}.json`);
    expect(type).toBe("application/json");
    expect(JSON.parse(content)).toEqual({ visualization: subPage, data });
  });

  it("keeps Process connections' own controls, without a chart export", () => {
    const workbench = workbenchWith();
    workbench.cases = [{ id: workbench.active_case_id, analyses: [{ id: "analysis-1", name: "one.pcapng" }] }];
    renderPage("process-connections", workbench);
    expect(screen.getByRole("heading", { level: 1, name: "Process connections" })).toBeVisible();
    // The component's own title sits one level under the page h1 (axe heading-order).
    expect(screen.getByRole("heading", { level: 2, name: "Cross-host process connections" })).toBeVisible();
    const section = document.getElementById("process-connections");
    expect(section).toHaveClass("dashboard-view-target");
    expect(within(section).getByText(/Upload two endpoint PCAPNG captures together in Analyze/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Export current chart" })).toBeNull();
  });

  it("hides process identities in privacy view", () => {
    window.history.replaceState(null, "", "/visualizations/process-connections?privacy=1");
    const fetch = vi.spyOn(globalThis, "fetch");
    const workbench = workbenchWith();
    workbench.cases = [{ id: workbench.active_case_id, analyses: [{ id: "a", name: "one" }, { id: "b", name: "two" }] }];
    renderPage("process-connections", workbench);
    expect(screen.getByText("Process identities are hidden in privacy view.")).toBeVisible();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("keeps the empty-state copy when a capture has no chart data", () => {
    const empty = workbenchWith({});
    for (const [subPage, label] of [
      ["sankey-flow", "No flow paths are available for this capture."],
      ["network-graph", "No network graph is available for this capture."],
      ["traffic-heatmap", "No packet samples are available."],
      ["attack-timeline", "Attack timeline is not available for this analysis."],
    ]) {
      const { unmount } = renderPage(subPage, empty);
      expect(screen.getByText(label)).toBeVisible();
      if (subPage === "attack-timeline") {
        expect(screen.getByText("No attack-timeline data was provided, so this empty view is not evidence that nothing happened. Use Findings and Investigate for detections.")).toBeVisible();
      }
      unmount();
    }
  });

  it("opens the first visualization when no sub-page is given", () => {
    renderPage(null);
    expect(screen.getByRole("heading", { level: 1, name: "Sankey flow" })).toBeVisible();
  });
});

describe("attack timeline time axis", () => {
  // The real-data walk's captures: ~92 s long, one beacon 4 s in (time is minutes from capture start).
  const shortCapture = { first_seen: 1784016962, last_seen: 1784017054.4, duration_seconds: 92.4 };
  const event = (time, severity) => ({
    timestamp: "2026-07-14 08:16:06+00:00", time_observed: true, event_type: "c2_beacon",
    description: "C2 beaconing to 192.0.2.5:443", severity, severity_label: ["info", "low", "medium", "high", "critical"][severity],
    source_ip: "10.0.0.8", dest_ip: "192.0.2.5", time, size: severity + 1,
  });

  function renderTimeline(attackTimeline, captureSummary = shortCapture) {
    renderPage("attack-timeline", workbenchWith({ ...chartData, attack_timeline: attackTimeline, capture_summary: captureSummary }));
    const region = screen.getByRole("region", { name: "Attack timeline" });
    const xLine = region.querySelector(".recharts-xAxis .recharts-cartesian-axis-line");
    const yLine = region.querySelector(".recharts-yAxis .recharts-cartesian-axis-line");
    const markers = [...region.querySelectorAll(".recharts-scatter-symbol .recharts-symbols")].map((path) => {
      const [x, y, width, height] = ["x", "y", "width", "height"].map((name) => Number(path.getAttribute(name)));
      return { left: x, right: x + width, top: y, bottom: y + height };
    });
    const ticks = (axis) => [...region.querySelectorAll(`.recharts-${axis}Axis-tick-labels .recharts-cartesian-axis-tick-value`)]
      .map((tick) => tick.textContent);
    return {
      region,
      markers,
      xTicks: ticks("x"),
      plot: {
        left: Number(yLine.getAttribute("x1")),
        top: Number(yLine.getAttribute("y1")),
        right: Number(xLine.getAttribute("x2")),
        bottom: Number(xLine.getAttribute("y1")),
      },
    };
  }

  it("sizes the axis to a short capture, in seconds", () => {
    const { region, xTicks, markers } = renderTimeline([event(0.07, 3)]);
    expect(markers).toHaveLength(1);
    expect(xTicks).toEqual(["0 s", "20 s", "40 s", "60 s", "80 s", "100 s"]);
    expect(within(region).queryByText(/capture minute/i)).toBeNull();
  });

  it("keeps every marker off the axis lines, so none covers a severity or time label", () => {
    // Corners of the plot: Info at the capture start, Critical at its end, and the walk's High beacon.
    const { markers, plot } = renderTimeline([event(0, 0), event(0.07, 3), event(1.54, 4)]);
    expect(markers).toHaveLength(3);
    for (const marker of markers) {
      // Severity labels sit left of the y-axis line and time labels below the x-axis line.
      expect(marker.left).toBeGreaterThan(plot.left + 2);
      expect(marker.bottom).toBeLessThan(plot.bottom - 2);
      expect(marker.right).toBeLessThanOrEqual(plot.right);
      expect(marker.top).toBeGreaterThanOrEqual(plot.top);
    }
  });

  it("gives a single event with no capture window a readable axis", () => {
    const { markers, xTicks, plot } = renderTimeline([event(0, 3)], { first_seen: null, last_seen: null, duration_seconds: null });
    expect(xTicks).toEqual(["0 s", "2 s", "4 s", "6 s", "8 s", "10 s"]);
    expect(markers).toHaveLength(1);
    expect(markers[0].left).toBeGreaterThan(plot.left + 2);
  });

  it("measures a long capture in hours", () => {
    const { xTicks } = renderTimeline([event(150, 2)], { first_seen: 1784000000, last_seen: 1784018000, duration_seconds: 18000 });
    expect(xTicks).toEqual(["0 h", "1 h", "2 h", "3 h", "4 h", "5 h"]);
  });

  it.each([
    [48, ["0 days", "0.5 days", "1 day", "1.5 days", "2 days"]],
    [120, ["0 days", "1 day", "2 days", "3 days", "4 days", "5 days"]],
  ])("renders singular and plural day ticks for a %i-hour capture", async (hours, expected) => {
    const { xTicks, region } = renderTimeline([event(24 * 60, 2)], { duration_seconds: hours * 3600 });
    expect(xTicks).toEqual(expected);
    await userEvent.setup().hover(region.querySelector(".recharts-scatter-symbol"));
    const tooltipTime = await within(region).findByText("Time from capture start");
    expect(tooltipTime.closest("li")).toHaveTextContent(/^Time from capture start\s*:\s*1 day$/);
  });

  it("keeps the empty state when the capture window is known but nothing was observed", () => {
    renderPage("attack-timeline", workbenchWith({ ...chartData, attack_timeline: [], capture_summary: shortCapture }));
    const region = screen.getByRole("region", { name: "Attack timeline" });
    expect(within(region).getByText("Attack timeline is not available for this analysis.")).toBeVisible();
    expect(region.querySelector(".recharts-surface")).toBeNull();
  });
});

it("dashboard no longer renders the deep-dive block", async () => {
  installWorkbenchFetch();
  render(<DashboardScreen workbench={workbenchWith()} onNavigate={vi.fn()} />);
  expect(await screen.findByRole("heading", { name: "Top 10 analysis" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Deep-Dive Visualization" })).toBeNull();
  expect(screen.queryByRole("tablist", { name: "Dashboard visualization" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Export current chart" })).toBeNull();
  for (const id of ["dashboard-deep-dives", "sankey-flow", "network-graph", "process-connections", "attack-timeline",
    "packet-size-histogram", "inter-arrival-histogram", "traffic-heatmap"]) {
    expect(document.getElementById(id), id).toBeNull();
  }
});

it("additional traffic views open visualization pages", async () => {
  const user = userEvent.setup();
  const onOpenTrafficView = vi.fn();
  const { dashboard } = completedAnalysis();
  render(<TrafficWorkspace data={dashboard} onOpenTrafficView={onOpenTrafficView} onChangeTab={vi.fn()} />);
  for (const tool of trafficViewTools) {
    const button = screen.getByRole("button", { name: `Open ${tool.label}` });
    expect(button).toHaveAttribute("aria-label", `Open ${tool.label}`);
    await user.click(button);
    expect(onOpenTrafficView).toHaveBeenLastCalledWith(tool.target);
  }
  expect(onOpenTrafficView).toHaveBeenCalledTimes(trafficViewTools.length);
});
