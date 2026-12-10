import { act, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { TrafficHeatmap } from "../src/features/visualizations/TrafficHeatmap.jsx";
import { heatmapCoverage, heatmapRows } from "../src/features/visualizations/heatmapRows.js";

const TITLE = "Traffic timeline heatmap · sampled packet activity";
const NARROW_QUERY = "(max-width: 560px)";

// 48 consecutive buckets, as packet_sample_charts (app/contracts/bootstrap.py) builds them; bucket 6 is the busiest,
// like both real captures in the release walk.
const levels = Array.from({ length: 48 }, (_, index) => (index === 5 ? 5 : index % 3));

/** A capture whose sampled packets reach its end: the server's window spans max(1 s, duration). */
function dashboard(durationSeconds, heatmap = levels) {
  const heatmapWindow = durationSeconds === null ? null : { start_offset_seconds: 0, span_seconds: Math.max(1, durationSeconds) };
  return { heatmap, heatmap_window: heatmapWindow, capture_summary: { duration_seconds: durationSeconds } };
}

/** Stub the viewport: the 8-per-row breakpoint matches while `narrow` is true, and changes notify listeners. */
function stubViewport(narrow) {
  const listeners = new Set();
  let current = narrow;
  vi.spyOn(window, "matchMedia").mockImplementation((query) => ({
    get matches() {
      return query === NARROW_QUERY && current;
    },
    media: query,
    onchange: null,
    addEventListener: (_type, listener) => listeners.add(listener),
    removeEventListener: (_type, listener) => listeners.delete(listener),
    addListener: (listener) => listeners.add(listener),
    removeListener: (listener) => listeners.delete(listener),
    dispatchEvent: () => false,
  }));
  return {
    resize(next) {
      current = next;
      act(() => {
        for (const listener of [...listeners]) listener({ matches: next, media: NARROW_QUERY });
      });
    },
  };
}

function heatmapTable() {
  return screen.getByRole("table", { name: TITLE });
}

function rowLabels() {
  return within(heatmapTable()).getAllByRole("rowheader").map((header) => header.textContent);
}

function cellsPerRow() {
  return within(heatmapTable()).getAllByRole("row").map((row) => within(row).getAllByRole("cell").length);
}

describe("traffic heatmap time labels", () => {
  it("labels each of the 4 desktop rows with the span of the capture it covers", () => {
    stubViewport(false);
    render(<TrafficHeatmap data={dashboard(94)} />);
    expect(cellsPerRow()).toEqual([12, 12, 12, 12]);
    expect(rowLabels()).toEqual(["0:00–0:24", "0:24–0:47", "0:47–1:11", "1:11–1:34"]);
    // The single shared 0–100% axis is gone: it mislabelled every cell of the wrapped grid.
    for (const tick of ["Start", "25%", "50%", "75%", "End"]) expect(screen.queryByText(tick)).toBeNull();
  });

  it("labels each of the 6 rows at phone width, where the grid wraps 8 buckets per row", () => {
    stubViewport(true);
    render(<TrafficHeatmap data={dashboard(94)} />);
    expect(cellsPerRow()).toEqual([8, 8, 8, 8, 8, 8]);
    expect(rowLabels()).toEqual(["0:00–0:16", "0:16–0:31", "0:31–0:47", "0:47–1:03", "1:03–1:18", "1:18–1:34"]);
  });

  it("names and titles every cell with its own time span at both column counts", () => {
    const viewport = stubViewport(false);
    render(<TrafficHeatmap data={dashboard(94)} />);
    const busiest = within(heatmapTable()).getByRole("cell", { name: "0:10–0:12 · activity 5 of 5" });
    expect(busiest).toHaveAttribute("title", "0:10–0:12 · activity 5 of 5");
    expect(busiest).toHaveAttribute("data-level", "5");
    expect(within(heatmapTable()).getByRole("cell", { name: "0:00–0:02 · no sampled packets" })).toBeInTheDocument();
    expect(within(heatmapTable()).getByRole("cell", { name: "1:32–1:34 · activity 2 of 5" })).toBeInTheDocument();
    // The busiest bucket sits in the first row, whose label covers its span.
    expect(within(heatmapTable()).getAllByRole("row")[0]).toContainElement(busiest);
    const wideNames = within(heatmapTable()).getAllByRole("cell").map((cell) => cell.getAttribute("title"));
    expect(new Set(wideNames).size).toBe(48);

    viewport.resize(true);
    expect(cellsPerRow()).toEqual([8, 8, 8, 8, 8, 8]);
    expect(within(heatmapTable()).getAllByRole("cell").map((cell) => cell.getAttribute("title"))).toEqual(wideNames);
    expect(within(heatmapTable()).getAllByRole("row")[0]).toContainElement(
      within(heatmapTable()).getByRole("cell", { name: "0:10–0:12 · activity 5 of 5" }),
    );
  });

  it("describes how to read the rows and keeps the grid out of the tab order", () => {
    stubViewport(false);
    render(<TrafficHeatmap data={dashboard(94)} />);
    expect(heatmapTable()).toHaveAccessibleDescription(
      "Rows run left to right from capture start, each labelled with the time span it covers. Brighter cells indicate more sampled packets in that interval.",
    );
    expect(heatmapTable().querySelector("button, a, [tabindex]")).toBeNull();
  });

  it("keeps today's labels and adds no coverage line when the sampled span equals the capture", () => {
    stubViewport(false);
    render(<TrafficHeatmap data={dashboard(94)} />);
    expect(rowLabels()).toEqual(["0:00–0:24", "0:24–0:47", "0:47–1:11", "1:11–1:34"]);
    expect(screen.queryByText(/^Covers /)).toBeNull();
    expect(heatmapCoverage({ start_offset_seconds: 0, span_seconds: 94 }, 48, 94)).toBeNull();
    // A window a few milliseconds short still reads 1:34 at the labels' precision.
    expect(heatmapCoverage({ start_offset_seconds: 0, span_seconds: 93.996 }, 48, 94)).toBeNull();
  });

  it("labels the buckets from the sampled window when samples stop before the capture ends", () => {
    // Reviewer repro: one flow of 20,000 packets evenly over 600 s keeps 5,000 samples, so the 48 buckets
    // cover about the first 150 s, not 0:00–10:00.
    stubViewport(false);
    const data = { ...dashboard(600), heatmap_window: { start_offset_seconds: 0, span_seconds: 149.977 } };
    render(<TrafficHeatmap data={data} />);
    expect(rowLabels()).toEqual(["0:00–0:37", "0:37–1:15", "1:15–1:52", "1:52–2:30"]);
    expect(within(heatmapTable()).getAllByRole("cell").at(-1)).toHaveAttribute("title", "2:27–2:30 · activity 2 of 5");
    expect(screen.getByText("Covers the first 2:30 of 10:00 (sampled packets).")).toBeVisible();
    expect(heatmapTable()).toHaveAccessibleDescription(
      "Rows run left to right from capture start, each labelled with the time span it covers. Brighter cells indicate more sampled packets in that interval. Covers the first 2:30 of 10:00 (sampled packets).",
    );
  });

  it("offsets the labels when the sampled window starts after capture start", () => {
    const rows = heatmapRows(levels, 12, { start_offset_seconds: 10, span_seconds: 149.977 });
    expect(rows.map((row) => row.label)).toEqual(["0:10–0:47", "0:47–1:25", "1:25–2:02", "2:02–2:40"]);
    expect(heatmapCoverage({ start_offset_seconds: 10, span_seconds: 149.977 }, 48, 610)).toBe(
      "Covers 0:10–2:40 of 10:10 (sampled packets).",
    );
  });

  it("uses neutral bucket labels for older data without a sampled window, even when the duration is known", () => {
    stubViewport(false);
    // The server sends a null window for version 1 charts it cannot rebuild (app/contracts/bootstrap.py).
    const { unmount } = render(<TrafficHeatmap data={{ heatmap: levels, capture_summary: { duration_seconds: 600 } }} />);
    expect(rowLabels()).toEqual(["Buckets 1–12", "Buckets 13–24", "Buckets 25–36", "Buckets 37–48"]);
    unmount();
    render(<TrafficHeatmap data={{ heatmap: levels, heatmap_window: null, capture_summary: { duration_seconds: 600 } }} />);
    expect(rowLabels()).toEqual(["Buckets 1–12", "Buckets 13–24", "Buckets 25–36", "Buckets 37–48"]);
    expect(within(heatmapTable()).getByRole("cell", { name: "Bucket 6 of 48 · activity 5 of 5" })).toBeInTheDocument();
    expect(screen.queryByText(/^Covers /)).toBeNull();
    expect(heatmapTable()).toHaveAccessibleDescription(
      "Rows run left to right through 48 equal time buckets of the sampled packets. Brighter cells indicate more sampled packets in that interval.",
    );
  });

  it("falls back to bucket ranges when the capture duration is unknown", () => {
    stubViewport(false);
    render(<TrafficHeatmap data={dashboard(null)} />);
    expect(rowLabels()).toEqual(["Buckets 1–12", "Buckets 13–24", "Buckets 25–36", "Buckets 37–48"]);
    expect(within(heatmapTable()).getByRole("cell", { name: "Bucket 6 of 48 · activity 5 of 5" })).toBeInTheDocument();
    expect(heatmapTable()).toHaveAccessibleDescription(
      "Rows run left to right through 48 equal time buckets of the sampled packets. Brighter cells indicate more sampled packets in that interval.",
    );
  });

  it("keeps every cell's span distinct for sub-second and multi-hour captures", () => {
    stubViewport(false);
    // Under 1 s the buckets still cover 1 s: packet_sample_charts spreads them over max(1, span).
    const { unmount } = render(<TrafficHeatmap data={dashboard(0.4)} />);
    expect(rowLabels()).toEqual(["0:00.00–0:00.25", "0:00.25–0:00.50", "0:00.50–0:00.75", "0:00.75–0:01.00"]);
    let names = within(heatmapTable()).getAllByRole("cell").map((cell) => cell.getAttribute("title"));
    expect(new Set(names).size).toBe(48);
    unmount();

    render(<TrafficHeatmap data={dashboard(7200)} />);
    expect(rowLabels()).toEqual(["0:00:00–0:30:00", "0:30:00–1:00:00", "1:00:00–1:30:00", "1:30:00–2:00:00"]);
    expect(within(heatmapTable()).getByRole("cell", { name: "0:12:30–0:15:00 · activity 5 of 5" })).toBeInTheDocument();
    names = within(heatmapTable()).getAllByRole("cell").map((cell) => cell.getAttribute("title"));
    expect(new Set(names).size).toBe(48);
  });

  it("renders no grid when there are no packet samples", () => {
    stubViewport(false);
    render(<TrafficHeatmap data={dashboard(94, [])} />);
    expect(screen.getByText("No packet samples are available.")).toBeVisible();
    expect(screen.queryByRole("table")).toBeNull();
  });
});
