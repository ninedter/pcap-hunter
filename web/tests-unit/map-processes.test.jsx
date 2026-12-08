import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { DestinationProcesses } from "../src/features/dashboard/DestinationProcesses.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { installWorkbenchFetch, jsonResponse } from "./fetch.js";

const worker = { key: "key", name: "worker", pid: 4, start_time: "2026-01-01T00:00:00Z", role: "native",
  flow_count: 2, findings: [{ id: "f-other", title: "Periodic traffic", basis: "related" }] };
const processResponse = processes => jsonResponse({ processes, snapshot_id: "snap", partial: false, findings_limited: false });

it("opens a scoped flow inventory or exact finding from a process observation", async () => {
  const onFlows = vi.fn(), onFinding = vi.fn();
  const user = userEvent.setup();
  const { calls } = installWorkbenchFetch({}, () => processResponse([worker]));
  render(<DestinationProcesses analysisId="run" endpoint="9.9.9.9" protocol="UDP" onFlows={onFlows} onFinding={onFinding} />);
  await user.click(await screen.findByText("worker"));
  expect(calls[0].url).toContain("/run/destination-processes?endpoint=9.9.9.9&protocol=UDP");
  await user.click(screen.getByRole("button", { name: "Open 2 matching flows" }));
  expect(onFlows).toHaveBeenCalledWith({ endpoint: "9.9.9.9", protocol: "UDP", snapshotId: "snap", processKey: "key", name: "worker" });
  await user.click(screen.getByRole("button", { name: "Periodic traffic" }));
  expect(onFinding).toHaveBeenCalledWith("f-other");
});

it("keeps capture-host process information out of the private map", async () => {
  window.history.replaceState({}, "", "/dashboard?privacy=1");
  const data = completedAnalysis({ dashboard: { home: { lat: 0, lon: 0, city: "Home" }, map_flows: [
    { ip: "9.9.9.9", city: "City", country: "Country", continent: "Region", coordinates: [20, 10],
      packets: 1, bytes: "1 KB", protocols: ["UDP"], traffic_slices: [] },
  ] } });
  const { calls } = installWorkbenchFetch({}, () => processResponse([worker]));
  render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "run" }} onNavigate={vi.fn()} />);
  await waitFor(() => expect(screen.getByText("Selected destination")).toBeVisible(), { timeout: 5000 });
  expect(screen.queryByRole("region", { name: "Processes on capture host" })).toBeNull();
  expect(calls.some(call => call.url.includes("/destination-processes"))).toBe(false);
});
