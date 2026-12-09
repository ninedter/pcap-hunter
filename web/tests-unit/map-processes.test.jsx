import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { FlowSupportingFrames } from "../src/features/investigate/FlowSupportingFrames.jsx";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { DestinationProcesses } from "../src/features/dashboard/DestinationProcesses.jsx";
import { evidencePage, flowRecord } from "./fixtures/evidence.js";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { installWorkbenchFetch, jsonResponse } from "./fetch.js";
import { renderWorkbench } from "./render.jsx";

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
  window.history.replaceState({mapProcess: { analysisId: "run", instanceKey: "hidden", snapshotId: "private" }}, "", "/dashboard?privacy=1");
  const data = completedAnalysis({ dashboard: { home: { lat: 0, lon: 0, city: "Home" }, map_flows: [
    { ip: "9.9.9.9", city: "City", country: "Country", continent: "Region", coordinates: [20, 10],
      packets: 1, bytes: "1 KB", protocols: ["UDP"], traffic_slices: [] },
  ] } });
  const { calls } = installWorkbenchFetch({}, () => processResponse([worker]));
  render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "run" }} onNavigate={vi.fn()} />);
  await waitFor(() => expect(screen.getByText("Selected destination")).toBeVisible(), { timeout: 5000 });
  expect(screen.queryByRole("region", { name: "Processes on capture host" })).toBeNull();
  expect(calls.some(call => call.url.includes("/destination-processes"))).toBe(false);
  expect(calls.some(call => call.url.includes("/process-destinations"))).toBe(false);
});

it("opens the selected instance on the existing map and passes the exact endpoint and snapshot to Raw data", async () => {
  const instanceKey = "a".repeat(32), snapshot = "b".repeat(64);
  const geo = { ip: "9.9.9.9", city: "Paris", country: "France", continent: "Europe", coordinates: [2, 48],
    packets: 10, bytes: "1 KB", protocols: ["UDP"], traffic_slices: [] };
  const unrelated = {...geo, ip: "8.8.8.8", city: "Other city"};
  const {user, calls} = await renderWorkbench(completedAnalysis({ dashboard: { map_flows: [unrelated] } }), ({url}) => {
    if (url.includes("/findings?include_processes")) return jsonResponse({
      findings: [{ id: "f", title: "Periodic traffic", severity: "high", detector: "beacon" }],
      process_correlations: { snapshot_id: snapshot, links: [], instances: [{ ...worker, section: 1, interface: 0,
        instance_key: instanceKey, findings: [{ finding_id: "f", frames: [1], shared_frames: [] }] }] },
    });
    if (url.includes("/lineage-filters")) return jsonResponse({tshark: "tshark -Y frame.number==8"});
    if (url.includes("/evidence?") && url.includes("instance_key=")) {
      return jsonResponse(evidencePage({ items: [flowRecord({
        snapshot_id: snapshot, matching_process_indices: [1], source_artifact_sha256: "c".repeat(64),
        processes: [
          {...worker, name: "broker", pid: 7, frames: [8, 15], count: 2, single_frames: [15]},
          {...worker, frames: [7, 8, 9], count: 4, single_frames: [7, 8]},
        ],
      })] }));
    }
    if (url.includes("/process-destinations?")) return jsonResponse({ snapshot_id: snapshot, mapped: [geo], endpoints: [
      { ip: geo.ip, packets: 10, byte_count: 512, protocols: ["UDP"], flow_count: 1, candidate_count: 0 },
      { ip: "10.0.0.7", packets: 10, byte_count: 512, protocols: ["UDP"], flow_count: 1, candidate_count: 1 },
    ] });
  });
  await user.click(screen.getByRole("button", {name: "Findings"}));
  const instances = await screen.findByRole("list", {name: "Filter findings by process instance"});
  await user.click(within(instances).getByRole("button", {name: /worker/}));
  await user.click(screen.getByRole("button", {name: "View destinations on map"}));
  await screen.findByRole("button", {name: "Open 1 matching flow"});
  expect(screen.queryByText("Other city")).toBeNull();
  const mapQuery = new URL(calls.find(c=>c.url.includes("/process-destinations?")).url, "http://localhost");
  expect(mapQuery.searchParams.get("instance_key")).toBe(instanceKey);
  expect(mapQuery.searchParams.get("snapshot_id")).toBe(snapshot);
  await user.click(screen.getByRole("button", {name: /10\.0\.0\.7/}));
  await user.click(screen.getByRole("button", {name: "Open 1 matching flow"}));
  await waitFor(() => expect(calls.some(c=>c.url.includes("instance_key=") && c.url.includes("/evidence?"))).toBe(true));
  const raw = new URL(calls.find(c=>c.url.includes("instance_key=") && c.url.includes("/evidence?")).url, "http://localhost");
  expect(Object.fromEntries(raw.searchParams)).toMatchObject({ kind: "flows", instance_key: instanceKey, snapshot_id: snapshot, endpoint: "10.0.0.7" });
  expect(calls.some(c=>c.url.includes("/destination-processes?"))).toBe(false);
  const supporting = await screen.findByRole("region", {name: "Supporting frames"});
  const shared = within(supporting).getByRole("button", {name: "Frame #8 · Shared candidates"});
  expect(within(supporting).getByRole("button", {name: "Frame #7 · Only selected process"})).toBeVisible();
  expect(within(supporting).getByRole("button", {name: "Frame #9 · Exclusivity unknown"})).toBeVisible();
  expect(within(supporting).queryByRole("button", {name: /Frame #15/})).toBeNull();
  expect(supporting).toHaveTextContent("Process observations for this flow are partial");
  await user.click(shared);
  const modal = await screen.findByRole("dialog", {name: "Packet lineage"});
  const candidates = within(modal).getByRole("list", {name: "Recorded process candidates"});
  expect(candidates.children).toHaveLength(2);
  expect(candidates.children[1]).toHaveTextContent("worker · PID 4 · Selected");
  expect(candidates.children[0]).not.toHaveTextContent("Selected");
  await waitFor(() => expect(calls.filter(c => c.url.includes("/lineage-filters")).at(-1)).toMatchObject({
    url: expect.stringContaining("capture_sha256=" + "c".repeat(64)), body: JSON.stringify({frames: [8]}),
  }));
  await user.keyboard("{Escape}");
  expect(shared).toHaveFocus();
  await user.click(within(supporting).getByRole("button", {name: "Frame #7 · Only selected process"}));
  expect(within(screen.getByRole("dialog")).getAllByRole("listitem")).toHaveLength(1);
  await user.keyboard("{Escape}");
  await user.click(screen.getByRole("button", {name: "Clear", exact: true}));
  expect(screen.queryByRole("region", {name: "Supporting frames"})).toBeNull();

});

it("keeps an unavailable or empty process map scoped until the analyst clears it", async () => {
  window.history.replaceState({mapProcess: { analysisId: "run", instanceKey: "a".repeat(32),
    snapshotId: "b".repeat(64), name: "worker", pid: 4, section: 1, interface: 0, start_time: "2026-01-01T00:00:00Z" }}, "", "/dashboard");
  const user = userEvent.setup();
  const data = completedAnalysis({ dashboard: { map_flows: [
    { ip: "9.9.9.9", city: "Full capture city", country: "France", continent: "Europe", coordinates: [2, 48],
      packets: 2, bytes: "1 KB", protocols: ["UDP"], traffic_slices: [] },
  ] } });
  let attempts = 0;
  installWorkbenchFetch({}, ({url}) => {
    if (url.includes("/process-destinations?")) {
      return ++attempts === 1 ? new Response("", {status: 503}) : jsonResponse({snapshot_id: "b".repeat(64), endpoints: [], mapped: []});
    }
  });
  render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "run" }} onNavigate={vi.fn()} />);
  const error = await screen.findByRole("alert");
  expect(error).toHaveTextContent("Could not load process destinations");
  expect(screen.queryByRole("button", {name: /Open .*matching flow/})).toBeNull();
  await user.click(within(error).getByRole("button", {name:"Retry"}));
  expect(await screen.findByText(/No matching endpoints for this process/)).toBeVisible();
  expect(screen.queryByRole("region", {name:"Processes on capture host"})).toBeNull();
  await user.click(screen.getByRole("button", {name:"Clear process filter"}));
  expect(await screen.findByRole("region", {name:"Processes on capture host"})).toBeVisible();
});

it("pivots from a shared frame to the other lifetime’s evidence and restores the candidate on Back", async () => {
  const snapshot = "b".repeat(64), workerKey = "a".repeat(32), brokerKey = "c".repeat(32);
  const analysisId = "analysis-1", endpoint = "9.9.9.9";
  const common = {role: "native", section: 1, interface: 0, name: "worker", pid: 42,
    start_time: "2026-01-01T00:00:00.000000001Z", frames: [2, 4], count: 2, single_frames: [4]};
  const broker = {...common, name: "socket-broker", pid: 99, frames: [2], count: 1, single_frames: []};
  const flow = flowRecord({id: "d".repeat(32), snapshot_id: snapshot, dst: endpoint, processes: [common, broker]});
  window.history.replaceState({investigateTab: "raw", mapFlows: {
    analysisId, snapshotId: snapshot, instanceKey: workerKey, endpoint, name: "worker · PID 42",
  }}, "", "/investigate?analysis_id=analysis-1");
  const finding = {id: "beacon", title: "Periodic traffic", severity: "high", detector: "beacon"};
  const {user, calls} = await renderWorkbench(completedAnalysis(), ({url}) => {
    if (url.includes("/evidence?")) return jsonResponse(evidencePage({items: [{
      ...flow, matching_process_indices: [url.includes(brokerKey) ? 1 : 0],
    }]}));
    if (url.includes("/lineage-filters")) return jsonResponse({tshark: "frame.number == 2"});
    if (url.endsWith(`/flows/${flow.id}/frames/2/candidates/1?snapshot_id=${snapshot}`)) return jsonResponse({
      identity: "resolved", instance_key: brokerKey, endpoints: [{ip: endpoint, flow_count: 1, candidate_count: 1}], endpoint_count: 1,
      findings: [{id: finding.id, title: finding.title, basis: "shared"}],
    });
    if (url.includes("/findings?include_processes=true")) return jsonResponse({ findings: [finding,
      { ...finding, id: "unrelated", title: "Unrelated finding" }], process_correlations: { snapshot_id: snapshot,
      instances: [{ ...broker, instance_key: brokerKey, findings: [{ finding_id: finding.id, frames: [], shared_frames: [2] }] }], links: [] } });
    if (url.includes("/process-destinations?")) return jsonResponse({snapshot_id: snapshot, mapped: [],
      endpoints: [{ip: endpoint, flow_count: 1, packets: 1, byte_count: 64, protocols: ["TCP"], candidate_count: 1}]});
  });
  await user.click(await screen.findByRole("button", {name: "Frame #2 · Shared candidates"}));
  expect(calls.some(call => call.url.includes("/candidates/"))).toBe(false);
  await user.click(screen.getByRole("button", {name: "socket-broker · PID 99"}));
  const details = () => screen.findByRole("region", {name: "Evidence for socket-broker · PID 99"});
  let pane = await details();
  expect(await within(pane).findByText("Shared-candidate evidence only")).toBeVisible();
  expect(within(pane).getByText(/No retained frame identifies this process as the sole candidate/)).toBeVisible();
  await user.click(within(pane).getByRole("button", {name: finding.title}));
  expect(await screen.findByRole("heading", {name: finding.title})).toBeVisible();
  expect(screen.queryByRole("heading", {name: "Unrelated finding"})).toBeNull();
  expect(document.activeElement.id).toBe("finding-card-beacon");
  window.history.back();
  pane = await details();
  await user.click(await within(pane).findByRole("button", {name: "View destinations on map"}));
  await screen.findByRole("button", {name: "Open 1 matching flow"});
  expect(window.history.state.mapProcess).toMatchObject({analysisId, snapshotId: snapshot, instanceKey: brokerKey, pid: 99});
  window.history.back();
  pane = await details();
  await user.click(await within(pane).findByRole("button", {name: endpoint + " · 1 matching flow"}));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(window.history.state.mapFlows).toMatchObject({analysisId, snapshotId: snapshot, instanceKey: brokerKey, endpoint});
  expect(await screen.findByRole("button", {name: "Frame #2 · Shared candidates"})).toBeVisible();
  expect(screen.queryByRole("button", {name: /Frame #4/})).toBeNull();
  window.history.back();
  pane = await details();
  expect(await within(pane).findByText("Shared-candidate evidence only")).toBeVisible();
  await user.keyboard("{Escape}");
  expect(window.history.state.frameReturn).toBeUndefined();
});

it("keeps incomplete candidate identity on the frame and retries without opening unrelated evidence", async () => {
  const user = userEvent.setup(), navigate = vi.fn();
  const obs = { ...worker, frames: [8], single_frames: [], count: 1 };
  const flow = flowRecord({ processes: [
    { ...obs, name: "elsewhere", frames: [9] }, obs, { ...obs, role: "darwin", name: "legacy", start_time: null },
  ], matching_process_indices: [1] });
  let attempts = 0;
  const { calls } = installWorkbenchFetch({}, ({url}) => {
    if (url.includes("/lineage-filters")) return jsonResponse({tshark: "frame.number == 8"});
    if (url.includes("/candidates/2?")) return ++attempts === 1 ? new Response("", {status: 503})
      : jsonResponse({ identity: "incomplete", instance_key: null, endpoints: [], findings: null });
  });
  render(<FlowSupportingFrames flow={flow} onNavigate={navigate} />);
  await user.click(screen.getByRole("button", {name:"Frame #8 · Shared candidates"}));
  await user.click(screen.getByRole("button", {name:/legacy/}));
  const pane = screen.getByRole("region", {name:/Evidence for legacy/});
  await user.click(await within(pane).findByRole("button", {name:"Retry"}));
  expect(await within(pane).findByText(/lacks a verified process lifetime/)).toBeVisible();
  expect(within(pane).queryByRole("button")).toBeNull();
  expect(calls.filter(c => c.url.includes("/frames/8/candidates/2?"))).toHaveLength(2);
  expect(navigate).not.toHaveBeenCalled();
});
