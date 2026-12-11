import userEvent from "@testing-library/user-event";
import { FlowSupportingFrames } from "../src/features/investigate/FlowSupportingFrames.jsx";
import { render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { completedAnalysis } from "./fixtures/bootstrap.js";
import { SNAPSHOT_ID, evidencePage, evidenceRecord, flowRecord } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { renderScreen, renderWorkbench } from "./render.jsx";

const FIRST = evidenceRecord({ id: "ev-1", value: "203.0.113.10" });
const SECOND = evidenceRecord({ id: "ev-2", value: "c2.example.test", type: "domain", severity: "medium" });
const FLOW = flowRecord({ processes: [{
  pid: 20, name: "test receiver", count: 2, frames: [1, 2], role: "native", section: 1, interface: 0, start_time: null,
}] });
const FLOW_PAGE_2 = flowRecord({ id: "flow-2", src: "10.0.0.9", dst: "198.51.100.20", count: 3 });

/** Answers the inventory pages (limit 100) and the complete export pages (limit 200). */
function answerEvidencePages(call) {
  if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
  const parsed = new URL(call.url, "http://127.0.0.1");
  const kind = parsed.searchParams.get("kind");
  const limit = parsed.searchParams.get("limit");
  const cursor = parsed.searchParams.get("cursor");
  const snapshot = parsed.searchParams.get("snapshot_id");
  if (kind === "evidence" && limit === "100") {
    if (cursor === "page-2") {
      return jsonResponse(evidencePage({ items: [SECOND], totalMatching: 2 }));
    }
    return jsonResponse(evidencePage({ items: [FIRST], nextCursor: "page-2", totalMatching: 2 }));
  }
  if (kind === "evidence" && limit === "200") {
    if (cursor === "export-2") {
      expect(snapshot).toBe(SNAPSHOT_ID);
      return jsonResponse(evidencePage({ items: [SECOND], totalMatching: 2 }));
    }
    return jsonResponse(evidencePage({ items: [FIRST], nextCursor: "export-2", totalMatching: 2 }));
  }
  if (kind === "flows" && limit === "200") {
    if (cursor === "flows-2") {
      expect(snapshot).toBe(SNAPSHOT_ID);
      return jsonResponse(evidencePage({ items: [FLOW_PAGE_2], totalMatching: 2 }));
    }
    return jsonResponse(evidencePage({ items: [FLOW], nextCursor: "flows-2", totalMatching: 2 }));
  }
  return undefined;
}

describe("evidence pagination and export", () => {
  it("opens the exact original frames for a selected capture-host process", async () => {
    window.history.replaceState(null, "", "/investigate/raw-data");
    const { user, calls } = await renderWorkbench(completedAnalysis(), (call) => {
      if (call.method === "GET" && call.url.includes("kind=flows")) return jsonResponse(evidencePage({ items: [FLOW] }));
      if (call.url.endsWith("/lineage-filters")) return jsonResponse({ filter: "frame.number in {1, 2}" });
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: /10\.0\.0\.8.*203\.0\.113\.10/ }, { timeout: 5000 }));
    const group = await screen.findByRole("region", { name: "Processes on capture host" });
    expect(group).toHaveTextContent("test receiver");
    expect(group).toHaveTextContent("PID 20");
    await user.click(within(group).getByRole("button", { name: "View frames" }));
    expect(await screen.findByRole("dialog")).toHaveTextContent("Packet lineage");
    await waitFor(() => expect(calls.find((call) => call.url.endsWith("/lineage-filters"))?.body).toBe(JSON.stringify({ frames: [1, 2] })));
  });

  it("pages the saved inventory", async () => {
    const { user } = await renderWorkbench(completedAnalysis(), answerEvidencePages);

    await user.click(screen.getByRole("button", { name: "Investigate" }));
    expect(await screen.findByRole("heading", { name: "Complete saved evidence inventory" })).toBeVisible();
    expect(await screen.findByText("2 matching records · 1 on this page")).toBeVisible();
    expect(screen.getByText("203.0.113.10")).toBeVisible();
    const previous = screen.getByRole("button", { name: "Previous page" });
    const next = screen.getByRole("button", { name: "Next page" });
    expect(previous).toBeDisabled();
    expect(next).toBeEnabled();

    await user.click(next);
    expect(await screen.findByText("c2.example.test")).toBeVisible();
    expect(screen.queryByText("203.0.113.10")).not.toBeInTheDocument();
    expect(screen.getByText("2 matching records · 1 on this page")).toBeVisible();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
  });

  it("downloads the complete evidence and flow export from Reports → Exports", async () => {
    const blobs = [];
    const downloads = [];
    const originalCreate = URL.createObjectURL;
    const originalRevoke = URL.revokeObjectURL;
    const originalClick = HTMLAnchorElement.prototype.click;
    URL.createObjectURL = (blob) => {
      blobs.push(blob);
      return "blob:evidence";
    };
    URL.revokeObjectURL = () => {};
    HTMLAnchorElement.prototype.click = function recordDownload() {
      if (this.download) downloads.push(this.download);
    };

    try {
      const { user, calls } = await renderScreen(ReportsScreen, { subPage: "exports" }, completedAnalysis(), answerEvidencePages);
      const heading = screen.getByRole("heading", { name: "Analysis evidence · JSON" });
      const card = heading.closest("article, section");
      await user.click(within(card).getByRole("button", { name: /Download/ }));

      await waitFor(() => expect(downloads).toEqual(["pcap-hunter-evidence.json"]));
      expect(blobs).toHaveLength(1);
      const payload = JSON.parse(await blobs[0].text());
      expect(payload.items.map((item) => item.value)).toEqual(["203.0.113.10", "c2.example.test"]);
      expect(payload.raw_flows).toEqual([
        expect.objectContaining({ src: "10.0.0.8", dst: "203.0.113.10" }),
        expect.objectContaining({ src: "10.0.0.9", dst: "198.51.100.20" }),
      ]);
      expect(payload.flow_count).toBe(2);
      expect(payload.raw_flows[0]).not.toHaveProperty("processes");
      const evidenceExport = calls.filter((call) => call.url.includes("kind=evidence") && call.url.includes("limit=200"));
      const flowExport = calls.filter((call) => call.url.includes("kind=flows") && call.url.includes("limit=200"));
      expect(evidenceExport.map((call) => new URL(call.url, "http://127.0.0.1").searchParams.get("cursor"))).toEqual([null, "export-2"]);
      expect(new URL(evidenceExport[1].url, "http://127.0.0.1").searchParams.get("snapshot_id")).toBe(SNAPSHOT_ID);
      expect(flowExport.map((call) => new URL(call.url, "http://127.0.0.1").searchParams.get("cursor"))).toEqual([null, "flows-2"]);
      expect(new URL(flowExport[1].url, "http://127.0.0.1").searchParams.get("snapshot_id")).toBe(SNAPSHOT_ID);
    } finally {
      URL.createObjectURL = originalCreate;
      URL.revokeObjectURL = originalRevoke;
      HTMLAnchorElement.prototype.click = originalClick;
    }
  });
});

describe("raw data counts", () => {
  const ONE_PACKET = flowRecord({ id: "flow-1-packet", src: "10.0.0.7", dst: "198.51.100.7", proto: "UDP", count: 1 });
  const answerFlows = (items, totalMatching = items.length) => (call) =>
    call.method === "GET" && call.url.includes("kind=flows") ? jsonResponse(evidencePage({ items, totalMatching })) : undefined;

  it("reads one packet in the singular and more packets in the plural", async () => {
    window.history.replaceState(null, "", "/investigate/raw-data");
    await renderWorkbench(completedAnalysis(), answerFlows([ONE_PACKET, FLOW_PAGE_2]));

    const single = await screen.findByRole("button", { name: /10\.0\.0\.7.*198\.51\.100\.7/ }, { timeout: 5000 });
    expect(within(single).getByText("UDP · 1 packet")).toBeVisible();
    const several = screen.getByRole("button", { name: /10\.0\.0\.9.*198\.51\.100\.20/ });
    expect(within(several).getByText("TCP · 3 packets")).toBeVisible();
    expect(screen.getByText("2 matching records · 2 on this page")).toBeVisible();
  });

  it("reads a single match as one matching record", async () => {
    window.history.replaceState(null, "", "/investigate/raw-data");
    await renderWorkbench(completedAnalysis(), answerFlows([ONE_PACKET]));

    expect(await screen.findByText("1 matching record · 1 on this page", {}, { timeout: 5000 })).toBeVisible();
  });

  it("keeps the singular wording while privacy view masks the endpoints", async () => {
    window.history.replaceState(null, "", "/investigate/raw-data?privacy=1");
    await renderWorkbench(completedAnalysis(), answerFlows([ONE_PACKET]));

    expect(await screen.findByText("UDP · 1 packet", {}, { timeout: 5000 })).toBeVisible();
    expect(screen.getByText("1 matching record · 1 on this page")).toBeVisible();
    expect(document.body).not.toHaveTextContent("10.0.0.7");
    expect(document.body).not.toHaveTextContent("198.51.100.7");
  });
});

it("keeps uncertified legacy observations separate from shared frames and expands the retained sample", async () => {
  const user = userEvent.setup();
  const selected = {...FLOW.processes[0], frames: [1, 2, 3, 4, 5, 6], count: 9};
  render(<FlowSupportingFrames flow={flowRecord({
    processes: [selected, {...selected, role: "darwin_effective", name: null, pid: 21, frames: [2], count: 1}],
    matching_process_indices: [0],
  })} />);
  const group = screen.getByRole("region", {name:"Supporting frames"});
  expect(group).toHaveTextContent("6 retained");
  expect(within(group).queryByRole("button", {name: /Only selected process/})).toBeNull();
  expect(within(group).getByRole("button", {name: "Frame #2 · Shared candidates"})).toBeVisible();
  expect(within(group).queryByRole("button", {name: /Frame #6/})).toBeNull();
  await user.click(within(group).getByRole("button", {name: "Show all 6 frames"}));
  expect(within(group).getByRole("button", {name: "Frame #6 · Exclusivity unknown"})).toBeVisible();
});
