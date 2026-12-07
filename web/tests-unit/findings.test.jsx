import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { installWorkbenchFetch, jsonResponse } from "./fetch.js";
import { DetectorFindings } from "../src/features/findings/DetectorFindings.jsx";
import { buildBootstrap, completedAnalysis } from "./fixtures/bootstrap.js";
import { renderWorkbench } from "./render.jsx";

describe("findings verdict", () => {
  it("states the high-risk verdict and the stages an offline run skipped", async () => {
    const { user } = await renderWorkbench(completedAnalysis());
    await user.click(screen.getByRole("button", { name: "Findings" }));
    await screen.findByRole("heading", { level: 1, name: "Findings" }, { timeout: 5_000 });

    const heading = await screen.findByRole("heading", {
      level: 2,
      name: "High risk: 2 high-severity indicators and 1 YARA match",
    });
    expect(heading.closest("[aria-live=polite]")).toBeTruthy();
    const skipped = screen.getAllByRole("status").find((region) => (
      within(region).queryByRole("heading", { name: "Stages skipped by network policy" })
    ));
    expect(skipped).toBeTruthy();
    expect(within(skipped).getByText("OSINT skipped by Offline policy.")).toBeVisible();
    expect(within(skipped).getByText("rDNS skipped by Offline policy.")).toBeVisible();
    expect(within(skipped).getByText("Cloud AI report skipped by Offline policy.")).toBeVisible();
  });

  it("does not treat a missing analysis as a clean result", async () => {
    const { user } = await renderWorkbench(buildBootstrap());
    await user.click(screen.getByRole("button", { name: "Findings" }));

    expect(await screen.findByRole("heading", { level: 2, name: "No analysis yet" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Analyze a capture" })).toBeVisible();
  });

  it("discloses sampled evidence when opening packet lineage from a saved finding", async () => {
    const { user } = await renderWorkbench(completedAnalysis(), ({ url }) => {
      if (url.endsWith("/findings?include_processes=true")) {
        return jsonResponse({ findings: [{
          id: "f_notice", title: "Zeek notice", detector: "notice", severity: "medium",
          summary: "Observed notice", evidence_sampled: true,
          evidence_refs: [{ source: "zeek.notice", uid: "Cnotice", frames: [] }],
        }] });
      }
      if (url.endsWith("/lineage-filters")) return jsonResponse({ jq: "jq notice.log" });
    });
    await user.click(screen.getByRole("button", { name: "Findings" }));
    await user.click(await screen.findByRole("button", { name: "Packet lineage" }));
    const dialog = await screen.findByRole("dialog", { name: "Packet lineage" });
    expect(within(dialog).getByText("This detection retains a sample of its contributing observations.")).toBeVisible();
  });

  it("opens exact support on either finding and pivots across an active detector filter", async () => {
    const findings = [
      { id: "a", title: "Periodic traffic", detector: "beacon", severity: "high", summary: "Peer A" },
      { id: "b", title: "Outbound asymmetry", detector: "flow_exfil", severity: "high", summary: "Peer B" },
    ];
    const link = {
      name: "test-worker", pid: 42, start_time: "09:08 UTC", section: 1, interface: 0,
      left: { finding_id: "a", frames: [41, 77], shared_frames: [185], sampled: false },
      right: { finding_id: "b", frames: [233, 239], shared_frames: [], sampled: false },
    };
    const { user, calls } = await renderWorkbench(completedAnalysis(), ({ url }) => {
      if (url.endsWith("/findings?include_processes=true")) {
        return jsonResponse({ findings, process_correlations: { links: [link], limited: false, legacy_observations: false } });
      }
      if (url.endsWith("/lineage-filters")) return jsonResponse({ filter: "test filter" });
    });
    await user.click(screen.getByRole("button", { name: "Findings" }));
    const detectors = await screen.findByRole("list", { name: "Filter findings by detector" });
    await user.click(within(detectors).getByRole("button", { name: /beacon/ }));
    await user.click(screen.getByRole("button", { name: "Related by process · test-worker" }));

    const selections = [
      ["this finding’s supporting frames", [41, 77]],
      ["related finding’s supporting frames", [233, 239]],
      ["this finding’s shared-candidate frames", [185]],
    ];
    for (const [label, frames] of selections) {
      await user.click(screen.getByRole("button", { name: `View ${label} in packet lineage` }));
      const dialog = await screen.findByRole("dialog", { name: "Packet lineage" });
      const request = calls.filter(call => call.url.endsWith("/lineage-filters")).at(-1);
      expect(JSON.parse(request.body)).toEqual({ frames });
      await user.click(within(dialog).getByRole("button", { name: "Close packet lineage" }));
    }

    await user.click(screen.getByRole("button", { name: "Outbound asymmetry" }));
    const target = (await screen.findByRole("heading", { name: "Outbound asymmetry" })).closest("article");
    const toggle = within(target).getByRole("button", { name: "Related by process · test-worker" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(within(target).getByRole("button", { name: "Periodic traffic" })).toBeVisible();
  });

  it("explains how to check older process observations", async () => {
    const { user } = await renderWorkbench(completedAnalysis(), ({ url }) => {
      if (url.endsWith("/findings?include_processes=true")) {
        return jsonResponse({ findings: [], process_correlations: { links: [], limited: false, legacy_observations: true } });
      }
    });
    await user.click(screen.getByRole("button", { name: "Findings" }));
    expect(await screen.findByText(/Reanalyze the original capture/)).toBeVisible();
    expect(screen.queryByRole("button", { name: /Related by process/ })).toBeNull();
  });

  it("omits the process projection in privacy view", async () => {
    window.history.replaceState({}, "", "/findings?privacy=1");
    const findings = [{ id: "p", title: "Periodic traffic", severity: "medium", detector: "beacon", summary: "Observation" }];
    const { calls } = installWorkbenchFetch({}, () => jsonResponse({ findings }));
    render(<DetectorFindings analysisId="private-run" />);
    await screen.findByRole("heading", { name: "Periodic traffic" });
    expect(calls.map(call => call.url)).toEqual(["/api/ui/analyses/private-run/findings"]);
    expect(screen.queryByText(/Related by process/)).toBeNull();
  });
});
