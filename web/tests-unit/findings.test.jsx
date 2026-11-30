import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { jsonResponse } from "./fetch.js";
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
      if (url.endsWith("/findings")) {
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
});
