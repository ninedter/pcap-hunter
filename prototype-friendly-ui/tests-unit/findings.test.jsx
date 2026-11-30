import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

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
});
