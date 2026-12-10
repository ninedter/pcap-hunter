import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AnalyzeScreen } from "../src/features/analyze/AnalyzeScreen.jsx";
import { buildBootstrap } from "./fixtures/bootstrap.js";
import { renderScreen } from "./render.jsx";

// Offline policy and no AI report: the job reports 10/10 progress steps, the run recorded 8 stages.
const RECORDED = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan"];
const doneJob = (overrides = {}) => ({
  id: "job-1",
  case_id: "case-1",
  name: "sample.pcap",
  status: "done",
  stage: "Complete",
  progress: 100,
  completed_stages: 10,
  total_stages: 10,
  stage_progress: 100,
  stage_message: "All stages completed",
  error: null,
  stages: RECORDED,
  skip_reasons: { osint: "offline", llm: "disabled" },
  ...overrides,
});

const stageList = () => screen.getByRole("list", { name: "Pipeline stages for sample.pcap" });

describe("run queue stage checklist", () => {
  it("shows stages the finished run did not record as skipped with the reason, never ticked", async () => {
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [doneJob()] }));

    const osint = within(stageList()).getByRole("listitem", { name: "OSINT enrichment, skipped: Offline policy" });
    expect(osint).toHaveClass("skipped");
    expect(osint).not.toHaveClass("done");
    expect(osint).toHaveTextContent("Skipped · Offline policy");
    const llm = within(stageList()).getByRole("listitem", { name: "LLM report, skipped: off for this run" });
    expect(llm).toHaveClass("skipped");
    expect(llm).toHaveTextContent("Skipped · off for this run");

    // Same count as the Dashboard's "8/10 stages recorded" for this analysis.
    const items = within(stageList()).getAllByRole("listitem");
    expect(items).toHaveLength(10);
    expect(items.filter((item) => item.classList.contains("done"))).toHaveLength(8);
    expect(within(stageList()).getByRole("listitem", { name: "YARA scanning, done" })).toHaveClass("done");
  });

  it("does not tick any stage of a finished job whose result recorded none", async () => {
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [doneJob({ stages: null, skip_reasons: {} })] }));

    const items = within(stageList()).getAllByRole("listitem");
    expect(items.filter((item) => item.classList.contains("done"))).toHaveLength(0);
    expect(within(stageList()).getByRole("listitem", { name: "OSINT enrichment, not recorded" })).toBeVisible();
  });
});
