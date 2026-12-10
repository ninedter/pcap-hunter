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

  it("shows the skips a running or failed job's settings prove as skipped, never ticked", async () => {
    const atLlm = { stage: "LLM report", progress: 90, completed_stages: 9, stage_progress: 5, stages: null, skip_reasons: { yara_scan: "disabled", osint: "offline" } };
    const jobs = [
      doneJob({ ...atLlm, id: "job-running", name: "running.pcap", status: "running", stage_message: "Generating the saved threat narrative" }),
      doneJob({ ...atLlm, id: "job-failed", name: "failed.pcap", status: "failed", error: "Analysis failed" }),
    ];
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs }));

    for (const name of ["running.pcap", "failed.pcap"]) {
      const list = screen.getByRole("list", { name: `Pipeline stages for ${name}` });
      const yara = within(list).getByRole("listitem", { name: "YARA scanning, skipped: off for this run" });
      expect(yara).toHaveClass("skipped");
      expect(yara).not.toHaveClass("done");
      expect(yara).toHaveTextContent("Skipped · off for this run");
      expect(within(list).getByRole("listitem", { name: "OSINT enrichment, skipped: Offline policy" })).not.toHaveClass("done");
      // The other earlier stages have no proven outcome and keep the progress tick.
      expect(within(list).getByRole("listitem", { name: "HTTP carving, done" })).toHaveClass("done");
    }
  });

  it("uses what a running or failed job's saved analysis records, as the jobs endpoint sends it", async () => {
    // /api/ui/jobs for the review's case: YARA and the AI report on, nothing carved, Offline OSINT. The worker
    // saved the analysis and moved on to the AI report stage; the same job is then marked failed.
    const live = {
      id: "job-live",
      case_id: "case-ui",
      name: "capture.pcap",
      status: "running",
      stage: "LLM report",
      progress: 80,
      completed_stages: 8,
      total_stages: 10,
      stage_progress: 5,
      stage_message: "Generating the saved threat narrative",
      submitted_at: "2026-12-10T22:02:20.514102",
      started_at: "2026-12-10T22:02:20.514964",
      finished_at: null,
      error: null,
      stages: ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan_skipped"],
      skip_reasons: { osint: "offline", yara_scan: "nothing_to_scan" },
    };
    const failed = { ...live, id: "job-failed", name: "failed.pcap", status: "failed", finished_at: "2026-12-10T22:02:21.595778", error: "The AI report stage stopped" };
    // A deadline stopped this run after it was saved: its record says YARA was skipped, with no proven reason.
    const deadline = { ...failed, id: "job-deadline", name: "deadline.pcap", error: "Analysis failed", skip_reasons: { osint: "deadline" } };
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [live, failed, deadline] }));

    for (const [name, yaraName] of [
      ["capture.pcap", "YARA scanning, skipped: nothing to scan"],
      ["failed.pcap", "YARA scanning, skipped: nothing to scan"],
      ["deadline.pcap", "YARA scanning, skipped"],
    ]) {
      const list = screen.getByRole("list", { name: `Pipeline stages for ${name}` });
      const yara = within(list).getByRole("listitem", { name: yaraName });
      expect(yara).toHaveClass("skipped");
      expect(yara).not.toHaveClass("done");
      expect(yara).toHaveTextContent(/^YARA scanningSkipped/);
      expect(within(list).getByRole("listitem", { name: /^OSINT enrichment, skipped: / })).not.toHaveClass("done");
      expect(within(list).getByRole("listitem", { name: "HTTP carving, done" })).toHaveClass("done");
    }
    const running = screen.getByRole("list", { name: "Pipeline stages for capture.pcap" });
    expect(within(running).getByRole("listitem", { name: "LLM report, in progress" })).toHaveClass("active");
    const stopped = screen.getByRole("list", { name: "Pipeline stages for failed.pcap" });
    expect(within(stopped).getByRole("listitem", { name: "LLM report, not started" })).not.toHaveClass("done");
  });

  it("shows the stage a reclaimed job is running as in progress, not an expired attempt's skip", async () => {
    // /api/ui/jobs of 74028a3 for the review's reclaimed job, polled inside the second attempt's OSINT provider
    // call: the first attempt's record and its "not configured" came with it.
    const before = {
      id: "job-reclaimed",
      case_id: "case-ui",
      name: "capture.pcap",
      status: "running",
      stage: "OSINT enrichment",
      progress: 0,
      completed_stages: 0,
      total_stages: 10,
      stage_progress: 5,
      stage_message: "Querying configured reputation providers",
      submitted_at: "2026-12-10T22:30:47.630429",
      started_at: "2026-12-10T22:30:47.869417",
      finished_at: null,
      error: null,
      stages: ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve"],
      skip_reasons: { yara_scan: "disabled", llm: "disabled", osint: "not_configured" },
    };
    // What it sends now: nothing the current attempt saved yet, only the skips its settings prove.
    const now = { ...before, id: "job-now", name: "now.pcap", stages: null, skip_reasons: { yara_scan: "disabled", llm: "disabled" } };
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [before, now] }));

    for (const name of ["capture.pcap", "now.pcap"]) {
      const list = screen.getByRole("list", { name: `Pipeline stages for ${name}` });
      const osint = within(list).getByRole("listitem", { name: "OSINT enrichment, in progress" });
      expect(osint).toHaveClass("active");
      expect(osint).not.toHaveClass("skipped");
      expect(osint).not.toHaveTextContent("Skipped");
      expect(within(list).getByRole("listitem", { name: "YARA scanning, skipped: off for this run" })).toHaveClass("skipped");
    }
  });

  it("shows an AI report whose outcome the finished job cannot prove as not recorded", async () => {
    // An old report retry whose copied warnings leave its own outcome open: no reason for the AI report.
    const job = doneJob({ stages: [...RECORDED, "osint"], skip_reasons: {} });
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [job] }));

    const llm = within(stageList()).getByRole("listitem", { name: "LLM report, not recorded" });
    expect(llm).not.toHaveClass("done");
    expect(llm).not.toHaveClass("skipped");
    expect(llm).not.toHaveTextContent("Skipped");
    expect(within(stageList()).getByRole("listitem", { name: "OSINT enrichment, done" })).toHaveClass("done");
  });

  it("does not tick any stage of a finished job whose result recorded none", async () => {
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [doneJob({ stages: null, skip_reasons: {} })] }));

    const items = within(stageList()).getAllByRole("listitem");
    expect(items.filter((item) => item.classList.contains("done"))).toHaveLength(0);
    expect(within(stageList()).getByRole("listitem", { name: "OSINT enrichment, not recorded" })).toBeVisible();
  });

  it("reads a recorded outcome over a reason, the same on a finished job and a failed one", async () => {
    const both = { stages: [...RECORDED, "osint"], skip_reasons: { osint: "deadline" } };
    const jobs = [
      doneJob({ ...both, id: "job-done", name: "done.pcap" }),
      doneJob({ ...both, id: "job-failed", name: "failed.pcap", status: "failed", stage: "LLM report", completed_stages: 9, stage_progress: 0, error: "Analysis failed" }),
    ];
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs }));

    for (const name of ["done.pcap", "failed.pcap"]) {
      const list = screen.getByRole("list", { name: `Pipeline stages for ${name}` });
      const osint = within(list).getByRole("listitem", { name: "OSINT enrichment, done: time limit reached" });
      expect(osint).toHaveClass("done");
      expect(osint).not.toHaveClass("skipped");
      expect(osint).toHaveTextContent("time limit reached");
      expect(osint).not.toHaveTextContent("Skipped");
    }
  });

  it("renders a queued job's checklist with no ticks", async () => {
    const job = doneJob({
      status: "queued",
      stage: null,
      progress: 0,
      completed_stages: 10,
      stage_progress: 100,
      stage_message: null,
      stages: [...RECORDED, "osint"],
      skip_reasons: { osint: "deadline", llm: "disabled" },
    });
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [job] }));

    const items = within(stageList()).getAllByRole("listitem");
    expect(items.filter((item) => item.classList.contains("done"))).toHaveLength(0);
    expect(within(stageList()).getByRole("listitem", { name: "Packet counting, not started" })).not.toHaveClass("done");
    expect(within(stageList()).getByRole("listitem", { name: "OSINT enrichment, not started: time limit reached" })).not.toHaveClass("done");
    expect(within(stageList()).getByRole("listitem", { name: "LLM report, skipped: off for this run" })).toHaveClass("skipped");
  });
});
