import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AnalyzeScreen } from "../src/features/analyze/AnalyzeScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { buildBootstrap, completedAnalysis } from "./fixtures/bootstrap.js";
import { jsonResponse } from "./fetch.js";
import { fileOf, renderScreen, renderWorkbench } from "./render.jsx";

const DONE_JOB = { id: "job-1", case_id: "case-1", name: "sample.pcap", status: "done" };
const pageTitle = () => screen.getAllByRole("heading", { level: 1 }).map((heading) => heading.textContent);

describe("analyze sub-pages", () => {
  it("accepted batch opens the run queue page", async () => {
    const { user, onNavigate, rerender } = await renderScreen(AnalyzeScreen, { subPage: "upload" }, buildBootstrap(), (call) => {
      if (call.method === "POST" && call.url.startsWith("/api/ui/uploads")) {
        return jsonResponse({ case_id: "case-1", jobs: [{ job_id: "job-1", name: "sample.pcap" }] });
      }
      return undefined;
    });
    expect(pageTitle()).toEqual(["Upload & configure"]);

    await user.upload(document.querySelector("input[type=file]"), fileOf("sample.pcap", 64));
    await user.click(screen.getByRole("button", { name: "Analyze capture" }));

    await waitFor(() => expect(onNavigate).toHaveBeenCalledWith("analyze/run-queue"));
    expect(onNavigate).toHaveBeenCalledTimes(1);
    expect(`${window.location.pathname}${window.location.search}`).toBe("/");

    rerender({ subPage: "run-queue" });
    expect(pageTitle()).toEqual(["Run queue"]);
    expect(screen.getByRole("heading", { level: 2, name: /threat hunting run/ })).toBeVisible();
    expect(screen.queryByRole("button", { name: /Analyze capture/ })).toBeNull();
  });

  it("a queued file survives upload → run queue → upload through the app router", async () => {
    window.history.replaceState(null, "", "/analyze/upload?privacy=1");
    const { user } = await renderWorkbench(buildBootstrap({ jobs: [DONE_JOB] }));
    await user.upload(document.querySelector("input[type=file]"), fileOf("sample.pcap", 64));
    expect(screen.getByText("1 files")).toBeVisible();
    expect(screen.getByRole("button", { name: /^Remove / })).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Run queue" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Run queue" })).toBeVisible();
    expect(`${window.location.pathname}${window.location.search}`).toBe("/analyze/run-queue?privacy=1");

    await user.click(screen.getByRole("button", { name: "New analysis" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Upload & configure" })).toBeVisible();
    expect(`${window.location.pathname}${window.location.search}`).toBe("/analyze/upload?privacy=1");
    // Section-level state: the screen was not remounted, so the queue is intact.
    expect(screen.getByText("1 files")).toBeVisible();
    expect(screen.getByRole("button", { name: /^Remove / })).toBeVisible();
  });

  it("run queue survives a reload", async () => {
    window.history.replaceState(null, "", "/analyze/run-queue");
    await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [DONE_JOB] }));

    expect(pageTitle()).toEqual(["Run queue"]);
    expect(screen.getByText("1/1 — sample.pcap")).toBeVisible();
    expect(screen.queryByRole("button", { name: /Drop PCAP or PCAPNG files here/ })).toBeNull();
    expect(`${window.location.pathname}${window.location.search}`).toBe("/analyze/run-queue");
  });

  it("opens upload for a missing or unknown sub-page and ignores a legacy view query", async () => {
    window.history.replaceState(null, "", "/analyze?view=runs");
    const { rerender } = await renderScreen(AnalyzeScreen, { subPage: null }, buildBootstrap({ jobs: [DONE_JOB] }));
    expect(pageTitle()).toEqual(["Upload & configure"]);
    expect(screen.getByRole("button", { name: /Drop PCAP or PCAPNG files here/ })).toBeVisible();

    rerender({ subPage: "nope" });
    expect(pageTitle()).toEqual(["Upload & configure"]);
  });

  it("the header toggle moves between the two pages without writing a view query", async () => {
    window.history.replaceState(null, "", "/analyze/upload?privacy=1");
    const { user, onNavigate, rerender } = await renderScreen(AnalyzeScreen, { subPage: "upload" }, buildBootstrap({ jobs: [DONE_JOB] }));

    await user.click(screen.getByRole("button", { name: "Run queue" }));
    expect(onNavigate).toHaveBeenLastCalledWith("analyze/run-queue");

    rerender({ subPage: "run-queue" });
    await user.click(screen.getByRole("button", { name: "New analysis" }));
    expect(onNavigate).toHaveBeenLastCalledWith("analyze/upload");
    expect(`${window.location.pathname}${window.location.search}`).toBe("/analyze/upload?privacy=1");
  });
});

describe("reports sub-pages", () => {
  it("reports renders each sub-page", async () => {
    const data = completedAnalysis({ active_capture_name: "Office traffic.pcapng", capture_count: 2 });
    const { rerender } = await renderScreen(ReportsScreen, { subPage: "full-report" }, data);

    expect(pageTitle()).toEqual(["Full report"]);
    expect(screen.getByTitle("Full analysis report")).toHaveAttribute("src", "/api/ui/cases/case-1/report.html?analysis_id=analysis-1");
    expect(screen.getByRole("button", { name: /Download PDF/ })).toBeEnabled();

    rerender({ subPage: "ai-report" });
    expect(pageTitle()).toEqual(["AI threat report"]);
    expect(screen.getByRole("heading", { level: 2, name: "PCAP analysis report" })).toBeVisible();
    expect(screen.getByRole("heading", { level: 2, name: "Evidence coverage" })).toBeVisible();
    // The report names the selected capture beside its metrics, not the capture count.
    const scope = document.querySelector(".report-head p");
    expect(scope).toHaveTextContent("Office traffic.pcapng");
    expect(scope).not.toHaveTextContent("2 captures");
    expect(screen.queryByTitle("Full analysis report")).toBeNull();

    rerender({ subPage: "exports" });
    expect(pageTitle()).toEqual(["Exports"]);
    expect(screen.getAllByRole("heading", { level: 2 }).map((heading) => heading.textContent)).toEqual([
      "PDF report with dashboard",
      "Markdown investigation report",
      "Analysis evidence · JSON",
      "IOC inventory · CSV",
    ]);

    for (const fallback of [null, "nope"]) {
      rerender({ subPage: fallback });
      expect(pageTitle()).toEqual(["Full report"]);
      expect(screen.getByTitle("Full analysis report")).toBeInTheDocument();
    }
  });

  it("keeps the full report hidden in privacy view", async () => {
    window.history.replaceState(null, "", "/reports/full-report?privacy=1");
    await renderScreen(ReportsScreen, { subPage: "full-report" }, completedAnalysis());

    expect(pageTitle()).toEqual(["Full report"]);
    expect(screen.queryByTitle("Full analysis report")).toBeNull();
    expect(screen.getByText(/hidden in privacy view/)).toBeVisible();
    expect(screen.getByRole("button", { name: /Download PDF/ })).toBeDisabled();
  });
});

describe("landmark names", () => {
  // Axe's landmark-unique rule: the app menu is the one unnamed complementary landmark on a page.
  it("upload names its run setup aside apart from the app menu", async () => {
    window.history.replaceState(null, "", "/analyze/upload");
    await renderWorkbench(buildBootstrap());
    expect(await screen.findByRole("heading", { level: 1, name: "Upload & configure" })).toBeVisible();

    expect(screen.getByRole("complementary", { name: "Run setup" })).toHaveTextContent("Run setup");
    expect(screen.getAllByRole("complementary", { name: "" })).toHaveLength(1);
  });

  it("the AI threat report names its details aside apart from the app menu", async () => {
    window.history.replaceState(null, "", "/reports/ai-report");
    await renderWorkbench(completedAnalysis());
    expect(await screen.findByRole("heading", { level: 1, name: "AI threat report" })).toBeVisible();

    const details = screen.getByRole("complementary", { name: "Report details" });
    expect(details).toHaveTextContent("Evidence coverage");
    expect(details).toHaveTextContent("Report configuration");
    expect(screen.getAllByRole("complementary", { name: "" })).toHaveLength(1);
  });
});

describe("no in-page tab bars", () => {
  it("no analyze or report tablist remains", async () => {
    const noTabs = () => {
      expect(screen.queryByRole("tablist")).toBeNull();
      expect(screen.queryByRole("tabpanel")).toBeNull();
      expect(screen.queryAllByRole("tab")).toHaveLength(0);
    };
    const analyze = await renderScreen(AnalyzeScreen, { subPage: "upload" }, buildBootstrap({ jobs: [DONE_JOB] }));
    for (const subPage of ["upload", "run-queue"]) {
      analyze.rerender({ subPage });
      noTabs();
    }
    analyze.unmount();

    const reports = await renderScreen(ReportsScreen, { subPage: "full-report" }, completedAnalysis());
    for (const subPage of ["full-report", "ai-report", "exports"]) {
      reports.rerender({ subPage });
      noTabs();
    }
  });
});
