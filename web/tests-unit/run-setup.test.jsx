import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { buildBootstrap } from "./fixtures/bootstrap.js";
import { jsonResponse } from "./fetch.js";
import { AnalyzeScreen } from "../src/features/analyze/AnalyzeScreen.jsx";
import { fileOf, renderScreen, renderWorkbench } from "./render.jsx";

describe("run setup", () => {
  it("shows stages skipped by Offline policy and submits the chosen egress and AI toggle", async () => {
    const bootstrap = buildBootstrap({
      config: {
        cfg_llm_provider: "openai",
        cfg_egress_policy: "offline",
        cfg_openai_base_url: "https://api.openai.com/v1",
      },
    });
    const { user, calls, onNavigate } = await renderScreen(AnalyzeScreen, { subPage: "upload" }, bootstrap, (call) => {
      if (call.method === "POST" && call.url.startsWith("/api/ui/uploads")) {
        return jsonResponse({ case_id: "case-1", jobs: [{ job_id: "job-1", name: "sample.pcap" }] });
      }
      return undefined;
    });

    expect(screen.getByText("8 stages · OSINT and cloud AI report skipped")).toBeVisible();
    expect(screen.getAllByText("Skipped by Offline policy").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Cloud AI report skipped by Offline policy")).toBeVisible();
    expect(screen.queryByText("OSINT enrichment")).not.toBeInTheDocument();
    expect(screen.queryByText("LLM report")).not.toBeInTheDocument();

    const egress = screen.getByRole("group", { name: "Network egress for this run" });
    await user.click(within(egress).getByRole("radio", { name: /Full/ }));

    expect(screen.getByText("Top 50 public IPs")).toBeVisible();
    expect(screen.getByText("Enabled · top 50 public IPs")).toBeVisible();
    expect(screen.getByText("Enabled")).toBeVisible();
    expect(screen.getByText("10 stages")).toBeVisible();
    expect(screen.getByText("OSINT enrichment")).toBeVisible();
    expect(screen.getByText("LLM report")).toBeVisible();

    await user.click(screen.getByRole("checkbox", { name: /Generate AI threat report/ }));

    expect(screen.getByText("Off for this run")).toBeVisible();
    expect(screen.getByText("9 stages · AI report off")).toBeVisible();
    expect(screen.queryByText("LLM report")).not.toBeInTheDocument();
    expect(screen.getByText("OSINT enrichment")).toBeVisible();

    const input = document.querySelector("input[type=file]");
    await user.upload(input, fileOf("sample.pcap", 64));
    await user.click(screen.getByRole("button", { name: "Analyze capture" }));

    await waitFor(() => expect(onNavigate).toHaveBeenCalledWith("analyze/run-queue"));
    const upload = calls.find((call) => call.method === "POST" && call.url.startsWith("/api/ui/uploads"));
    expect(upload.url).toBe("/api/ui/uploads?include_llm=false&egress_policy=full");
    expect(upload.body).toBeInstanceOf(FormData);
    expect(upload.body.get("files")).toBeInstanceOf(File);
    expect(upload.body.get("files").name).toBe("sample.pcap");
  });

  it("Edit settings opens LLM & reports, which Run setup summarises, not the last Settings page", async () => {
    window.history.replaceState(null, "", "/settings/runtime-logs");
    const { user } = await renderWorkbench(buildBootstrap());
    expect(await screen.findByRole("heading", { level: 1, name: "Runtime logs" })).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Analyze", exact: true }));
    await screen.findByRole("heading", { level: 1, name: "Upload & configure" });
    await user.click(screen.getByRole("button", { name: "Edit settings" }));

    expect(await screen.findByRole("heading", { level: 1, name: "LLM & reports" })).toBeVisible();
    expect(window.location.pathname).toBe("/settings/llm");
  });
});
