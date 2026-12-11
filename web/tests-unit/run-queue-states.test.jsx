import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AnalyzeScreen } from "../src/features/analyze/AnalyzeScreen.jsx";
import { buildBootstrap } from "./fixtures/bootstrap.js";
import { renderScreen } from "./render.jsx";

// The state table shared with tests/test_run_queue_states.py. That test produces every `job` row with the real
// worker, job store and jobs endpoint, read under three time zones; this one renders the same rows.
const STATES = JSON.parse(readFileSync(resolve(__dirname, "../../tests/fixtures/run_queue_states.json"), "utf8"));

// Every combination the reviews used: a settings skip and a runtime skip (running, failed, completed),
// a deadline, a reclaimed attempt, old report retries, and jobs from before attempts recorded their own stage outcomes.
const REQUIRED = [
  "settings-skip/running-yara-published",
  "settings-skip/running-saved",
  "settings-skip/failed",
  "settings-skip/completed",
  "runtime-skip/running-before-save",
  "runtime-skip/running-provider-call",
  "runtime-skip/running-saved",
  "runtime-skip/running-report",
  "runtime-skip/failed",
  "runtime-skip/completed",
  "deadline/running-saved",
  "deadline/completed",
  "reclaimed/first-attempt-saved",
  "reclaimed/second-attempt-provider-call",
  "reclaimed/second-attempt-saved",
  "reclaimed/completed",
  "legacy-retry/generated",
  "legacy-retry/generated-gzip",
  "legacy-retry/missing-key",
  "legacy-retry/failed",
  "legacy-retry/deadline-missing-key",
  "before-upgrade/failed",
  "before-upgrade/failed-unsaved",
];

const STATE_CLASS = { done: "done", "in progress": "active", skipped: "skipped" };

describe("run queue state table", () => {
  it("covers every state the backend test produces", () => {
    expect(Object.keys(STATES).sort()).toEqual([...REQUIRED].sort());
  });

  it("renders the checklist of every state as the table says", async () => {
    const rendered = {};
    // The Run queue shows one case's run at a time, so each case's rows are rendered together.
    const cases = [...new Set(Object.values(STATES).map(({ job }) => job.case_id))];
    for (const caseId of cases) {
      const states = Object.entries(STATES).filter(([, { job }]) => job.case_id === caseId);
      const view = await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: states.map(([, { job }]) => job) }));
      for (const [state, { job }] of states) {
        const list = screen.getByRole("list", { name: `Pipeline stages for ${job.name}` });
        const items = within(list).getAllByRole("listitem");
        rendered[state] = items.map((item) => item.getAttribute("aria-label"));
        for (const item of items) {
          // The mark matches the words: a tick only on "done", the skipped mark and text only on "skipped".
          const text = item.getAttribute("aria-label").split(", ")[1].split(":")[0];
          for (const [words, className] of Object.entries(STATE_CLASS)) {
            expect(item.classList.contains(className), `${state}: ${item.getAttribute("aria-label")}`).toBe(words === text);
          }
          expect(item.textContent.includes("Skipped"), `${state}: ${item.getAttribute("aria-label")}`).toBe(text === "skipped");
        }
      }
      view.unmount();
    }
    expect(rendered).toEqual(Object.fromEntries(Object.entries(STATES).map(([state, { checklist }]) => [state, checklist])));
  });
});

it("renders a recorded DNS skip in a running job in privacy view", async () => {
  window.history.replaceState(null, "", "/analyze/run-queue?privacy=1");
  const job = {
    id: "j_1234", case_id: "case-1", name: "tiny.pcap", status: "running",
    stage: "TLS certificates", completed_stages: 5, total_stages: 10, stage_progress: 0,
    stages: ["pcap_count", "pyshark_pass", "zeek", "dns_analysis_skipped"], skip_reasons: {},
  };
  await renderScreen(AnalyzeScreen, { subPage: "run-queue" }, buildBootstrap({ jobs: [job] }));
  expect(screen.getByRole("listitem", { name: "DNS analysis, skipped" })).toHaveClass("skipped");
});
