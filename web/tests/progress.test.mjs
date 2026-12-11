import test from "node:test";
import assert from "node:assert/strict";

import { readFileSync } from "node:fs";

import { PIPELINE_STAGES, PIPELINE_STAGE_KEYS, STAGE_SKIP_REASON_LABELS, buildStageCoverage, describeJobStages, isActiveJob, jobOutcomeMessage, normalizeJobProgress, pipelineStageIndex, summarizeRunQueue, summarizeStageCoverage } from "../src/progress.js";

test("maps worker stage names to the ten visible pipeline stages", () => {
  assert.equal(pipelineStageIndex("Packet counting (tshark)"), 0);
  assert.equal(pipelineStageIndex("Parsing Packets"), 1);
  assert.equal(pipelineStageIndex("TLS Certificate Analysis"), 4);
  assert.equal(pipelineStageIndex("HTTP carving (tshark)"), 6);
  assert.equal(pipelineStageIndex("OSINT enrichment"), 8);
  assert.equal(pipelineStageIndex("LLM report"), 9);
});

test("uses the active stage to repair a stale completed-stage counter", () => {
  const progress = normalizeJobProgress({
    status: "running",
    stage: "OSINT enrichment",
    completed_stages: 6,
    total_stages: 10,
    stage_progress: 5,
  });

  assert.equal(progress.activeStageIndex, 8);
  assert.equal(progress.completedStages, 8);
  assert.equal(progress.overallProgress, 80);
  assert.equal(progress.stageProgress, 5);
});

test("keeps the LLM stage, checklist, and overall percentage aligned", () => {
  const progress = normalizeJobProgress({
    status: "running",
    stage: "LLM report",
    completed_stages: 7,
    total_stages: 10,
    stage_progress: 50,
  });

  assert.equal(progress.activeStageIndex, 9);
  assert.equal(progress.completedStages, 9);
  assert.equal(progress.overallProgress, 95);
});

test("completed jobs always report full progress", () => {
  assert.deepEqual(normalizeJobProgress({ status: "done", total_stages: 10 }), {
    activeStageIndex: -1,
    completedStages: 10,
    displayStage: "Complete",
    overallProgress: 100,
    stageProgress: 100,
  });
});

test("failed and cancelled jobs keep their partial progress and name the outcome", () => {
  const failed = normalizeJobProgress({ status: "failed", stage: "Zeek processing", completed_stages: 2, total_stages: 10, stage_progress: 40, error: "zeek exited 1" });
  assert.equal(failed.displayStage, "Failed during Zeek processing");
  assert.equal(failed.completedStages, 2);
  assert.equal(failed.overallProgress, 20);
  assert.equal(failed.stageProgress, 0);

  const cancelled = normalizeJobProgress({ status: "cancelled", stage: "", completed_stages: 0, total_stages: 10 });
  assert.equal(cancelled.displayStage, "Cancelled");
  assert.equal(cancelled.overallProgress, 0);
});

test("job outcome text prefers the recorded error and is empty for healthy jobs", () => {
  assert.equal(jobOutcomeMessage({ status: "failed", error: " tshark not found " }), "tshark not found");
  assert.match(jobOutcomeMessage({ status: "failed", error: null }), /did not record a reason/);
  assert.match(jobOutcomeMessage({ status: "cancelled" }), /cancelled before it finished/);
  for (const status of ["queued", "running", "done"]) assert.equal(jobOutcomeMessage({ status, error: "stale" }), "");
  assert.equal(isActiveJob({ status: "queued" }), true);
  assert.equal(isActiveJob({ status: "failed" }), false);
});

test("run queue never reports a failed batch as ready or complete", () => {
  assert.equal(summarizeRunQueue([]).state, "empty");
  assert.equal(summarizeRunQueue([{ status: "running" }, { status: "failed" }]).state, "running");
  assert.match(summarizeRunQueue([{ status: "running" }, { status: "failed" }]).caption, /1 failed so far/);
  assert.equal(summarizeRunQueue([{ status: "done" }, { status: "done" }]).state, "complete");

  const failed = summarizeRunQueue([{ status: "failed" }]);
  assert.equal(failed.state, "failed");
  assert.equal(failed.label, "Failed");
  assert.doesNotMatch(failed.caption, /No active analysis/);

  const partial = summarizeRunQueue([{ status: "done" }, { status: "failed" }, { status: "cancelled" }]);
  assert.equal(partial.state, "partial");
  assert.deepEqual(partial.counts, { total: 3, active: 0, done: 1, failed: 1, cancelled: 1 });
  assert.match(partial.caption, /1 of 3 captures completed; 1 failed and 1 cancelled/);

  const cancelled = summarizeRunQueue([{ status: "cancelled" }, { status: "cancelled" }]);
  assert.equal(cancelled.state, "cancelled");
  assert.match(cancelled.caption, /2 captures cancelled/);
});

// Stage keys recorded by app/pipeline/runner.py and app/api/queue.py.
const FULL_RUN = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan", "osint", "llm"];
const coverageByLabel = (stages) => Object.fromEntries(buildStageCoverage(stages).map((item) => [item.label, item.status]));

test("every display stage has an explicit recorded stage key", () => {
  assert.deepEqual(Object.keys(PIPELINE_STAGE_KEYS), PIPELINE_STAGES);
  assert.deepEqual(Object.values(PIPELINE_STAGE_KEYS), FULL_RUN);
});

test("a full run marks all ten stages available with no visibility gaps", () => {
  assert.ok(buildStageCoverage(FULL_RUN).every((item) => item.status === "available"));
  assert.deepEqual(summarizeStageCoverage(FULL_RUN), { total: 10, available: 10, gaps: 0 });
});

test("packet counting, packet parsing, and HTTP carving match their recorded keys", () => {
  const coverage = coverageByLabel(["pcap_count", "pyshark_pass", "carve"]);
  assert.equal(coverage["Packet counting"], "available");
  assert.equal(coverage["Packet parsing"], "available");
  assert.equal(coverage["HTTP carving"], "available");
  assert.equal(coverage["Zeek processing"], "missing");
  // Only one of the two "Packet …" stages ran: the other must not match by its first word.
  assert.equal(coverageByLabel(["pcap_count"])["Packet parsing"], "missing");
});

test("a skipped YARA scan is reported as skipped, never as available", () => {
  const stages = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan_skipped", "osint"];
  const coverage = coverageByLabel(stages);
  assert.equal(coverage["YARA scanning"], "skipped");
  // The opt-in LLM report not running is not a detector visibility gap.
  assert.equal(coverage["LLM report"], "optional");
  assert.deepEqual(summarizeStageCoverage(stages), { total: 10, available: 8, gaps: 1 });
});

test("visibility gaps count missing and skipped detector stages, not list length", () => {
  // Failed DNS/TLS stages are dropped from stages_run; unknown extra entries must not hide gaps.
  const stages = ["pcap_count", "pyshark_pass", "zeek", "beacon", "yara_scan_skipped", "some_future_stage"];
  assert.deepEqual(summarizeStageCoverage(stages), { total: 10, available: 4, gaps: 5 });
  assert.deepEqual(summarizeStageCoverage([]), { total: 10, available: 0, gaps: 9 });
  assert.deepEqual(summarizeStageCoverage(undefined), { total: 10, available: 0, gaps: 9 });
  assert.equal(coverageByLabel([" DNS_Analysis ", null])["DNS analysis"], "available");
});

// The walk's case: Offline policy and no AI report. The job reports 10/10 progress steps.
const OFFLINE_RUN = FULL_RUN.slice(0, 8);
const stateByLabel = (job) => Object.fromEntries(describeJobStages(job).map((item) => [item.label, item]));

test("a finished run ticks only the stages it recorded and says why the others were skipped", () => {
  const job = { status: "done", completed_stages: 10, total_stages: 10, stages: OFFLINE_RUN, skip_reasons: { osint: "offline", llm: "disabled" } };
  const stages = describeJobStages(job);
  const byLabel = stateByLabel(job);

  assert.deepEqual(stages.map((item) => item.label), PIPELINE_STAGES);
  assert.equal(byLabel["OSINT enrichment"].state, "skipped");
  assert.equal(byLabel["OSINT enrichment"].reason, "Offline policy");
  assert.equal(byLabel["OSINT enrichment"].name, "OSINT enrichment, skipped: Offline policy");
  assert.equal(byLabel["LLM report"].state, "skipped");
  assert.equal(byLabel["LLM report"].name, "LLM report, skipped: off for this run");
  assert.equal(byLabel["Packet counting"].name, "Packet counting, done");
  // Same source and count as the Dashboard's "N/10 stages recorded".
  assert.equal(stages.filter((item) => item.state === "done").length, summarizeStageCoverage(OFFLINE_RUN).available);
});

test("a skipped stage with no recorded cause still never shows as done", () => {
  const byLabel = stateByLabel({ status: "done", stages: [...FULL_RUN.slice(0, 7), "yara_scan_skipped"], skip_reasons: {} });
  assert.equal(byLabel["YARA scanning"].state, "skipped");
  assert.equal(byLabel["YARA scanning"].name, "YARA scanning, skipped");
  assert.equal(byLabel["OSINT enrichment"].state, "skipped");
  assert.equal(byLabel["HTTP carving"].state, "done");
});

test("a finished job without recorded stages claims none of them", () => {
  const stages = describeJobStages({ status: "done", completed_stages: 10, total_stages: 10, stages: null, skip_reasons: {} });
  assert.ok(stages.every((item) => item.state === "unrecorded"));
  assert.equal(stages[0].name, "Packet counting, not recorded");
});

test("an active job keeps its progress checklist", () => {
  const byLabel = stateByLabel({ status: "running", stage: "Zeek processing", completed_stages: 2, total_stages: 10, stages: null, skip_reasons: {} });
  assert.equal(byLabel["Packet parsing"].state, "done");
  assert.equal(byLabel["Zeek processing"].state, "active");
  assert.equal(byLabel["Zeek processing"].name, "Zeek processing, in progress");
  assert.equal(byLabel["DNS analysis"].state, "pending");
  assert.equal(byLabel["DNS analysis"].name, "DNS analysis, not started");
});

// The walk's review fixture: YARA off and Offline OSINT, advanced to the LLM stage. The progress
// counter alone would tick both, and the ticks used to stay after the worker failed.
const PROVEN_SKIPS = { yara_scan: "disabled", osint: "offline" };

test("a running or failed job shows the skips its run settings prove instead of ticking them", () => {
  for (const status of ["running", "failed", "cancelled"]) {
    const byLabel = stateByLabel({ status, stage: "LLM report", completed_stages: 9, total_stages: 10, stage_progress: 5, stages: null, skip_reasons: PROVEN_SKIPS });
    assert.equal(byLabel["YARA scanning"].state, "skipped", status);
    assert.equal(byLabel["YARA scanning"].name, "YARA scanning, skipped: off for this run");
    assert.equal(byLabel["OSINT enrichment"].state, "skipped", status);
    assert.equal(byLabel["OSINT enrichment"].name, "OSINT enrichment, skipped: Offline policy");
    // A stage whose outcome is unknown keeps the progress checklist.
    assert.equal(byLabel["HTTP carving"].state, "done", status);
  }
  const running = stateByLabel({ status: "running", stage: "LLM report", completed_stages: 9, total_stages: 10, skip_reasons: PROVEN_SKIPS });
  assert.equal(running["LLM report"].state, "active");
});

// What the worker saved before the AI report stage: YARA was reached with nothing carved, the
// deadline stopped OSINT, and the record holds no Beaconing result. None of these has a reason.
// What the jobs endpoint sends for an unfinished or stopped job: the attempt's own record, with an entry for
// every stage it completed. A stage that did not run is listed as `<key>_skipped`.
const RECORDED_BEFORE_REPORT = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon_skipped", "carve", "yara_scan_skipped", "osint_skipped"];

test("a running or failed job ticks only the stages its attempt recorded as run", () => {
  for (const status of ["running", "failed", "cancelled"]) {
    const byLabel = stateByLabel({ status, stage: "LLM report", completed_stages: 8, total_stages: 10, stage_progress: 5, stages: RECORDED_BEFORE_REPORT, skip_reasons: {} });
    assert.equal(byLabel["HTTP carving"].state, "done", status);
    assert.equal(byLabel["YARA scanning"].state, "skipped", status);
    assert.equal(byLabel["YARA scanning"].name, "YARA scanning, skipped");
    assert.equal(byLabel.Beaconing.state, "skipped", status);
    assert.equal(byLabel["OSINT enrichment"].state, "skipped", status);
    assert.equal(byLabel["LLM report"].state, status === "running" ? "active" : "pending", status);
  }
});

test("a recorded outcome decides its stage whatever the counter says, and only an unrecorded stage uses the counter", () => {
  // The job failed after the counter passed the AI report: nothing recorded says how it went, so the counter stands.
  const late = stateByLabel({ status: "failed", stage: "LLM report", completed_stages: 10, total_stages: 10, stages: RECORDED_BEFORE_REPORT, skip_reasons: {} });
  assert.equal(late["LLM report"].state, "done");
  assert.equal(late["YARA scanning"].state, "skipped");
  // The counter misses stages that publish nothing, so it lags: a recorded skip or run still shows.
  const lagging = stateByLabel({ status: "running", stage: "LLM report", completed_stages: 5, total_stages: 10, stage_progress: 5, stages: RECORDED_BEFORE_REPORT, skip_reasons: {} });
  assert.equal(lagging["HTTP carving"].state, "done");
  assert.equal(lagging["YARA scanning"].state, "skipped");
  // Only the scan was recorded: the stages before it have no entry and keep the counter's tick, never "skipped".
  const partial = stateByLabel({ status: "running", stage: "YARA Scanning", stage_message: "Skipped — no carved files", completed_stages: 8, total_stages: 10, stage_progress: 100, stages: ["yara_scan_skipped"], skip_reasons: { yara_scan: "nothing_to_scan" } });
  assert.equal(partial["HTTP carving"].name, "HTTP carving, done");
  assert.equal(partial["YARA scanning"].name, "YARA scanning, skipped: nothing to scan");
  assert.equal(partial["OSINT enrichment"].state, "pending");
  // A new attempt starts with an empty record: nothing of an earlier attempt is shown.
  const fresh = stateByLabel({ status: "running", stage: "Zeek processing", completed_stages: 2, total_stages: 10, stage_progress: 40, stages: null, skip_reasons: {} });
  assert.equal(fresh["Packet parsing"].state, "done");
  assert.equal(fresh["Zeek processing"].state, "active");
  assert.equal(fresh["YARA scanning"].state, "pending");
});

test("with only the counter to go on, a stage whose skip the worker published is never ticked", () => {
  // The row the round-4 jobs endpoint sent right after the scan completed with nothing to scan: no record and
  // no reason, eight completed steps, 100% stage progress and the worker's own "Skipped" message.
  const published = { status: "running", stage: "YARA Scanning", stage_message: "Skipped — no carved files", completed_stages: 8, total_stages: 10, stage_progress: 100, stages: null, skip_reasons: { osint: "offline" } };
  const byLabel = stateByLabel(published);
  assert.equal(byLabel["YARA scanning"].name, "YARA scanning, skipped");
  assert.equal(byLabel["HTTP carving"].state, "done");
  for (const status of ["failed", "cancelled"]) {
    assert.equal(stateByLabel({ ...published, status })["YARA scanning"].state, "skipped", status);
  }
  // The deadline's message is a published skip too.
  assert.equal(stateByLabel({ ...published, stage_message: "Skipped: job deadline reached" })["YARA scanning"].state, "skipped");
  // A completed stage whose message reports work keeps the counter's tick, as before.
  assert.equal(stateByLabel({ ...published, stage_message: "YARA scan complete" })["YARA scanning"].state, "done");
  // The message belongs to the stage the worker names: no other stage is affected.
  assert.equal(stateByLabel({ ...published, stage: "LLM report", stage_progress: 5 })["YARA scanning"].state, "done");
});

test("a finished job without recorded stages still shows the skips its settings prove", () => {
  const byLabel = stateByLabel({ status: "done", stages: null, skip_reasons: { llm: "disabled" } });
  assert.equal(byLabel["LLM report"].name, "LLM report, skipped: off for this run");
  assert.equal(byLabel["Zeek processing"].state, "unrecorded");
});

test("every skip reason the jobs contract can send has a fixed label", () => {
  const schema = JSON.parse(readFileSync(new URL("../../docs/api/ui-openapi.json", import.meta.url), "utf8"));
  const codes = schema.components.schemas.UiJob.properties.skip_reasons.additionalProperties.enum;
  assert.deepEqual(Object.keys(STAGE_SKIP_REASON_LABELS).sort(), [...codes].sort());
  // A missing API key is not a missing model, and changed queued settings need a different remedy.
  assert.equal(STAGE_SKIP_REASON_LABELS.not_configured, "not configured");
  assert.equal(STAGE_SKIP_REASON_LABELS.settings_unavailable, "queued settings unavailable");
});

// The review's reclaimed job: its first attempt saved "OSINT not configured", then its lease expired. This is what
// the jobs endpoint of 74028a3 sent while the second attempt was inside its OSINT provider call.
const RECLAIMED = {
  status: "running",
  stage: "OSINT enrichment",
  completed_stages: 0,
  total_stages: 10,
  stage_progress: 5,
  stages: FULL_RUN.slice(0, 7),
  skip_reasons: { yara_scan: "disabled", llm: "disabled", osint: "not_configured" },
};

test("the stage a running job reports is in progress, never skipped by a record or setting", () => {
  const byLabel = stateByLabel(RECLAIMED);
  assert.equal(byLabel["OSINT enrichment"].state, "active");
  assert.equal(byLabel["OSINT enrichment"].name, "OSINT enrichment, in progress");
  assert.equal(byLabel["YARA scanning"].name, "YARA scanning, skipped: off for this run");
  assert.equal(byLabel["LLM report"].name, "LLM report, skipped: off for this run");
  assert.equal(byLabel["HTTP carving"].state, "done");
  // A stopped job has no active stage, so the same reason shows.
  assert.equal(stateByLabel({ ...RECLAIMED, status: "failed" })["OSINT enrichment"].state, "skipped");
});

test("a finished job whose record cannot prove how the AI report went says not recorded, not skipped", () => {
  // An old report retry whose copied warnings leave its own outcome open: the backend sends no reason for it.
  const unknown = stateByLabel({ status: "done", stages: FULL_RUN.slice(0, 9), skip_reasons: {} });
  assert.equal(unknown["LLM report"].state, "unrecorded");
  assert.equal(unknown["LLM report"].name, "LLM report, not recorded");
  assert.equal(unknown["OSINT enrichment"].name, "OSINT enrichment, done");
  // A proven reason still makes it skipped.
  const failed = stateByLabel({ status: "done", stages: FULL_RUN.slice(0, 9), skip_reasons: { llm: "failed" } });
  assert.equal(failed["LLM report"].name, "LLM report, skipped: stage failed");
});

// The round-three review's poll: the worker completed the YARA stage (100%, counted) and has not named
// another stage yet, because the Offline policy passes over OSINT without publishing anything.
const YARA_PUBLISHED = { status: "running", stage: "YARA Scanning", completed_stages: 8, total_stages: 10, stage_progress: 100 };

test("a stage the worker has completed shows its recorded outcome, not in progress, while the worker still names it", () => {
  const record = [...FULL_RUN.slice(0, 7), "yara_scan_skipped"];
  // Nothing was carved: the current attempt's saved record and its reason say so.
  const nothing = stateByLabel({ ...YARA_PUBLISHED, stage_message: "Skipped — no carved files", stages: record, skip_reasons: { yara_scan: "nothing_to_scan", osint: "offline" } });
  assert.equal(nothing["YARA scanning"].name, "YARA scanning, skipped: nothing to scan");
  assert.equal(nothing["OSINT enrichment"].name, "OSINT enrichment, skipped: Offline policy");
  assert.equal(nothing["LLM report"].name, "LLM report, not started");
  assert.equal(nothing["HTTP carving"].name, "HTTP carving, done");
  // YARA off for the run: proven by the settings before anything is saved, and after.
  for (const stages of [null, record]) {
    const off = stateByLabel({ ...YARA_PUBLISHED, stage_message: "Skipped by run settings", stages, skip_reasons: { yara_scan: "disabled", osint: "offline", llm: "disabled" } });
    assert.equal(off["YARA scanning"].name, "YARA scanning, skipped: off for this run");
    assert.equal(off["YARA scanning"].state, "skipped");
  }
  // A recorded skip without a proven reason, with a counter that never reached the stage's index.
  const bare = stateByLabel({ ...YARA_PUBLISHED, completed_stages: 7, stages: record, skip_reasons: {} });
  assert.equal(bare["YARA scanning"].name, "YARA scanning, skipped");
  // The record says the completed stage ran.
  const ran = stateByLabel({ ...YARA_PUBLISHED, completed_stages: 7, stages: FULL_RUN.slice(0, 8), skip_reasons: {} });
  assert.equal(ran["YARA scanning"].name, "YARA scanning, done");
});

test("a stage is in progress only until the worker publishes its completion", () => {
  // Inside the stage (below 100%), even with a stale record or a reason for it.
  const inside = stateByLabel({ ...YARA_PUBLISHED, completed_stages: 7, stage_progress: 40, stages: [...FULL_RUN.slice(0, 7), "yara_scan_skipped"], skip_reasons: { yara_scan: "nothing_to_scan" } });
  assert.equal(inside["YARA scanning"].name, "YARA scanning, in progress");
  // Completed with nothing recorded and no reason: the outcome is unknown, so the progress checklist stays.
  const unknown = stateByLabel({ ...YARA_PUBLISHED, stages: null, skip_reasons: {} });
  assert.equal(unknown["YARA scanning"].state, "done");
  const uncounted = stateByLabel({ ...YARA_PUBLISHED, completed_stages: 7, stages: null, skip_reasons: {} });
  assert.equal(uncounted["YARA scanning"].state, "active");
});

// OSINT is listed as run and also carries a deadline reason. The recorded outcome wins on every
// status that has left the queue, and the reason is the note. A recorded skip keeps that outcome.
const RAN_WITH_REASON = [...FULL_RUN.slice(0, 8), "osint"];

test("a recorded outcome wins over a reason on every status that has left the queue, and the reason is its note", () => {
  for (const status of ["done", "running", "failed", "cancelled"]) {
    const byLabel = stateByLabel({
      status,
      stage: "LLM report",
      completed_stages: 9,
      total_stages: 10,
      stage_progress: 5,
      stages: RAN_WITH_REASON,
      skip_reasons: { osint: "deadline" },
    });
    assert.equal(byLabel["OSINT enrichment"].state, "done", status);
    assert.equal(byLabel["OSINT enrichment"].reason, "time limit reached", status);
    assert.equal(byLabel["OSINT enrichment"].name, "OSINT enrichment, done: time limit reached", status);
    assert.equal(byLabel["HTTP carving"].name, "HTTP carving, done", status);
  }
  for (const status of ["done", "running", "failed", "cancelled"]) {
    const skipped = stateByLabel({
      status,
      stage: "LLM report",
      completed_stages: 9,
      total_stages: 10,
      stages: [...FULL_RUN.slice(0, 8), "osint_skipped"],
      skip_reasons: { osint: "deadline" },
    });
    assert.equal(skipped["OSINT enrichment"].state, "skipped", status);
    assert.equal(skipped["OSINT enrichment"].name, "OSINT enrichment, skipped: time limit reached", status);
  }
});

test("a queued job shows no ticks, including when the counter or a recorded run is still on the row", () => {
  const carried = {
    status: "queued",
    completed_stages: 10,
    total_stages: 10,
    stage_progress: 100,
    stages: RAN_WITH_REASON,
    skip_reasons: { osint: "deadline", llm: "disabled" },
  };
  const stages = describeJobStages(carried);
  assert.ok(stages.every((item) => item.state !== "done" && item.state !== "active"));
  const byLabel = stateByLabel(carried);
  assert.equal(byLabel["Packet counting"].state, "pending");
  assert.equal(byLabel["Packet counting"].name, "Packet counting, not started");
  // A recorded run is not a tick while queued. Its reason stays the note.
  assert.equal(byLabel["OSINT enrichment"].state, "pending");
  assert.equal(byLabel["OSINT enrichment"].reason, "time limit reached");
  assert.equal(byLabel["OSINT enrichment"].name, "OSINT enrichment, not started: time limit reached");
  // A reason with no recorded run is still a skip the settings prove.
  assert.equal(byLabel["LLM report"].name, "LLM report, skipped: off for this run");
  // The counter alone, with no record, ticks nothing either.
  const counterOnly = describeJobStages({ status: "queued", completed_stages: 8, total_stages: 10, stages: null, skip_reasons: {} });
  assert.ok(counterOnly.every((item) => item.state === "pending"));
});
