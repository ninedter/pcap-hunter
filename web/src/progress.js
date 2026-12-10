export const PIPELINE_STAGES = [
  "Packet counting",
  "Packet parsing",
  "Zeek processing",
  "DNS analysis",
  "TLS certificates",
  "Beaconing",
  "HTTP carving",
  "YARA scanning",
  "OSINT enrichment",
  "LLM report",
];

/**
 * Recorded stage key for each display label, in PIPELINE_STAGES order. The
 * runner records these keys in `stages_run`; a `<key>_skipped` entry means the
 * stage was reached but could not run. The LLM report is opt-in, so its
 * absence is not a visibility gap.
 */
export const PIPELINE_STAGE_KEYS = {
  "Packet counting": "pcap_count",
  "Packet parsing": "pyshark_pass",
  "Zeek processing": "zeek",
  "DNS analysis": "dns_analysis",
  "TLS certificates": "tls_certs",
  "Beaconing": "beacon",
  "HTTP carving": "carve",
  "YARA scanning": "yara_scan",
  "OSINT enrichment": "osint",
  "LLM report": "llm",
};

const OPTIONAL_STAGE_KEYS = new Set(["llm"]);

export const STAGE_COVERAGE_LABELS = {
  available: "Available",
  skipped: "Skipped",
  missing: "Not recorded",
  optional: "Not run · optional",
};

/**
 * Per-stage coverage from the recorded stage keys.
 *
 * @param {string[]} stages - `dashboard.stages` (recorded stage keys).
 * @returns {Array<{label: string, key: string, status: "available"|"skipped"|"missing"|"optional", gap: boolean}>}
 */
export function buildStageCoverage(stages) {
  const recorded = new Set((Array.isArray(stages) ? stages : []).map((stage) => String(stage || "").trim().toLowerCase()));
  return PIPELINE_STAGES.map((label) => {
    const key = PIPELINE_STAGE_KEYS[label];
    /** @type {"available"|"skipped"|"missing"|"optional"} */
    let status = "missing";
    if (recorded.has(key)) status = "available";
    else if (recorded.has(`${key}_skipped`)) status = "skipped";
    else if (OPTIONAL_STAGE_KEYS.has(key)) status = "optional";
    return { label, key, status, gap: status === "skipped" || status === "missing" };
  });
}

/** Counts for the coverage metrics: stages that ran, and detector stages with no result. */
export function summarizeStageCoverage(stages) {
  const coverage = buildStageCoverage(stages);
  return {
    total: coverage.length,
    available: coverage.filter((item) => item.status === "available").length,
    gaps: coverage.filter((item) => item.gap).length,
  };
}

/** Short text for a job's `skip_reasons` codes, read after "Skipped ·" or "skipped:". */
export const STAGE_SKIP_REASON_LABELS = {
  disabled: "off for this run",
  offline: "Offline policy",
  egress_policy: "egress policy",
  not_configured: "not configured",
  settings_unavailable: "queued settings unavailable",
  failed: "stage failed",
  deadline: "time limit reached",
  nothing_to_scan: "nothing to scan",
};

const STAGE_STATE_TEXT = {
  done: "done",
  active: "in progress",
  pending: "not started",
  skipped: "skipped",
  unrecorded: "not recorded",
};

/**
 * Checklist state of each pipeline stage for one run-queue job.
 *
 * A stage with a reason in `job.skip_reasons` is skipped: the backend gives one
 * only where the run settings or the current attempt's record prove it. The one
 * exception is the stage a running job is still inside, which is in progress.
 * The worker keeps naming a stage after completing it, until the next one
 * starts; it publishes the completion as 100% stage progress. From then on the
 * stage shows its recorded outcome like any other, and counts as in progress
 * only when nothing recorded says how it went and the counter has not passed it.
 * A finished job ticks a stage only when its recorded stages (`job.stages`, the
 * same list the Dashboard counts) say the stage ran; every other stage is
 * skipped, except an AI report with neither a record nor a reason, whose outcome
 * is unknown, so it is not recorded. A finished job with no recorded stages
 * claims none of them.
 *
 * An active or stopped job has recorded stages once its current attempt has
 * saved the analysis, before the AI report stage. That record settles each
 * stage the run has passed: done when it ran, skipped when it did not. The
 * optional AI report is not in a record saved before it, so it keeps the
 * progress checklist, as does every stage when nothing is recorded yet.
 *
 * @param {{status?: string, stage?: string|null, completed_stages?: number, total_stages?: number, stage_progress?: number, stages?: string[]|null, skip_reasons?: Record<string, string>}} job
 * @returns {Array<{label: string, key: string, state: "done"|"active"|"pending"|"skipped"|"unrecorded", reason: string, name: string}>}
 */
export function describeJobStages(job) {
  const reasons = job?.skip_reasons || {};
  const named = (item) => ({
    ...item,
    name: `${item.label}, ${STAGE_STATE_TEXT[item.state]}${item.reason ? `: ${item.reason}` : ""}`,
  });
  const skipped = (label, key) => named({ label, key, state: "skipped", reason: STAGE_SKIP_REASON_LABELS[reasons[key]] || "" });
  if (job?.status === "done") {
    if (!Array.isArray(job.stages)) {
      return PIPELINE_STAGES.map((label) => {
        const key = PIPELINE_STAGE_KEYS[label];
        return reasons[key] ? skipped(label, key) : named({ label, key, state: "unrecorded", reason: "" });
      });
    }
    return buildStageCoverage(job.stages).map(({ label, key, status }) => {
      if (status === "available") return named({ label, key, state: "done", reason: "" });
      // The optional AI report leaves no entry when it did not run: without a proven reason, how it went is unknown.
      if (status === "optional" && !reasons[key]) return named({ label, key, state: "unrecorded", reason: "" });
      return skipped(label, key);
    });
  }
  const { activeStageIndex, completedStages, stageProgress } = normalizeJobProgress(job || {});
  const running = job?.status === "running";
  const activeIndex = running ? (activeStageIndex >= 0 ? activeStageIndex : completedStages) : -1;
  const recorded = Array.isArray(job?.stages) ? buildStageCoverage(job.stages) : null;
  return PIPELINE_STAGES.map((label, index) => {
    const key = PIPELINE_STAGE_KEYS[label];
    const namedByWorker = running && index === activeStageIndex;
    // The worker is inside this stage, so nothing can say yet how it went.
    if (namedByWorker && stageProgress < 100) return named({ label, key, state: "active", reason: "" });
    // The progress counter also counts stages the worker passed over, so a proven skip overrides it.
    if (reasons[key]) return skipped(label, key);
    const status = recorded?.[index].status;
    // A stage the worker completed is passed even when the counter, which misses unpublished stages, lags.
    if ((index < completedStages || namedByWorker) && status && status !== "optional") {
      return status === "available" ? named({ label, key, state: "done", reason: "" }) : skipped(label, key);
    }
    return named({ label, key, state: index < completedStages ? "done" : index === activeIndex ? "active" : "pending", reason: "" });
  });
}

const STAGE_PATTERNS = [
  /packet count/i,
  /parsing packets|packet parsing|pyshark/i,
  /zeek/i,
  /dns/i,
  /tls|certificate/i,
  /beacon/i,
  /http|carv/i,
  /yara/i,
  /osint/i,
  /llm|threat narrative|report/i,
];

const clampPercent = (value) => Math.max(0, Math.min(Number(value) || 0, 100));

export function pipelineStageIndex(title) {
  const normalized = String(title || "").trim();
  return normalized ? STAGE_PATTERNS.findIndex((pattern) => pattern.test(normalized)) : -1;
}

export function normalizeJobProgress(job) {
  const totalStages = Math.max(Number(job.total_stages) || PIPELINE_STAGES.length, 1);
  if (job.status === "done") {
    return {
      activeStageIndex: -1,
      completedStages: totalStages,
      displayStage: "Complete",
      overallProgress: 100,
      stageProgress: 100,
    };
  }

  const activeStageIndex = pipelineStageIndex(job.stage);
  const stopped = job.status === "failed" || job.status === "cancelled";
  const recordedCompleted = Math.max(Number(job.completed_stages) || 0, 0);
  const completedStages = Math.min(
    Math.max(recordedCompleted, activeStageIndex >= 0 ? activeStageIndex : 0),
    totalStages,
  );
  const stageProgress = job.status === "running" ? clampPercent(job.stage_progress) : 0;
  const fractionalCompleted = completedStages + (job.status === "running" ? stageProgress / 100 : 0);
  const overallProgress = Math.floor(Math.min(fractionalCompleted / totalStages, 1) * 100);

  return {
    activeStageIndex,
    completedStages,
    displayStage: stopped
      ? `${job.status === "failed" ? "Failed" : "Cancelled"}${activeStageIndex >= 0 ? ` during ${PIPELINE_STAGES[activeStageIndex]}` : ""}`
      : activeStageIndex >= 0 ? PIPELINE_STAGES[activeStageIndex] : job.stage || job.status,
    overallProgress,
    stageProgress,
  };
}

const ACTIVE_STATUSES = new Set(["queued", "running"]);

export function isActiveJob(job) {
  return ACTIVE_STATUSES.has(job?.status);
}

/** Text shown on a failed or cancelled run-queue row; empty for other states. */
export function jobOutcomeMessage(job) {
  const detail = String(job?.error || "").trim();
  if (job?.status === "failed") return detail || "The analysis failed and the worker did not record a reason.";
  if (job?.status === "cancelled") return detail || "The analysis was cancelled before it finished.";
  return "";
}

/**
 * Batch-level run-queue state.
 * state: empty | running | complete | failed | cancelled | partial
 */
export function summarizeRunQueue(jobs = []) {
  const counts = { total: jobs.length, active: 0, done: 0, failed: 0, cancelled: 0 };
  for (const job of jobs) {
    if (isActiveJob(job)) counts.active += 1;
    else if (job.status === "done") counts.done += 1;
    else if (job.status === "failed") counts.failed += 1;
    else if (job.status === "cancelled") counts.cancelled += 1;
  }
  const captures = (value) => `${value} ${value === 1 ? "capture" : "captures"}`;
  const stopped = counts.failed + counts.cancelled;
  const stoppedCopy = [counts.failed && `${counts.failed} failed`, counts.cancelled && `${counts.cancelled} cancelled`].filter(Boolean).join(" and ");

  if (!counts.total) return { state: "empty", counts, label: "Ready", caption: "No active analysis is running." };
  if (counts.active) {
    return {
      state: "running",
      counts,
      label: "Running safely in background",
      caption: `You can leave this page. The worker and autosave continue independently.${stopped ? ` ${stoppedCopy} so far.` : ""}`,
    };
  }
  if (counts.done === counts.total) {
    return { state: "complete", counts, label: "Complete", caption: "All evidence is ready across Findings, Investigate, Reports, and Cases." };
  }
  if (counts.done) {
    return {
      state: "partial",
      counts,
      label: "Finished with problems",
      caption: `${counts.done} of ${captures(counts.total)} completed; ${stoppedCopy}. Findings cover only the completed captures.`,
    };
  }
  if (counts.failed) {
    return {
      state: "failed",
      counts,
      label: "Failed",
      caption: `${counts.cancelled ? `Nothing completed: ${stoppedCopy}` : "The analysis failed"}. No results were saved for ${counts.total === 1 ? "this capture" : "these captures"}; see the reason below.`,
    };
  }
  if (counts.cancelled) {
    return { state: "cancelled", counts, label: "Cancelled", caption: `${captures(counts.cancelled)} cancelled before finishing. No results were saved.` };
  }
  return { state: "empty", counts, label: "Ready", caption: "No active analysis is running." };
}
