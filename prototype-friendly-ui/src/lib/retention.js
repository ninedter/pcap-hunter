// @ts-check

/**
 * Describe Phase 1 split retention windows for Settings -> Data & retention.
 *
 * Matches:
 * - Local pipeline pruning: app/pipeline/runner.py (Zeek 7d fixed via
 *   RUN_DIR_RETENTION_SECONDS; carved 30d default via PCAP_HUNTER_CARVED_TTL_DAYS
 *   or legacy PCAP_HUNTER_API_ARTIFACT_TTL_DAYS).
 * - Integrations API hourly GC: app/api/app.py lifespan + app/api/gc.py
 *   (only runs when the Integrations API service is active, using that
 *   process's environment variables).
 * - UI bootstrap flag: app/web/state.py reports PCAP_HUNTER_PRESERVE_SAVED_DATA
 *   from the workbench UI process environment, not from a remote API process.
 *
 * @param {boolean} [preserveSavedData]
 */
export function describeRetentionPolicy(preserveSavedData = false) {
  const preserveFlagInUiEnv = Boolean(preserveSavedData);

  const pipelineWindows = [
    {
      label: "Raw per-run Zeek log directories",
      value: "7 days (fixed)",
      detail: "Pruned on the next Zeek-enabled analysis run after 7 days, regardless of PCAP_HUNTER_PRESERVE_SAVED_DATA. Persisted case evidence (flows, summaries, IOCs, and JA3 rows) is stored in the database separately and outlives raw Zeek log files.",
    },
    {
      label: "Per-run carved payload directories",
      value: "30 days (default)",
      detail: "Pruned on the next carve-enabled analysis run using PCAP_HUNTER_CARVED_TTL_DAYS (fallback: PCAP_HUNTER_API_ARTIFACT_TTL_DAYS; 0 keeps indefinitely). Continues regardless of PCAP_HUNTER_PRESERVE_SAVED_DATA.",
    },
  ];

  const apiGcWindows = [
    {
      label: "Saved cases & persisted evidence",
      value: preserveFlagInUiEnv ? "UI env: preserve flag set" : "Kept indefinitely by default",
      detail: preserveFlagInUiEnv
        ? "PCAP_HUNTER_PRESERVE_SAVED_DATA=1 is set in the workbench UI process environment. Automatic saved-case expiry is disabled only if the Integrations API process also runs with PCAP_HUNTER_PRESERVE_SAVED_DATA=1 (or PCAP_HUNTER_CASE_TTL_DAYS=0)."
        : "Controlled by PCAP_HUNTER_CASE_TTL_DAYS (default 0 = forever) in the Integrations API process. Set PCAP_HUNTER_PRESERVE_SAVED_DATA=1 on the Integrations API process to override case expiry.",
    },
    {
      label: "Uploaded raw captures",
      value: "7 days (default · API GC only)",
      detail: "Controlled by PCAP_HUNTER_CAPTURE_TTL_DAYS (fallback: PCAP_HUNTER_API_PCAP_TTL_DAYS) in the Integrations API process; active queued/running jobs are protected. Continues even when PCAP_HUNTER_PRESERVE_SAVED_DATA=1. Not auto-pruned in UI-only deployments.",
    },
    {
      label: "Carved artifact files (API GC)",
      value: "30 days (default)",
      detail: "Controlled by PCAP_HUNTER_CARVED_TTL_DAYS (fallback: PCAP_HUNTER_API_ARTIFACT_TTL_DAYS) in the Integrations API process, matching local pipeline carve pruning. Continues even when PCAP_HUNTER_PRESERVE_SAVED_DATA=1.",
    },
    {
      label: "Cached PDFs & finished jobs",
      value: "30 days (default · API GC only)",
      detail: "Cached PDFs (PCAP_HUNTER_API_ARTIFACT_TTL_DAYS) regenerate on demand and finished job records (PCAP_HUNTER_API_JOB_TTL_DAYS) expire after 30 days when the Integrations API hourly sweep is running. Not auto-pruned in UI-only deployments.",
    },
  ];

  return {
    badge: preserveFlagInUiEnv ? "UI env: preserve flag set" : "Split TTL retention",
    heading: preserveFlagInUiEnv
      ? "Local pipeline pruning still runs; saved-case preservation depends on the Integrations API environment"
      : "Separate retention windows apply to local pipeline pruning and Integrations API cleanup",
    summary: preserveFlagInUiEnv
      ? "PCAP_HUNTER_PRESERVE_SAVED_DATA=1 is set in the workbench UI process. Automatic hourly cleanup runs only when the Integrations API service is active and reads its own environment — in a split deployment, verify the flag on the Integrations API process too. Raw per-run Zeek logs (7 days) and carved payloads (30-day default) continue expiring on analysis runs, while persisted case evidence remains in the database."
      : "Local pipeline pruning cleans stale raw Zeek and carved run directories during analysis in every deployment. The hourly garbage-collection sweep (cases, uploaded raw captures, carved artifacts, cached PDFs, and finished jobs) runs only when the Integrations API service is active; UI-only deployments do not schedule hourly sweeps.",
    pipelineWindows,
    apiGcWindows,
    windows: [...pipelineWindows, ...apiGcWindows],
  };
}
