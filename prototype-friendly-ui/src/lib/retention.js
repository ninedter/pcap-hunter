// @ts-check

/**
 * Describe Phase 1 split retention windows for Settings -> Data & retention.
 *
 * Matches app/config.py (CASE_TTL_DAYS_DEFAULT=0, CAPTURE_TTL_DAYS_DEFAULT=7,
 * CARVED_TTL_DAYS_DEFAULT=30, RUN_DIR_RETENTION_SECONDS=7d) and app/api/gc.py.
 *
 * @param {boolean} [preserveSavedData]
 */
export function describeRetentionPolicy(preserveSavedData = false) {
  const preserve = Boolean(preserveSavedData);
  return {
    badge: preserve ? "Saved cases preserved" : "Split TTL retention",
    heading: preserve
      ? "Saved cases and Zeek logs are preserved; raw captures and carved files still expire"
      : "Independent retention windows apply to cases, captures, and carved files",
    summary: preserve
      ? "PCAP_HUNTER_PRESERVE_SAVED_DATA=1 disables automatic expiry of saved cases and per-run Zeek logs. Uploaded raw captures (7-day default) and carved payloads (30-day default) keep their separate expiry windows."
      : "Hourly cleanup and pipeline run pruning apply separate TTLs to saved cases, uploaded raw captures, carved payloads, and per-run Zeek directories. Set any TTL environment variable to 0 to keep that category indefinitely.",
    windows: [
      {
        label: "Saved cases",
        value: preserve ? "Preserved (expiry disabled)" : "Kept indefinitely by default",
        detail: preserve
          ? "PCAP_HUNTER_PRESERVE_SAVED_DATA=1 overrides PCAP_HUNTER_CASE_TTL_DAYS."
          : "Controlled by PCAP_HUNTER_CASE_TTL_DAYS (default 0 = forever).",
      },
      {
        label: "Uploaded raw captures",
        value: "7 days (default)",
        detail: "Controlled by PCAP_HUNTER_CAPTURE_TTL_DAYS (active jobs protected); continues even when saved cases are preserved.",
      },
      {
        label: "Carved payloads",
        value: "30 days (default)",
        detail: "Controlled by PCAP_HUNTER_CARVED_TTL_DAYS (shared by API GC and carve pruning); continues even when saved cases are preserved.",
      },
      {
        label: "Zeek run directories",
        value: preserve ? "Preserved" : "7 days (default)",
        detail: preserve
          ? "Kept while PCAP_HUNTER_PRESERVE_SAVED_DATA=1 is enabled."
          : "Pruned on the next Zeek run after 7 days.",
      },
      {
        label: "Cached PDFs & finished jobs",
        value: "30 days (default)",
        detail: "PDF reports regenerate on demand; finished job records expire after 30 days.",
      },
    ],
  };
}
