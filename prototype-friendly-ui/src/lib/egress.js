// @ts-check

/** @typedef {"offline" | "intel-only" | "full"} EgressPolicy */

/** @type {ReadonlyArray<{ value: EgressPolicy, label: string, hint: string }>} */
export const EGRESS_CHOICES = [
  { value: "offline", label: "Offline", hint: "No rDNS (PTR), threat intel, or cloud AI requests. Local AI is allowed." },
  { value: "intel-only", label: "Intel only", hint: "rDNS (PTR) and threat intel requests; cloud AI stays blocked." },
  { value: "full", label: "Full", hint: "rDNS (PTR), threat intel, and cloud AI requests are allowed." },
];

export const EGRESS_POLICY_NOTICE_KEY = "pcap-hunter-egress-policy-upgrade-v1";

/**
 * Return the human-readable display label for an egress policy value.
 *
 * @param {string | null | undefined} policy
 * @returns {string}
 */
export function formatEgressLabel(policy) {
  return EGRESS_CHOICES.find((choice) => choice.value === policy)?.label || String(policy || "Offline");
}

/**
 * Summarize the recorded LLM attempt in an egress receipt.
 *
 * @param {{ blocked?: boolean, attempted?: boolean, endpoint_class?: string, provider?: string } | null | undefined} llm
 * @returns {string}
 */
export function formatEgressLlmDestination(llm) {
  if (!llm) return "None";
  if (llm.blocked) return "Blocked by policy";
  if (llm.attempted) return `${llm.endpoint_class || "unknown"} (${llm.provider || "unknown"})`;
  return "None";
}
