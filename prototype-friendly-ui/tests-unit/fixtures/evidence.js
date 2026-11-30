// @ts-check
/** @typedef {import("../../src/generated/ui-api").components["schemas"]["EvidenceRecord"]} EvidenceRecord */
/** @typedef {import("../../src/generated/ui-api").components["schemas"]["FlowRecord"]} FlowRecord */
/** @typedef {import("../../src/generated/ui-api").components["schemas"]["UiEvidencePage"]} UiEvidencePage */

export const ANALYSIS_ID = "analysis-1";
export const SNAPSHOT_ID = "snap-1";

/** @param {Partial<EvidenceRecord>} overrides @returns {EvidenceRecord} */
export function evidenceRecord(overrides = {}) {
  return {
    schema_version: 1,
    id: "ev-1",
    analysis_id: ANALYSIS_ID,
    snapshot_id: SNAPSHOT_ID,
    source_artifact_sha256: null,
    investigate_url: `/investigate?evidence_id=ev-1&snapshot_id=${SNAPSHOT_ID}`,
    type: "ip",
    value: "203.0.113.10",
    context: "beacon candidate",
    severity: "high",
    ...overrides,
  };
}

/** @param {Partial<FlowRecord>} overrides @returns {FlowRecord} */
export function flowRecord(overrides = {}) {
  return {
    schema_version: 1,
    id: "flow-1",
    analysis_id: ANALYSIS_ID,
    snapshot_id: SNAPSHOT_ID,
    source_artifact_sha256: null,
    investigate_url: "/investigate",
    src: "10.0.0.8",
    dst: "203.0.113.10",
    sport: 51514,
    dport: 443,
    proto: "TCP",
    count: 12,
    bytes: 4800,
    first_ts: 1_700_000_000,
    last_ts: 1_700_000_030,
    ...overrides,
  };
}

/**
 * @param {{ items: Array<EvidenceRecord | FlowRecord>, nextCursor?: string | null, totalMatching?: number }} input
 * @returns {UiEvidencePage}
 */
export function evidencePage({ items, nextCursor = null, totalMatching = items.length }) {
  return {
    schema_version: "1",
    analysis_id: ANALYSIS_ID,
    snapshot_id: SNAPSHOT_ID,
    items,
    returned_count: items.length,
    total_matching: totalMatching,
    next_cursor: nextCursor,
    coverage: {
      saved_evidence: "complete",
      packet_parse: "complete",
      packet_count: 128,
      flow_count: 4,
      sampled_packets: false,
      pipeline_stages: ["pcap_count", "pyshark_pass"],
      parser_limit: 200000,
      provenance: "saved-analysis",
    },
    warnings: [],
    untrusted_data: true,
  };
}
