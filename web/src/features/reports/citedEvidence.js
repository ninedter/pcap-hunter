// @ts-check
/** @typedef {import("../../generated/ui-api").components["schemas"]["UiEvidenceDetail"]} EvidenceDetail */

/**
 * @param {string} analysisId
 * @param {string} snapshotId
 * @param {string} evidenceId
 * @param {AbortSignal} [signal]
 * @returns {Promise<EvidenceDetail>}
 */
export async function loadCitedEvidence(analysisId, snapshotId, evidenceId, signal) {
  const path = `/api/ui/analyses/${encodeURIComponent(analysisId)}/evidence/${encodeURIComponent(evidenceId)}`;
  const response = await fetch(`${path}?snapshot_id=${encodeURIComponent(snapshotId)}`, { cache: "no-store", signal });
  const evidence = response.ok ? await response.json() : null;
  if (evidence?.id !== evidenceId || evidence.analysis_id !== analysisId || evidence.snapshot_id !== snapshotId) {
    throw new Error("The cited evidence could not be loaded.");
  }
  return evidence;
}
