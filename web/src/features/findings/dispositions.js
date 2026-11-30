// @ts-check

/** @typedef {import("../../generated/ui-api").components["schemas"]["SuppressionRequest"]} SuppressionRequest */

export function findingPath(analysisId, findingId) {
  const path = `/api/ui/analyses/${encodeURIComponent(analysisId)}/findings`;
  return findingId === undefined ? path : `${path}/${encodeURIComponent(findingId)}/suppress`;
}

/**
 * @param {SuppressionRequest["scope"]} scope
 * @param {string} reason
 * @param {string} localExpiry
 * @param {[string, string]} [entity]
 * @returns {SuppressionRequest}
 */
export function suppressionBody(scope, reason, localExpiry, entity) {
  const body = { scope, reason: reason.trim() };
  if (!body.reason) throw new Error("Enter a reason.");
  if (scope !== "finding" && !entity) throw new Error("Select an entity.");
  if (localExpiry) {
    const expiry = new Date(localExpiry);
    if (!(expiry.getTime() > Date.now())) throw new Error("Choose an expiry in the future.");
    Object.assign(body, { expires_at: expiry.toISOString() });
  }
  if (scope !== "finding") {
    Object.assign(body, { entity_type: entity[0], entity_value: entity[1] });
  }
  return body;
}
