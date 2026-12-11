import assert from "node:assert/strict";
import test from "node:test";

import { normalizeEgressPolicy } from "../src/workbench.js";
import { EGRESS_CHOICES, formatEgressLabel, formatEgressLlmDestination } from "../src/lib/egress.js";

test("saved and run egress choices fail closed for missing or unexpected values", () => {
  assert.equal(normalizeEgressPolicy(undefined), "offline");
  assert.equal(normalizeEgressPolicy("unknown"), "offline");
  assert.equal(normalizeEgressPolicy("intel-only"), "intel-only");
  assert.equal(normalizeEgressPolicy("full"), "full");
});

test("egress choice labels and receipt formatting stay consistent across surfaces", () => {
  assert.deepEqual(EGRESS_CHOICES.map((choice) => choice.value), ["offline", "intel-only", "full"]);
  for (const choice of EGRESS_CHOICES) {
    assert.match(choice.hint, /rDNS \(PTR\)/);
  }
  assert.equal(formatEgressLabel("offline"), "Offline");
  assert.equal(formatEgressLabel("intel-only"), "Intel only");
  assert.equal(formatEgressLabel("full"), "Full");
  assert.equal(formatEgressLabel(undefined), "Offline");

  assert.equal(formatEgressLlmDestination(null), "None");
  assert.equal(formatEgressLlmDestination({ blocked: true }), "Blocked by policy");
  assert.equal(formatEgressLlmDestination({ attempted: true, endpoint_class: "local", provider: "lmstudio" }), "local (lmstudio)");
  assert.equal(formatEgressLlmDestination({ attempted: false }), "None");
});
