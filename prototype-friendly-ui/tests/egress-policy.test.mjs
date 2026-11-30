import assert from "node:assert/strict";
import test from "node:test";

import { normalizeEgressPolicy } from "../src/workbench.js";

test("saved and run egress choices fail closed for missing or unexpected values", () => {
  assert.equal(normalizeEgressPolicy(undefined), "offline");
  assert.equal(normalizeEgressPolicy("unknown"), "offline");
  assert.equal(normalizeEgressPolicy("intel-only"), "intel-only");
  assert.equal(normalizeEgressPolicy("full"), "full");
});
