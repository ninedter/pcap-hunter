import assert from "node:assert/strict";
import test from "node:test";

import { findingPath, suppressionBody } from "../src/features/findings/dispositions.js";

test("finding paths address the selected analysis and encode path segments", () => {
  assert.equal(findingPath("analysis/one"), "/api/ui/analyses/analysis%2Fone/findings");
  assert.equal(findingPath("analysis/one", "finding/two"), "/api/ui/analyses/analysis%2Fone/findings/finding%2Ftwo/suppress");
});

test("suppression body includes only the selected scope fields and converts local expiry to ISO", () => {
  const expiry = "2099-01-01T12:30";
  assert.deepEqual(suppressionBody("finding", " Approved ", "", ["domains", "example.test"]), {
    scope: "finding",
    reason: "Approved",
  });
  assert.deepEqual(suppressionBody("detector_entity", "Approved", expiry, ["domains", "example.test"]), {
    scope: "detector_entity",
    reason: "Approved",
    expires_at: new Date(expiry).toISOString(),
    entity_type: "domains",
    entity_value: "example.test",
  });
});

test("suppression rejects blank reasons, expired dates, and missing entities", () => {
  assert.throws(() => suppressionBody("finding", "   ", ""), /reason/i);
  assert.throws(() => suppressionBody("finding", "Approved", "2000-01-01T00:00"), /future/i);
  assert.throws(() => suppressionBody("entity", "Approved", ""), /entity/i);
});
