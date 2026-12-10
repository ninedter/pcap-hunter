import assert from "node:assert/strict";
import test from "node:test";

import { plural } from "../src/lib/plural.js";

test("a count of one takes the singular noun", () => {
  assert.equal(plural(1, "packet"), "1 packet");
  assert.equal(plural(1, "YARA match", "YARA matches"), "1 YARA match");
});

test("zero and other counts take the plural noun, with grouped digits", () => {
  assert.equal(plural(0, "packet"), "0 packets");
  assert.equal(plural(2, "flow"), "2 flows");
  assert.equal(plural(1234, "matching record"), "1,234 matching records");
  assert.equal(plural(3, "YARA match", "YARA matches"), "3 YARA matches");
});
