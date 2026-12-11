import assert from "node:assert/strict";
import test from "node:test";

import { groupedPlural, pluralNoun } from "../src/lib/plural.js";

// The digits come from the active locale ("1,234" in en-US, "1.234" in de-DE), so
// expected numbers use the same formatter; only the noun is asserted literally.
const grouped = (value) => new Intl.NumberFormat().format(value);

test("pluralNoun picks the singular for exactly one and nothing else", () => {
  assert.equal(pluralNoun(1, "packet"), "packet");
  assert.equal(pluralNoun("1", "packet"), "packet");
  assert.equal(pluralNoun(0, "packet"), "packets");
  assert.equal(pluralNoun(2, "packet"), "packets");
  assert.equal(pluralNoun(1234, "packet"), "packets");
  assert.equal(pluralNoun(1.5, "second"), "seconds");
  assert.equal(pluralNoun(undefined, "alert"), "alerts");
  assert.equal(pluralNoun(1, "recent queue entry", "recent queue entries"), "recent queue entry");
  assert.equal(pluralNoun(3, "recent queue entry", "recent queue entries"), "recent queue entries");
});

test("groupedPlural groups the digits in the active locale and adds the noun", () => {
  assert.equal(groupedPlural(0, "packet"), `${grouped(0)} packets`);
  assert.equal(groupedPlural(1, "packet"), `${grouped(1)} packet`);
  assert.equal(groupedPlural(1, "YARA match", "YARA matches"), `${grouped(1)} YARA match`);
  assert.equal(groupedPlural(2, "flow"), `${grouped(2)} flows`);
  assert.equal(groupedPlural(1234, "matching record"), `${grouped(1234)} matching records`);
  assert.equal(groupedPlural(1234, "YARA match", "YARA matches"), `${grouped(1234)} YARA matches`);
});
