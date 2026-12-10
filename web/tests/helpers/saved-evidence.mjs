// Saved evidence records as the application writes them, whole and split into parts. The fixture is
// built by tests/test_privacy_evidence_fixture.py with the real EvidenceStore.prepare.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

// A plain path: Vite would rewrite `new URL(…, import.meta.url)` into an asset URL under vitest.
const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "tests-unit", "fixtures", "saved-evidence-parts.json.gz");

/** @returns {{ whole: SavedAnalysis, split: SavedAnalysis }} */
export function savedEvidence() {
  return JSON.parse(gunzipSync(readFileSync(FIXTURE)).toString("utf8"));
}

/** @typedef {{ attack_mapping: any, yara_results: any, evidence: any[], warnings: string[] }} SavedAnalysis */

// The re-review's synthetic analyst text and rule metadata key, and the other free text in the fixture.
export const FREE_TEXT_DISPOSITION = "Reviewed near the north gate at 24.75, 120.90.";
export const CUSTOM_META_KEY = "handover/site 43.60, 1.44";
export const TECHNIQUE_NOTE = "Private technique memo near 25.05, 121.53.";
export const RULE_DESCRIPTION = "Local rule description near 48.8566, 2.3522.";
export const FREE_TEXT_FRAGMENTS = [
  "Reviewed near", "north gate", "24.75", "120.90", "handover", "site 43", "43.60", "1.44", "Toulouse",
  "Private technique memo", "25.05", "121.53", "Second memo", "Local rule description", "48.8566", "2.3522", "reference_0",
];

export function isPart(context) {
  return Boolean(context) && typeof context === "object" && !Array.isArray(context) && "locator" in context && "data" in context;
}

function segmentsOf(locator) {
  return locator.split("/").slice(1).map((segment) => segment.replace(/~1/g, "/").replace(/~0/g, "~"));
}

/**
 * Put a list of evidence records back together: the value saved under each `type`/`value` key, with
 * every part set at its JSON Pointer. Fragments of one text are joined, or collapse to their shared
 * replacement when privacy view gave each fragment the same one.
 */
export function reassemble(records) {
  const values = new Map();
  const fragments = new Map();
  for (const record of records) {
    const key = `${record.type}/${record.value}`;
    if (!isPart(record.context)) {
      values.set(key, record.context);
      continue;
    }
    const { locator, data } = record.context;
    if (data && typeof data === "object" && "text_fragment" in data) {
      const id = `${key}#${locator}`;
      fragments.set(id, [...(fragments.get(id) || []), data.text_fragment]);
      set(values, key, locator, [...new Set(fragments.get(id))].length === 1 ? data.text_fragment : fragments.get(id).join(""));
    } else set(values, key, locator, data);
  }
  return Object.fromEntries(values);
}

function set(values, key, locator, data) {
  const segments = segmentsOf(locator);
  if (!segments.length) {
    values.set(key, data);
    return;
  }
  const container = (next) => (/^\d+$/.test(next) ? [] : {});
  if (!values.has(key)) values.set(key, container(segments[0]));
  let target = values.get(key);
  segments.forEach((segment, index) => {
    if (index === segments.length - 1) target[segment] = data;
    else target = target[segment] ??= container(segments[index + 1]);
  });
}
