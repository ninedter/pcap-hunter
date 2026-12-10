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

const REPRO_FIXTURE = join(dirname(FIXTURE), "saved-evidence-repros.json.gz");

/**
 * The round-5 re-review repros, written by the same pytest with the real EvidenceStore.prepare: a rule
 * named for the case and tagged with the sample hash, rule metadata that looks like a text fragment,
 * the HTTP detector's own count names, count names that differ only in case, and whole count maps with
 * counts filed under "locator" and "data".
 * @returns {{ whole: SavedRepro, split: SavedRepro }}
 */
export function savedRepros() {
  return JSON.parse(gunzipSync(readFileSync(REPRO_FIXTURE)).toString("utf8"));
}

/** @typedef {SavedAnalysis & { case_id: string, sample_sha256: string, dns_analysis: any }} SavedRepro */

const YARA_IDS_FIXTURE = join(dirname(FIXTURE), "saved-evidence-yara-ids.json.gz");

/**
 * The follow-up repro, written by the same pytest: a longer rule name, tag and string identifier that
 * hold the case ID and the sample hash between other identifier characters, beside an ordinary rule.
 * @returns {{ whole: SavedRepro, split: SavedRepro }}
 */
export function savedYaraIds() {
  return JSON.parse(gunzipSync(readFileSync(YARA_IDS_FIXTURE)).toString("utf8"));
}

/** The qualified identifiers in that fixture, with the case ID or hash cut out. */
export const qualifiedName = (caseId) => `Review_${caseId}_Beacon`;
export const qualifiedTag = (hash) => `sample_${hash}`;
export const qualifiedString = (caseId) => `$cfg_${caseId}`;

const IDENTIFIERS_FIXTURE = join(dirname(FIXTURE), "saved-evidence-identifiers.json.gz");

/**
 * The identifier-boundary repros, written by the same pytest: one rule over two files whose tags hold
 * an MD5 no field holds, `sha256` followed by the second file's digest and a SHA-1 between underscores,
 * beside rule metadata with a `case_id` of its own; a notice message, an IOC context, a queried domain
 * and two count names that join the case ID or a file hash to other text; and the detector findings
 * that repeat the rule name and the notice message. `reversed` lists the second file first.
 * @returns {{ whole: SavedIdentifiers, split: SavedIdentifiers, reversed: SavedIdentifiers }}
 */
export function savedIdentifiers() {
  return JSON.parse(gunzipSync(readFileSync(IDENTIFIERS_FIXTURE)).toString("utf8"));
}

/**
 * @typedef {SavedRepro & { sample_sha1: string, sample_md5: string, second_sha256: string, unlisted_md5: string,
 *   meta_case_id: string, findings: any[] }} SavedIdentifiers
 */

/** Every identifier of that fixture which privacy view must not show, in any letter case. */
export const identifiersOf = (saved) => [saved.case_id, saved.sample_sha256, saved.sample_sha1, saved.sample_md5, saved.second_sha256, saved.unlisted_md5];

/** The identifiers of `saved` that `text` still holds whole, in any letter case. */
export function identifiersShown(text, saved) {
  const lower = text.toLowerCase();
  return identifiersOf(saved).filter((identifier) => lower.includes(identifier.toLowerCase()));
}

/** The joined strings of that fixture, built from the case ID and hashes or from the tokens that replace them. */
export const joined = {
  ruleName: (caseId) => `Review_${caseId}_Beacon`,
  tags: (unlistedMd5, secondSha256, sha1, metaCaseId) => [unlistedMd5, `sha256${secondSha256}`, `t_${sha1}_u`, `ref_${metaCaseId}`],
  noticeMsg: (caseId, sha256) => `upload_${caseId}_${sha256}_done`,
  iocContext: (caseId, sha256) => `seen_in_${caseId}_sample_${sha256}`,
};

const IDENTIFIERS_R2_FIXTURE = join(dirname(FIXTURE), "saved-evidence-identifiers-r2.json.gz");

/**
 * The round-2 identifier repros, written by the same pytest, each form one analysis of its own case:
 * a rule named `Beacon_<case ID>_Sample` and tagged `doc7x`, whose matched bytes hold the sample's
 * SHA-256 between other bytes; an HTTP user agent that is a software version; and the sample's SHA-256
 * as an indicator with the context `sha256<digest>`, both as the evidence API writes it (type `hash`)
 * and as the Dashboard builder writes it (`dashboard_evidence`, type `Hash`). `short` and `short_split`
 * belong to case `c7`; `lower` and `upper` to two cases whose IDs differ only in letter case.
 * @returns {Record<"short" | "short_split" | "lower" | "upper", SavedIdentifiersR2>}
 */
export function savedIdentifiersR2() {
  return JSON.parse(gunzipSync(readFileSync(IDENTIFIERS_R2_FIXTURE)).toString("utf8"));
}

/**
 * @typedef {{ case_id: string, sample_sha256: string, carved_sha256: string, user_agent: string, yara_results: any,
 *   dashboard_evidence: any[], evidence: any[], warnings: string[] }} SavedIdentifiersR2
 */

/** The rule name of that fixture, built from the case ID or from the token that replaces it. */
export const beaconRule = (caseId) => `Beacon_${caseId}_Sample`;

export const REPRO_META_NUMBERS =["314159", "628318"];
export const REPRO_META_TEXT = "Rule author text";
export const HTTP_ALERT_NAMES = ["ip_literal_host_count", "suspicious_ua_count", "periodic_post_count", "basic_auth_count"];
/** Replacements that stand for a whole withheld value, which may have been a block with numbers in it. */
export const WITHHELD = new Set(["[RULE METADATA REDACTED]", "[NOTE REDACTED]", "[DISPOSITION REDACTED]", "[NARRATIVE REDACTED]"]);

/**
 * Privacy view may replace text or withhold a value, but it never changes a number, a total, or how
 * many entries a list or a map has. Returns the places where `shown` breaks that against `saved`.
 */
export function numberDifferences(saved, shown, at = "") {
  if (typeof shown === "string" && WITHHELD.has(shown)) return [];
  if (typeof saved === "number" || typeof saved === "boolean" || saved === null) return Object.is(saved, shown) ? [] : [`${at}: ${saved} became ${JSON.stringify(shown)}`];
  if (typeof saved === "string") return typeof shown === "string" ? [] : [`${at}: text became ${JSON.stringify(shown)}`];
  if (Array.isArray(saved)) {
    if (!Array.isArray(shown) || shown.length !== saved.length) return [`${at}: a list of ${saved.length} became ${JSON.stringify(shown)?.slice(0, 80)}`];
    return saved.flatMap((item, index) => numberDifferences(item, shown[index], `${at}/${index}`));
  }
  const entries = Object.entries(saved);
  const shownEntries = shown && typeof shown === "object" && !Array.isArray(shown) ? Object.entries(shown) : null;
  if (!shownEntries || shownEntries.length !== entries.length) return [`${at}: a map of ${entries.length} became ${JSON.stringify(shown)?.slice(0, 80)}`];
  // Entries keep their order; a name may have been replaced by a token.
  return entries.flatMap(([key, item], index) => numberDifferences(item, shownEntries[index][1], `${at}/${key.slice(0, 24)}`));
}

/** The sum of every number in a value. */
export function total(value) {
  if (typeof value === "number") return value;
  return value && typeof value === "object" ? Object.values(value).reduce((sum, item) => sum + total(item), 0) : 0;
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
  return Boolean(context) && typeof context === "object" && !Array.isArray(context)
    && typeof context.locator === "string" && "data" in context && Object.keys(context).length === 2;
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
