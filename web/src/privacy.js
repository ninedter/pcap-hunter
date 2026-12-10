import {
  COUNT_KEY, DISPOSITION_REDACTED, NOTE_REDACTED, PAYLOAD_SECTIONS, RULE_METADATA_REDACTED, SECTIONS, TECHNIQUE_DISPOSITIONS,
  TEXT_PART_REDACTED, UNSTRUCTURED, UNSTRUCTURED_REDACTED, pointerFrom, pointerSegments, sectionNode, sectionRow,
} from "./privacySchema.js";

const PATTERNS = {
  url: /\b(?:https?|wss?):\/\/[^\s<>'"`]+/gi,
  email: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b/gi,
  mac: /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi,
  hostname: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi,
  ipv4: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
  capture: /\b[^\s/\\]+\.(?:pcap|pcapng)\b/gi,
  path: /(?:\/[A-Za-z0-9._-]+){2,}|\b[A-Z]:\\(?:[^\\\s]+\\)+[^\\\s]*/g,
  uuid: /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi,
  hash: /\b[0-9a-f]{32,128}\b/gi,
  caseId: /\b(?:case|analysis|job|run)[-_][A-Za-z0-9._:-]+\b/gi,
};

const IPV6_CANDIDATE = /(?<![A-Za-z0-9:])[A-Za-z0-9:.]+(?![A-Za-z0-9:])/g;

function isValidIpv4(value) {
  const pieces = value.split(".");
  return pieces.length === 4 && pieces.every((piece) => /^\d{1,3}$/.test(piece) && Number(piece) <= 255);
}

function isValidIpv6(value) {
  if (!value.includes(":")) return false;
  let candidate = value;
  let ipv4Slots = 0;
  if (candidate.includes(".")) {
    const separator = candidate.lastIndexOf(":");
    if (separator < 0 || !isValidIpv4(candidate.slice(separator + 1))) return false;
    candidate = candidate.slice(0, separator);
    ipv4Slots = 2;
  }
  const compressed = candidate.includes("::");
  if ((candidate.match(/::/g) || []).length > 1) return false;
  const groups = candidate.split(":").filter(Boolean);
  if (!groups.every((group) => /^[0-9A-Fa-f]{1,4}$/.test(group))) return false;
  const slots = groups.length + ipv4Slots;
  return compressed ? slots < 8 : slots === 8;
}

function containsIpv6Suffix(value) {
  if (isValidIpv6(value)) return true;
  for (let index = 1; index < value.length; index += 1) {
    if (isValidIpv6(value.slice(index))) return true;
  }
  return false;
}

const LABELS = {
  url: "URL",
  email: "EMAIL",
  mac: "MAC",
  ipv6: "IP",
  hostname: "HOST",
  ipv4: "IP",
  capture: "CAPTURE",
  path: "PATH",
  uuid: "ID",
  hash: "HASH",
  caseId: "ID",
};

function createTokenRegistry() {
  const registries = new Map();
  /** @param {string} kind @param {unknown} rawValue */
  const tokenFor = (kind, rawValue) => {
    // A key token stands for one exact key, so that two keys of a map never become one entry.
    const normalized = kind === "ID" || kind === "KEY" ? String(rawValue) : String(rawValue).toLowerCase();
    if (!registries.has(kind)) registries.set(kind, new Map());
    const registry = registries.get(kind);
    if (!registry.has(normalized)) registry.set(normalized, registry.size + 1);
    return `[${kind} ${String(registry.get(normalized)).padStart(2, "0")}]`;
  };
  /** Every value given a token of `kind` so far, as the registry keys it (a hash in lower case). */
  tokenFor.issued = (/** @type {string} */ kind) => [...(registries.get(kind)?.keys() ?? [])];
  return tokenFor;
}

/** A field that holds a case, analysis, job or run ID, which is replaced whole by one `[ID nn]`. */
const ID_FIELD = /^(?:active_)?(?:case|analysis|job|run)_id$/;

/**
 * Every ID that a field of its own holds anywhere in `payload`, in any form: the values `leaf` replaces
 * whole by an `[ID nn]` token (an ID field, a case's `id`, a flow ID).
 */
function idFieldValues(payload) {
  const found = new Set();
  const walk = (value, key, inCases) => {
    if (Array.isArray(value)) for (const item of value) walk(item, "", inCases);
    else if (value && typeof value === "object") {
      for (const [childKey, child] of Object.entries(value)) walk(child, childKey, inCases || childKey === "cases");
    } else if (typeof value === "string" && value && (ID_FIELD.test(key) || key === "flow_id" || (inCases && key === "id"))) found.add(value);
  };
  walk(payload, "", false);
  return found;
}

/*
 * The ordinary patterns find an identifier only at a word boundary, and an underscore is a word
 * character, so `x_case_review44_y` or `t_<sha256>` would keep a case ID or a hash whole inside a YARA
 * name. A YARA name holds only letters, digits and underscores (and a string identifier's `$`): of the
 * identifier classes the sanitizer tokenises, only a hash and a case-style ID can sit in one, since
 * every other class needs a `.`, `:`, `-`, `/` or `@`. Inside a name these two are found between any
 * other name characters.
 */
const NAME_HASH = /(?<![0-9a-f])[0-9a-f]{32,128}(?![0-9a-f])/gi;
const NAME_CASE_ID = /(?<![A-Za-z0-9])(?:case|analysis|job|run)_[A-Za-z0-9_]+/gi;

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** A hash as registered (lower case) that matches in any letter case. */
const anyCaseHex = (hash) => hash.replace(/[a-f]/g, (letter) => `[${letter}${letter.toUpperCase()}]`);

export function privateCaptureName(name) {
  return sharedTokenFor("CAPTURE", name);
}

export function privateCaseId(id) {
  return sharedTokenFor("ID", id);
}

function isSecretKey(key) {
  return /(?:^|_)(?:api_?)?key$|password|secret|token/i.test(key);
}

// One registry for the whole page so "[IP 01]" names the same host on every
// screen (Dashboard, Evidence Explorer, exports) for the life of the session.
let sharedTokenFor = createTokenRegistry();

/** Forget every issued replacement label. Intended for tests. */
export function resetPrivacyRegistry() {
  sharedTokenFor = createTokenRegistry();
}

const ORGANIZATION_PLACEHOLDERS = new Set(["no organization data", "no enrichment data"]);

/**
 * Privacy view keeps none of the prose a model or an analyst wrote: the report narrative and the AI
 * summary and claim statements. Prose can describe a place, a person or an event in forms no
 * pattern recognises, so it is withheld whole rather than redacted by pattern.
 */
export const NARRATIVE_REDACTED = "[NARRATIVE REDACTED]";

function isNarrative(key, path) {
  return key === "report" || (path.includes("llm_report") && (key === "summary" || key === "statement"));
}

/**
 * A YARA rule's `meta` block is free text its author wrote, under any key they chose (a description,
 * an author, a contact, a site note). Privacy view keeps the rule name, tags and match counts and
 * withholds the whole block, keys included.
 */
export { RULE_METADATA_REDACTED };

/** True at a match's `meta` block (`…matches/<n>/meta`) and anywhere inside it. */
function inYaraMeta(path) {
  return path.some((segment, index) => segment === "meta" && path[index - 2] === "matches" && /^\d+$/.test(path[index - 1]));
}

const DISPOSITIONS = new Set(TECHNIQUE_DISPOSITIONS);
/** The number filed under one name of a count map. */
const COUNT = { kind: "count" };

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isEmpty(value) {
  return value === "" || value == null || (typeof value === "object" && !Object.keys(value).length);
}

/**
 * The evidence store's wrapper around one part of a split record: a JSON Pointer text and the data,
 * and nothing else. It is looked for in one place only, the `context` field of an evidence record.
 * No whole value the saved schema allows there has this shape (a count map holds numbers, a row has
 * its own field names), so a whole record is never read as a part.
 */
function isPartWrapper(context) {
  return isPlainObject(context) && typeof context.locator === "string" && "data" in context && Object.keys(context).length === 2;
}

/** The store's numbering of one fragment of a long text: `part` of `parts`, counted from one. */
function isTextFragment(value) {
  return isPlainObject(value) && Object.keys(value).length === 3 && typeof value.text_fragment === "string"
    && Number.isInteger(value.part) && Number.isInteger(value.parts) && value.part >= 1 && value.part <= value.parts;
}

/** A position that saves one text, which is the only kind of value the store cuts into fragments. */
function savesText(node) {
  return node.kind === "scalar" || node.kind === "choice" || node.kind === "shaped" || node.kind === "token"
    || (node.kind === "withheld" && node.text);
}

export function sanitizeWorkbenchPayload(payload) {
  const tokenFor = sharedTokenFor;

  const redactString = (value) => {
    let redacted = value.replace(PATTERNS.url, (match) => tokenFor("URL", match));
    redacted = redacted.replace(IPV6_CANDIDATE, (match) => {
      const candidate = match.replace(/[.,;!?]+$/, "");
      const suffix = match.slice(candidate.length);
      return containsIpv6Suffix(candidate) ? `${tokenFor("IP", candidate)}${suffix}` : match;
    });
    for (const [patternName, pattern] of Object.entries(PATTERNS)) {
      if (patternName === "url") continue;
      redacted = redacted.replace(pattern, (match) => tokenFor(LABELS[patternName], match));
    }
    return redacted;
  };

  /** A text, number or flag, by the key and path that hold it. */
  const leaf = (value, path) => {
    const key = path.at(-1) || "";
    if (typeof value === "string") {
      const inCases = path.includes("cases");
      if (isSecretKey(key) && value) return "[SECRET REDACTED]";
      if (ID_FIELD.test(key) || (inCases && key === "id")) return tokenFor("ID", value);
      if (path.includes("notes") && key === "content") return NOTE_REDACTED;
      // An analyst's note on an ATT&CK hypothesis, wherever a payload carries one.
      if (path.includes("analyst_note")) return value ? NOTE_REDACTED : value;
      if (key === "disposition" && path.includes("techniques")) return !value || DISPOSITIONS.has(value) ? value : DISPOSITION_REDACTED;
      if (isNarrative(key, path)) return value ? NARRATIVE_REDACTED : value;
      if (key === "suppression_reason") return value ? "[REASON REDACTED]" : value;
      // Capture filenames are free text ("ACME Corp breach.pcap"): replace the whole name.
      if (key === "active_capture_name" || (path.includes("evidence") && key === "source") ||
          ((path.includes("jobs") || path.includes("analyses")) && key === "name")) return privateCaptureName(value);
      if (key === "active_case_title" || (inCases && key === "title")) return "[CASE TITLE REDACTED]";
      if (inCases && key === "description") return value ? "[CASE DESCRIPTION REDACTED]" : value;
      if (inCases && path.at(-2) === "tags") return tokenFor("TAG", value);
      if (key === "organization" || key === "org") return !value || ORGANIZATION_PLACEHOLDERS.has(value.toLowerCase()) ? value : tokenFor("ORG", value);
      if (key === "flow_id") return tokenFor("ID", value);
      if (key === "city") return tokenFor("CITY", value);
      if (key === "country") return tokenFor("COUNTRY", value);
      if (/^cfg_home_(?:city|country|continent)$/.test(key)) return "[HOME LOCATION REDACTED]";
      return redactString(value);
    }
    if (typeof value === "number" && /^(?:lat|lon|latitude|longitude|cfg_home_lat|cfg_home_lon)$/.test(key)) return 0;
    return value;
  };

  /**
   * The name a count is filed under. One of the pipeline's own names is shown as saved; any other name
   * is shown when it is one plain word that holds no identifier, and is one whole token otherwise. The
   * answer depends on the name alone, and different names always get different answers.
   */
  const countKey = (node, key) => (node.labels.has(key) || (COUNT_KEY.test(key) && redactString(key) === key) ? key : tokenFor("KEY", key));

  let payloadIds = null;
  const maskedNames = new Map();
  /**
   * A YARA name with every protected identifier in it replaced by the token that identifier gets in a
   * field of its own, wherever it sits between other name characters; the rest of the name stays.
   * Known values come first, longest first: the IDs this payload's ID fields hold, whatever their form,
   * and every ID and hash this session has already replaced. So a case ID keeps its own token though
   * more name characters follow it. Then the two patterns find any other hash or case-style ID.
   */
  const maskName = (value) => {
    if (maskedNames.has(value)) return maskedNames.get(value);
    payloadIds ??= idFieldValues(payload);
    const lower = value.toLowerCase();
    const ids = new Set([...payloadIds, ...tokenFor.issued("ID")].filter((id) => id && value.includes(id)));
    const hashes = tokenFor.issued("HASH").filter((hash) => hash && lower.includes(hash));
    const known = [...ids, ...hashes].sort((a, b) => b.length - a.length)
      .map((text) => (ids.has(text) ? escapeRegExp(text) : anyCaseHex(text)));
    let masked = known.length
      ? value.replace(new RegExp(known.join("|"), "g"), (match) => (ids.has(match) ? tokenFor("ID", match) : tokenFor("HASH", match)))
      : value;
    masked = masked.replace(NAME_HASH, (match) => tokenFor("HASH", match)).replace(NAME_CASE_ID, (match) => tokenFor("ID", match));
    maskedNames.set(value, masked);
    return masked;
  };

  /**
   * Text that passed a grammar check (a rule name, a tag, a string identifier, a warning code) is still
   * text someone else chose: each protected identifier in it is replaced in place by its own token. If
   * the ordinary redaction would still change what is left (no class it knows fits in a name today),
   * the whole text becomes one token.
   */
  const shapedText = (node, value) => {
    const masked = maskName(value);
    return redactString(masked) === masked ? masked : tokenFor(node.label, value);
  };

  /**
   * The one decision for saved detector data. `node` is the value's position in the saved schema
   * (`privacySchema.js`); the value's own content and the fields beside it play no part. Whole records
   * and the parts of a split record both come through here, so they cannot be treated differently.
   */
  const applySchema = (node, value, path) => {
    switch (node.kind) {
      case "withheld":
        return isEmpty(value) ? value : node.placeholder;
      case "choice":
        if (isEmpty(value) || (typeof value === "string" && node.values.has(value))) return value;
        return node.label && typeof value === "string" ? tokenFor(node.label, value) : node.placeholder ?? UNSTRUCTURED_REDACTED;
      case "shaped":
        if (isEmpty(value) || (typeof value === "string" && node.fixed.has(value))) return value;
        if (typeof value !== "string") return UNSTRUCTURED_REDACTED;
        return node.pattern.test(value) ? shapedText(node, value) : tokenFor(node.label, value);
      case "token":
        if (isEmpty(value)) return value;
        return typeof value === "string" ? tokenFor(node.label, value) : UNSTRUCTURED_REDACTED;
      case "list":
        return Array.isArray(value) ? value.map((item, index) => applySchema(node.item, item, [...path, String(index)])) : applySchema(UNSTRUCTURED, value, path);
      case "row":
        if (!isPlainObject(value)) return applySchema(UNSTRUCTURED, value, path);
        return Object.fromEntries(Object.entries(value).map(([key, child]) => (Object.hasOwn(node.fields, key)
          ? [key, applySchema(node.fields[key], child, [...path, key])]
          : [tokenFor("KEY", key), applySchema(UNSTRUCTURED, child, path)])));
      case "counts":
        if (!isPlainObject(value)) return applySchema(UNSTRUCTURED, value, path);
        return Object.fromEntries(Object.entries(value).map(([key, count]) => [countKey(node, key), applySchema(COUNT, count, path)]));
      case "count":
        return typeof value === "number" ? value : applySchema(UNSTRUCTURED, value, path);
      default:
        // A structured scalar. An object or a list here is not what the schema saves.
        return value && typeof value === "object" ? UNSTRUCTURED_REDACTED : leaf(value, path);
    }
  };

  /**
   * A part of a split record: `locator` is the JSON Pointer of `data` inside the value saved under the
   * record's key. Walk the pointer through the schema to find the position, then apply the same
   * decision as for a whole record. What `data` holds never changes how it is read, with one exception
   * the position itself allows: where the schema saves one text, the store may have saved a fragment
   * of it. A segment that is not a schema name (a rule author's metadata key, the name of a count)
   * never leaves here in pieces: the locator stops at the withheld position, or carries the same whole
   * token the key gets in a whole record.
   */
  const applySchemaPart = (node, part, path) => {
    const segments = pointerSegments(part.locator);
    if (!segments) return { locator: "[LOCATOR REDACTED]", data: UNSTRUCTURED_REDACTED };
    const kept = [];
    let below = false;
    for (const segment of segments) {
      if (node.kind === "list" && /^\d+$/.test(segment)) {
        kept.push(segment);
        node = node.item;
      } else if (node.kind === "row" && Object.hasOwn(node.fields, segment)) {
        kept.push(segment);
        node = node.fields[segment];
      } else if (node.kind === "counts") {
        kept.push(countKey(node, segment));
        node = COUNT;
      } else {
        // Below a withheld value, or at a place the schema does not have.
        if (node.kind === "row") kept.push(tokenFor("KEY", segment));
        if (node.kind !== "withheld") node = UNSTRUCTURED;
        below = true;
        break;
      }
    }
    const located = [...path, ...kept];
    let data;
    if (below) data = node.placeholder;
    else if (savesText(node) && isTextFragment(part.data)) {
      // A fragment of a long text. Patterns cannot be matched across the cuts, so none of it is shown;
      // its place in the sequence stays.
      data = { text_fragment: node.kind === "withheld" ? node.placeholder : TEXT_PART_REDACTED, part: part.data.part, parts: part.data.parts };
    } else data = applySchema(node, part.data, located);
    return { locator: pointerFrom(kept), data };
  };

  /** The `context` of a saved evidence record, which `type` and `value` place in the saved schema. */
  const evidenceContext = (record, path) => {
    const { type, context } = record;
    const key = String(record.value);
    const node = sectionNode(type, key);
    // Whole or split is settled here, on the record's own `context` field, and nowhere below it.
    if (node) return { value: record.value, context: isPartWrapper(context) ? applySchemaPart(node, context, path) : applySchema(node, context, path) };
    // An indicator row (IP, domain, URL, hash, JA3, MAC): its context is one line of text.
    const indicator = !Object.hasOwn(SECTIONS, type) || (type === "ja3" && /^[0-9a-f]{32}$/i.test(key));
    if (indicator) {
      return { value: visit(record.value, [...path.slice(0, -1), "value"]), context: context && typeof context === "object" ? UNSTRUCTURED_REDACTED : leaf(context, path) };
    }
    // A detector section key the schema does not have.
    return { value: tokenFor("KEY", key), context: isEmpty(context) ? context : UNSTRUCTURED_REDACTED };
  };

  const visit = (value, path = []) => {
    const key = path.at(-1) || "";

    if (inYaraMeta(path)) return isEmpty(value) ? value : RULE_METADATA_REDACTED;
    if (key === "processes" && Array.isArray(value)) return [];
    if (Array.isArray(value)) {
      // GeoJSON-style [lon, lat] pairs would otherwise plot markers at true positions.
      if (key === "coordinates") return value.map((item) => (typeof item === "number" ? 0 : visit(item, [...path, "coordinates"])));
      return value.map((item, index) => visit(item, [...path, String(index)]));
    }
    if (value && typeof value === "object") {
      // A saved detector section carried whole, such as `dashboard.yara_results`.
      if (Object.hasOwn(PAYLOAD_SECTIONS, key)) return applySchema(sectionRow(PAYLOAD_SECTIONS[key]), value, path);
      // A saved evidence record: its type and value say where its context sits in the saved schema.
      const placed = typeof value.type === "string" && "value" in value && "context" in value
        ? evidenceContext(value, [...path, "context"]) : null;
      return Object.fromEntries(Object.entries(value).map(([childKey, childValue]) => [
        childKey,
        placed && Object.hasOwn(placed, childKey) ? placed[childKey] : visit(childValue, [...path, childKey]),
      ]));
    }
    return leaf(value, path);
  };

  return visit(payload);
}

export function isPrivacyMode(search = "") {
  return new URLSearchParams(search).get("privacy") === "1";
}
