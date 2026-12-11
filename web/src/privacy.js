import {
  COUNT_KEY, DISPOSITION_REDACTED, NOTE_REDACTED, PAYLOAD_SECTIONS, RULE_METADATA_REDACTED, SECTIONS, TECHNIQUE_DISPOSITIONS,
  TEXT_PART_REDACTED, UNSTRUCTURED, UNSTRUCTURED_REDACTED, WORKBENCH_FIELDS, pointerFrom, pointerSegments, sectionNode, sectionRow,
} from "./privacySchema.js";

/*
 * Where an identifier may begin and end. A word boundary alone is not enough: an underscore is a word
 * character, so `x_10.0.0.5_y` or `x_case_review44_y` would keep an address or a case ID whole. An
 * underscore therefore counts as a boundary too, like every other character that is not a letter or digit.
 */
const START = "(?:\\b|(?<=_))";
const END = "(?:\\b|(?=_))";
const bounded = (source, flags) => new RegExp(`${START}${source}${END}`, flags);

/** One part of an IPv4 address, 0 to 255: `SDK_8.0.405.17_x64` is a software version, not an address. */
const OCTET = "(?:25[0-5]|2[0-4]\\d|[01]?\\d?\\d)";

/** Identifiers with a structure of their own, which can hold other identifiers (a hash in a URL). */
const PATTERNS = {
  url: new RegExp(`${START}(?:https?|wss?):\\/\\/[^\\s<>'"\`]+`, "gi"),
  email: bounded("[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,63}", "gi"),
  mac: bounded("(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}", "gi"),
  hostname: bounded("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}", "gi"),
  ipv4: bounded(`(?:${OCTET}\\.){3}${OCTET}`, "g"),
  capture: bounded("[^\\s/\\\\]+\\.(?:pcap|pcapng)", "gi"),
  path: new RegExp(`(?:\\/[A-Za-z0-9._-]+){2,}|${START}[A-Z]:\\\\(?:[^\\\\\\s]+\\\\)+[^\\\\\\s]*`, "g"),
  uuid: bounded("[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", "gi"),
};

/*
 * A hash or a case-style ID the analysis has no field for. A hash is a whole run of 32 to 128 hex
 * digits, whatever stands on either side of the run (`Q<md5>`, `t_<md5>_u`). A case-style ID starts
 * after any character that is not a letter or digit and runs on through underscores to its last
 * letter or digit, so no tail of an ID such as `case_2026_12_site` is left showing.
 */
const HASH = /(?<![0-9a-f])[0-9a-f]{32,128}(?![0-9a-f])/gi;
const CASE_ID = /(?<![A-Za-z0-9])(?:case|analysis|job|run)[-_][\w.:-]*[A-Za-z0-9]/gi;
const HEX_RUN = /[0-9a-f]{32,}/gi;
/** The lengths of an MD5, a SHA-1 and a SHA-256 in hex, longest first. */
const DIGEST_LENGTHS = [64, 40, 32];
const DIGEST = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;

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
  return tokenFor;
}

/** A field that holds a case, analysis, job or run ID, which is replaced whole by one `[ID nn]`. */
const ID_FIELD = /^(?:active_)?(?:case|analysis|job|run)_id$/;

/** A field outside the saved detector sections that holds the hash of the capture file itself. */
const HASH_FIELD = /^(?:pcap_hash|input_sha256|source_artifact_sha256)$/;
/**
 * A known ID this long is found anywhere, even inside a run of letters and digits. A shorter one
 * (`c7`) would match parts of ordinary words there, so it is found only where no letter or digit
 * stands on either side of it (`Beacon_c7_Sample`).
 */
const MIN_KNOWN_ID = 4;

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * The identifiers this session's analyses hold in fields of their own: case, analysis, job and run
 * IDs, and the MD5, SHA-1 and SHA-256 of every saved file, carved file and scanned sample. They are
 * learned only from positions the application itself defines (`learnIdentifiers`), never from free
 * text, from a rule author's metadata or from a key someone else named. Text is searched for them as
 * plain substrings in any letter case, so the characters around one do not matter.
 */
function createKnownIdentifiers() {
  /** @type {Set<string>} */
  const hashes = new Set();
  /** @type {Set<string>} every ID exactly as its field holds it */
  const ids = new Set();
  /** @type {Map<string, string>} lower case to the first ID saved with those letters */
  const folded = new Map();
  let idPattern = null;
  return {
    hashes,
    addHash(value) {
      if (typeof value === "string" && DIGEST.test(value)) hashes.add(value.toLowerCase());
    },
    addId(value) {
      if (typeof value !== "string" || !value || ids.has(value)) return;
      ids.add(value);
      if (folded.has(value.toLowerCase())) return;
      folded.set(value.toLowerCase(), value);
      idPattern = null;
    },
    /**
     * The saved ID a match stands for. The ID registry tells exact spellings apart, so a match spelled
     * exactly like a saved ID is that ID (`ABCD12EF` beside a case `abcd12ef`); only a spelling no
     * saved ID has falls back to the first one saved with those letters.
     */
    idOf: (match) => (ids.has(match) ? match : folded.get(match.toLowerCase()) ?? match),
    /** Every known ID, longest first, in any letter case; a short one only between separators. */
    idPattern() {
      if (!folded.size) return null;
      idPattern ??= new RegExp([...folded.keys()].sort((a, b) => b.length - a.length)
        .map((id) => (id.length < MIN_KNOWN_ID ? `(?<![A-Za-z0-9])${escapeRegExp(id)}(?![A-Za-z0-9])` : escapeRegExp(id))).join("|"), "gi");
      return idPattern;
    },
  };
}

/** The schema position under a JSON Pointer's segments, or null where the saved schema has none. */
function nodeAt(node, segments) {
  if (!segments) return null;
  for (const segment of segments) {
    if (node.kind === "list" && /^\d+$/.test(segment)) node = node.item;
    else if (node.kind === "row" && Object.hasOwn(node.fields, segment)) node = node.fields[segment];
    else return null;
  }
  return node;
}

/** The file hashes at the positions of a saved detector section that the schema marks as one. */
function learnSchemaHashes(node, value) {
  if (!node) return;
  if (node.kind === "list" && Array.isArray(value)) for (const item of value) learnSchemaHashes(node.item, item);
  else if (node.kind === "row" && isPlainObject(value)) {
    for (const [key, child] of Object.entries(value)) if (Object.hasOwn(node.fields, key)) learnSchemaHashes(node.fields[key], child);
  } else if (node.hash) known.addHash(value);
}

/**
 * Read the identifiers `payload` holds in fields of their own into the session's known set, before any
 * text of it is redacted, so that the order of its records and keys plays no part. Read: an ID field
 * and a case's `id`; the capture's own hash; an indicator record of type `hash` (which the Dashboard
 * builder labels `Hash`); and the hash fields
 * of the saved file and YARA records, whole or split into parts. A `meta` block is never entered, and
 * inside saved detector data nothing but those hash fields is read.
 */
function learnIdentifiers(payload) {
  const walk = (value, key, inCases) => {
    if (key === "meta") return;
    if (Array.isArray(value)) {
      for (const item of value) walk(item, key, inCases);
    } else if (isPlainObject(value) && Object.hasOwn(PAYLOAD_SECTIONS, key)) {
      learnSchemaHashes(sectionRow(PAYLOAD_SECTIONS[key]), value);
    } else if (isPlainObject(value)) {
      const record = typeof value.type === "string" && "value" in value && "context" in value;
      if (record) {
        const node = sectionNode(value.type, String(value.value));
        if (node && isPartWrapper(value.context)) learnSchemaHashes(nodeAt(node, pointerSegments(value.context.locator)), value.context.data);
        else if (node) learnSchemaHashes(node, value.context);
        else if (value.type.toLowerCase() === "hash") known.addHash(value.value);
      }
      for (const [childKey, child] of Object.entries(value)) {
        if (!(record && childKey === "context")) walk(child, childKey, inCases || childKey === "cases");
      }
    } else if (ID_FIELD.test(key) || (inCases && key === "id")) known.addId(value);
    else if (HASH_FIELD.test(key)) known.addHash(value);
  };
  walk(payload, "", false);
}

/** The stretches of a text of `length` that the sorted `spans` leave uncovered, as `[from, to]`. */
function uncovered(length, spans) {
  const gaps = [];
  let cursor = 0;
  for (const span of spans) {
    if (span.start > cursor) gaps.push([cursor, span.start]);
    cursor = Math.max(cursor, span.end);
  }
  if (cursor < length) gaps.push([cursor, length]);
  return gaps;
}

const byPosition = (a, b) => a.start - b.start || b.end - a.end || a.rank - b.rank;

/**
 * Add a span for each match of `pattern` in the stretches of `text` no span covers yet. `read` turns a
 * match into the raw value its token stands for (and may shorten or refuse the match).
 */
function addMatches(spans, text, pattern, rank, kind, read = (match) => match) {
  const found = [];
  for (const [from, to] of uncovered(text.length, spans)) {
    for (const match of (from === 0 && to === text.length ? text : text.slice(from, to)).matchAll(pattern)) {
      const raw = read(match[0]);
      if (raw == null) continue;
      const start = from + match.index;
      found.push({ start, end: start + raw.length, rank, kind, raw });
    }
  }
  if (!found.length) return;
  spans.push(...found);
  spans.sort(byPosition);
}

/** Spans that add something: one lying wholly inside what earlier spans cover is dropped. */
function outermost(spans) {
  const kept = [];
  let cursor = 0;
  for (const span of [...spans].sort(byPosition)) {
    if (span.end <= cursor) continue;
    kept.push(span);
    cursor = span.end;
  }
  return kept;
}

export function privateCaptureName(name) {
  return sharedTokenFor("CAPTURE", name);
}

export function privateCaseId(id) {
  known.addId(id);
  return sharedTokenFor("ID", id);
}

function isSecretKey(key) {
  return /(?:^|_)(?:api_?)?key$|password|secret|token/i.test(key);
}

// One registry for the whole page so "[IP 01]" names the same host on every
// screen (Dashboard, Evidence Explorer, exports) for the life of the session.
let sharedTokenFor = createTokenRegistry();
// The same for the identifiers learned from ID and hash fields: one known set for the session.
let known = createKnownIdentifiers();

/** Forget every issued replacement label and every learned identifier. Intended for tests. */
export function resetPrivacyRegistry() {
  sharedTokenFor = createTokenRegistry();
  known = createKnownIdentifiers();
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

  learnIdentifiers(payload);
  const redacted = new Map();

  /**
   * The one redaction of identifiers in a text, for every string privacy view shows or downloads.
   *
   * 1. The structured classes (URL, address, email, host, capture file, path, UUID), each replaced
   *    whole, as before. One of them may hold a hash or an ID, which then goes with it.
   * 2. The known hashes, wherever they stand, longest first: SHA-256, SHA-1, MD5.
   * 3. Any other whole run of hex digits that has the length of a hash.
   * 4. The known IDs, wherever they stand in any letter case, longest first, but never inside a hash;
   *    one shorter than four characters only where no letter or digit stands beside it.
   * 5. Any other case-style ID.
   *
   * Every step looks only at what the steps before it left, so nothing is ever put inside a replaced
   * stretch. A known value gets the token of its normalised form: the one its own field gets.
   */
  const redactString = (value) => {
    if (redacted.has(value)) return redacted.get(value);
    const structured = [];
    addMatches(structured, value, PATTERNS.url, 0, "URL");
    addMatches(structured, value, IPV6_CANDIDATE, 1, "IP", (match) => {
      const candidate = match.replace(/[.,;!?]+$/, "");
      return containsIpv6Suffix(candidate) ? candidate : null;
    });
    Object.entries(PATTERNS).forEach(([name, pattern], index) => {
      if (name !== "url") addMatches(structured, value, pattern, 1 + index, LABELS[name]);
    });

    const identifiers = [];
    if (known.hashes.size) {
      for (const run of value.matchAll(HEX_RUN)) {
        const hex = run[0].toLowerCase();
        // Within one run of hex digits: every known SHA-256 first, then SHA-1, then MD5, in what is left.
        const taken = [];
        for (const size of DIGEST_LENGTHS) {
          for (const [from, to] of uncovered(hex.length, taken)) {
            for (let at = from; at + size <= to; at += 1) {
              const digest = hex.slice(at, at + size);
              if (!known.hashes.has(digest)) continue;
              taken.push({ start: at, end: at + size, rank: 20, kind: "HASH", raw: digest });
              at += size - 1;
            }
          }
          taken.sort(byPosition);
        }
        for (const span of taken) identifiers.push({ ...span, start: run.index + span.start, end: run.index + span.end });
      }
    }
    // An unknown hash is looked for outside the structured classes too, as it always was.
    let spans = outermost([...structured, ...identifiers]);
    addMatches(spans, value, HASH, 21, "HASH");
    const hashes = spans.filter((span) => span.kind === "HASH");
    const idPattern = known.idPattern();
    if (idPattern) {
      const ids = [...hashes];
      addMatches(ids, value, idPattern, 30, "ID");
      spans = outermost([...spans, ...ids.filter((span) => span.kind === "ID")]);
    }
    addMatches(spans, value, CASE_ID, 31, "ID");
    spans = outermost(spans);

    let result = value;
    if (spans.length) {
      // Labels are numbered class by class in the order the classes are looked for, then by position.
      const tokens = new Map([...spans].sort((a, b) => a.rank - b.rank || a.start - b.start)
        .map((span) => [span, tokenFor(span.kind, span.kind === "ID" && span.rank === 30 ? known.idOf(span.raw) : span.raw)]));
      result = "";
      let cursor = 0;
      for (const span of spans) {
        // Where two replaced stretches overlap, the overlap is shown in neither.
        result += value.slice(cursor, Math.max(cursor, span.start)) + tokens.get(span);
        cursor = span.end;
      }
      result += value.slice(cursor);
    }
    redacted.set(value, result);
    return result;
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

  /**
   * The one decision for saved detector data. `node` is the value's position in the saved schema
   * (`privacySchema.js`); the value's own content and the fields beside it play no part. Whole records
   * and the parts of a split record both come through here, so they cannot be treated differently.
   */
  const applySchema = (node, value, path) => {
    switch (node.kind) {
      case "overlay":
        return visit(value, path, node.fields);
      case "withheld":
        return isEmpty(value) ? value : node.placeholder;
      case "choice":
        if (isEmpty(value) || (typeof value === "string" && node.values.has(value))) return value;
        return node.label && typeof value === "string" ? tokenFor(node.label, value) : node.placeholder ?? UNSTRUCTURED_REDACTED;
      case "shaped":
        if (isEmpty(value) || (typeof value === "string" && node.fixed.has(value))) return value;
        if (typeof value !== "string") return UNSTRUCTURED_REDACTED;
        // Text that passed its grammar check (a rule name, a tag, a warning code) is still text someone
        // else chose: an identifier in it is replaced in place, like in any string, and the rest stays.
        return node.pattern.test(value) ? redactString(value) : tokenFor(node.label, value);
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
        if (node.values?.has(value)) return value;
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

  const visit = (value, path = [], fields = null) => {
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
      return Object.fromEntries(Object.entries(value).map(([childKey, childValue]) => {
        if (placed && Object.hasOwn(placed, childKey)) return [childKey, placed[childKey]];
        const childPath = [...path, childKey];
        return [childKey, fields && Object.hasOwn(fields, childKey)
          ? applySchema(fields[childKey], childValue, childPath) : visit(childValue, childPath)];
      }));
    }
    return leaf(value, path);
  };

  return visit(payload, [], WORKBENCH_FIELDS);
}

export function isPrivacyMode(search = "") {
  return new URLSearchParams(search).get("privacy") === "1";
}
