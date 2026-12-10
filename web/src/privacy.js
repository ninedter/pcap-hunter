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
  return (kind, rawValue) => {
    const normalized = kind === "ID" ? String(rawValue) : String(rawValue).toLowerCase();
    if (!registries.has(kind)) registries.set(kind, new Map());
    const registry = registries.get(kind);
    if (!registry.has(normalized)) registry.set(normalized, registry.size + 1);
    return `[${kind} ${String(registry.get(normalized)).padStart(2, "0")}]`;
  };
}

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
export const RULE_METADATA_REDACTED = "[RULE METADATA REDACTED]";

/** True at a match's `meta` block (`…matches/<n>/meta`) and anywhere inside it. */
function inYaraMeta(path) {
  return path.some((segment, index) => segment === "meta" && path[index - 2] === "matches" && /^\d+$/.test(path[index - 1]));
}

// The only dispositions an analyst can give an ATT&CK hypothesis (app/threat_intel/attack_mapping.py).
const TECHNIQUE_DISPOSITIONS = new Set(["unreviewed", "confirmed", "dismissed"]);

/**
 * Oversized detector evidence is saved in parts, `{ locator, data }`, where the JSON Pointer locator
 * says where `data` sat in the original value. Read it as part of the path, so a part of a note or of
 * rule metadata is withheld like the whole.
 */
function locatorPath(value) {
  if (typeof value?.locator !== "string" || !("data" in value)) return null;
  return value.locator.split("/").slice(1).map((segment) => segment.replace(/~1/g, "/").replace(/~0/g, "~"));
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

  const visit = (value, path = []) => {
    const key = path.at(-1) || "";

    if (inYaraMeta(path)) {
      const empty = value === "" || value == null || (typeof value === "object" && !Array.isArray(value) && !Object.keys(value).length);
      return empty ? value : RULE_METADATA_REDACTED;
    }
    if (key === "processes" && Array.isArray(value)) return [];
    if (Array.isArray(value)) {
      // GeoJSON-style [lon, lat] pairs would otherwise plot markers at true positions.
      if (key === "coordinates") return value.map((item) => (typeof item === "number" ? 0 : visit(item, [...path, "coordinates"])));
      return value.map((item, index) => visit(item, [...path, String(index)]));
    }
    if (value && typeof value === "object") {
      const located = key === "context" ? locatorPath(value) : null;
      const visited = Object.fromEntries(Object.entries(value).map(([childKey, childValue]) => [
        childKey,
        visit(childValue, located && childKey === "data" ? [...path, childKey, ...located] : [...path, childKey]),
      ]));
      // An ATT&CK hypothesis keeps its disposition only when it is one the workbench offers.
      if ("technique_id" in visited && typeof value.disposition === "string" && !TECHNIQUE_DISPOSITIONS.has(value.disposition)) {
        visited.disposition = "[DISPOSITION REDACTED]";
      }
      return visited;
    }

    if (typeof value === "string") {
      const inCases = path.includes("cases");
      if (isSecretKey(key) && value) return "[SECRET REDACTED]";
      if (/^(?:active_)?(?:case|analysis|job|run)_id$/.test(key) || (inCases && key === "id")) return tokenFor("ID", value);
      if (path.includes("notes") && key === "content") return "[NOTE REDACTED]";
      // An analyst's note on an ATT&CK hypothesis, or a saved part of one (`…/analyst_note/text_fragment`).
      if (path.includes("analyst_note")) return value ? "[NOTE REDACTED]" : value;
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

  return visit(payload);
}

export function isPrivacyMode(search = "") {
  return new URLSearchParams(search).get("privacy") === "1";
}
