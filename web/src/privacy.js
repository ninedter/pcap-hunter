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

const COORDINATES_PLACEHOLDER = "[COORDINATES]";

// One latitude or longitude: a signed decimal with at least two decimal places, optionally with a
// degree sign and a hemisphere letter on either side ("48.8566", "-33.87", "48.85° N", "N48.85").
// The value must end the number: not "12.34%", "12.34MB", "12.34s" or the "1.10" of "1.10.2".
const COORDINATE_VALUE = String.raw`(?:[NSEW]\s?)?([-+]?\d{1,3}\.\d{2,})(?:\s?°)?(?:\s?[NSEW](?![A-Za-z]))?(?![\w%°]|\.\d)`;
// Two values separated by a comma, a slash or spaces. The first may not continue a word, a number,
// a dotted value or a clock time ("v1.25", "6.0.10", "1733812345.12", "02:00:00.12").
const COORDINATE_PAIR = new RegExp(String.raw`(?<![\w.+\-°]|\d:)${COORDINATE_VALUE}(?:\s*[,/]\s*|\s+)${COORDINATE_VALUE}`, "g");
// A value named as a latitude or longitude, as in `"lat": 25.05` or "longitude 121.53".
const LABELED_COORDINATE = /\b(lat|latitude|lon|lng|longitude)(["']?\s*[:=]?\s*)[-+]?\d{1,3}(?:\.\d+)?(?!\d|\.\d)/gi;
const THOUSANDS_PREFIX = /(?:^|[^\d.])\d{1,3}(?:,\d{3})*,$/;
const VERSION_PREFIX = /\b(?:v|ver\.?|versions?|releases?|builds?)\s*[:#]?\s*$/i;
// A unit after the pair makes it a measurement: "45.67 89.01 ms", "1.25, 2.50 KB", "12.50, 30.25 %".
const UNIT_SUFFIX = /^\s?(?:%|(?:[KMGT]i?B|bytes?|B|[KMG]?bps|ms|µs|us|ns|s|secs?|seconds?|mins?|minutes?|hours?|days?|pkts?|packets?|frames?)\b)/i;

function isCoordinatePair(match, text) {
  const [first, second] = [Math.abs(Number(match[1])), Math.abs(Number(match[2]))];
  // A latitude (up to 90) and a longitude (up to 180), in either order.
  if (first > 180 || second > 180 || Math.min(first, second) > 90) return false;
  const before = text.slice(Math.max(0, match.index - 32), match.index);
  // "1,234.56, 2,345.67" is a pair of grouped byte counts, not coordinates.
  if (/^[+-]?\d{3}\./.test(match[0]) && THOUSANDS_PREFIX.test(before)) return false;
  if (UNIT_SUFFIX.test(text.slice(match.index + match[0].length, match.index + match[0].length + 16))) return false;
  return !VERSION_PREFIX.test(before);
}

/** Replace latitude/longitude pairs and labelled latitude or longitude values in free text. */
function maskCoordinates(text) {
  let result = "";
  let copied = 0;
  COORDINATE_PAIR.lastIndex = 0;
  for (let match = COORDINATE_PAIR.exec(text); match; match = COORDINATE_PAIR.exec(text)) {
    if (!isCoordinatePair(match, text)) {
      // Retry one character on, so a real pair that starts inside a rejected match is still found.
      COORDINATE_PAIR.lastIndex = match.index + 1;
      continue;
    }
    result += text.slice(copied, match.index) + COORDINATES_PLACEHOLDER;
    copied = COORDINATE_PAIR.lastIndex;
  }
  result += text.slice(copied);
  return result.replace(LABELED_COORDINATE, (_, label, separator) => `${label}${separator}${COORDINATES_PLACEHOLDER}`);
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

export function sanitizeWorkbenchPayload(payload) {
  const tokenFor = sharedTokenFor;

  const redactString = (value) => {
    let redacted = value.replace(PATTERNS.url, (match) => tokenFor("URL", match));
    // Report narratives and claims can quote positions that the structured fields hide.
    redacted = maskCoordinates(redacted);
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

    if (key === "processes" && Array.isArray(value)) return [];
    if (Array.isArray(value)) {
      // GeoJSON-style [lon, lat] pairs would otherwise plot markers at true positions.
      if (key === "coordinates") return value.map((item) => (typeof item === "number" ? 0 : visit(item, [...path, "coordinates"])));
      return value.map((item, index) => visit(item, [...path, String(index)]));
    }
    if (value && typeof value === "object") {
      return Object.fromEntries(Object.entries(value).map(([childKey, childValue]) => [childKey, visit(childValue, [...path, childKey])]));
    }

    if (typeof value === "string") {
      const inCases = path.includes("cases");
      if (isSecretKey(key) && value) return "[SECRET REDACTED]";
      if (/^(?:active_)?(?:case|analysis|job|run)_id$/.test(key) || (inCases && key === "id")) return tokenFor("ID", value);
      if (path.includes("notes") && key === "content") return "[NOTE REDACTED]";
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
