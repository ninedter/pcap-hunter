function isIpv6Literal(candidate) {
  const groups = candidate.split(":");
  const validGroup = (group) => /^[0-9a-f]{1,4}$/i.test(group);
  if (candidate.includes("::")) {
    return candidate.indexOf("::") === candidate.lastIndexOf("::")
      && groups.filter(Boolean).length < 8
      && groups.filter(Boolean).every(validGroup);
  }
  return groups.length === 8 && groups.every(validGroup);
}

/** Make capture-derived report indicators inert at the rendering boundary. */
export function defangReportText(value) {
  return String(value || "")
    .replace(/^\s*\[([^\]]+)\]:\s*(\S+).*$/gm, "$1: $2")
    .replace(/(?<!!)\[([^\]]+)\]\(([^)\r\n]*)\)/gi, (_, label, target) => /^(?:https?:\/\/|www\.)/i.test(target) ? `${label} (${target})` : label)
    .replace(/<\/?a\b[^>]*>/gi, "")
    .replace(/\bhttps:\/\//gi, "hxxps://")
    .replace(/\bhttp:\/\//gi, "hxxp://")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (match) => match.replaceAll(".", "[.]"))
    .replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,63}\b/gi, (match) => match.replaceAll(".", "[.]"))
    .replace(/(?<![a-z0-9:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}(?![a-z0-9:])/gi,
      (match) => isIpv6Literal(match) ? match.replaceAll(":", "[:]") : match);
}
