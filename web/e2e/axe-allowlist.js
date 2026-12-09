/**
 * Known serious contrast failures in the production UI. An exception requires
 * the scanned screen, a specific DOM element and the recorded contrast values.
 *
 * The previous exceptions recorded the pre-fix red, green and muted tokens.
 * Those fingerprints no longer match the workbench, so the list is empty.
 */
const AXE_ALLOWLIST = [];

/**
 * One contrast exception. Tests pass a list of these; production uses AXE_ALLOWLIST.
 * @param {{
 *   screens: string[],
 *   selector: string,
 *   texts?: string[],
 *   fgColor: string,
 *   bgColor: string,
 *   contrastRatio: number,
 *   fontSize: string,
 *   fontWeight: string,
 *   reason: string,
 * }} entry
 */
export function contrastException(entry) {
  return {
    screens: entry.screens,
    selector: entry.selector,
    texts: entry.texts,
    fgColor: entry.fgColor,
    bgColor: entry.bgColor,
    contrastRatio: entry.contrastRatio,
    fontSize: entry.fontSize,
    fontWeight: entry.fontWeight,
    reason: entry.reason,
  };
}

export async function allowlistedContrastNode(violation, node, screen, page, exceptions = AXE_ALLOWLIST) {
  if (violation.id !== "color-contrast" || violation.impact !== "serious") return false;
  const [target] = node.target;
  if (node.target.length !== 1 || typeof target !== "string") return false;

  const fingerprint = contrastFingerprint(node);
  const scopes = exceptions
    .filter((entry) => entry.screens.includes(screen)
      && Object.entries(fingerprint).every(([key, value]) => entry[key] === value))
    .map(({ selector, texts }) => ({ selector, texts }));
  if (!scopes.length) return false;

  // Axe can report compact targets such as ".primary". Resolve the actual
  // element and require it to be the known element in its component.
  return page.evaluate(({ target, scopes }) => {
    const matches = document.querySelectorAll(target);
    if (matches.length !== 1) return false;
    const [element] = matches;
    return scopes.some(({ selector, texts }) => element.matches(selector)
      && (!texts || texts.includes(element.textContent.trim())));
  }, { target, scopes });
}

export function contrastFingerprint(node) {
  const checks = [...(node.any || []), ...(node.all || []), ...(node.none || [])];
  const data = checks.map((check) => check.data || {}).find((item) => item.fgColor || item.contrastRatio) || {};
  const ratio = Number(data.contrastRatio);
  return {
    fgColor: data.fgColor || "",
    bgColor: data.bgColor || "",
    contrastRatio: Number.isFinite(ratio) ? Math.round(ratio * 100) / 100 : null,
    fontSize: data.fontSize || "",
    fontWeight: data.fontWeight || "",
  };
}
