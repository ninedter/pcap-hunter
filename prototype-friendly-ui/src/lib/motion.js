// @ts-check

/**
 * Check whether the user prefers reduced motion.
 *
 * @param {(query: string) => { matches?: boolean }} [matchMedia]
 * @returns {boolean}
 */
export function prefersReducedMotion(matchMedia = typeof window !== "undefined" ? window.matchMedia?.bind(window) : undefined) {
  if (typeof matchMedia !== "function") return false;
  try {
    return Boolean(matchMedia("(prefers-reduced-motion: reduce)")?.matches);
  } catch {
    return false;
  }
}

/**
 * Choose an accessible scroll behavior for programmatic scrolls.
 *
 * @param {(query: string) => { matches?: boolean }} [matchMedia]
 * @returns {"auto" | "smooth"}
 */
export function getScrollBehavior(matchMedia) {
  return prefersReducedMotion(matchMedia) ? "auto" : "smooth";
}
