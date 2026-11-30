// @ts-check

/**
 * Compute the next focused/selected tab index for a keyboard-operable tablist
 * following the WAI-ARIA Tabs pattern (roving tabindex + Arrow/Home/End keys).
 *
 * @param {number} currentIndex
 * @param {string} key
 * @param {number} count
 * @param {"horizontal" | "vertical"} [orientation]
 * @returns {number | null} Next index to activate, or null if the key is unhandled.
 */
export function getNextTabIndex(currentIndex, key, count, orientation = "horizontal") {
  if (!Number.isInteger(count) || count <= 0) return null;
  const safeIndex = currentIndex >= 0 && currentIndex < count ? currentIndex : 0;
  const nextKey = orientation === "vertical" ? "ArrowDown" : "ArrowRight";
  const prevKey = orientation === "vertical" ? "ArrowUp" : "ArrowLeft";
  if (key === nextKey) return (safeIndex + 1) % count;
  if (key === prevKey) return (safeIndex - 1 + count) % count;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return null;
}
