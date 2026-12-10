// @ts-check
import { useCallback, useSyncExternalStore } from "react";

/** @param {string} query */
function mediaQueryList(query) {
  return typeof window !== "undefined" && typeof window.matchMedia === "function" ? window.matchMedia(query) : null;
}

/**
 * Whether a CSS media query matches now. Re-renders when it starts or stops matching; false where matchMedia is missing.
 *
 * @param {string} query
 */
export function useMediaQuery(query) {
  const subscribe = useCallback((/** @type {() => void} */ onChange) => {
    const media = mediaQueryList(query);
    if (!media) return () => {};
    if (typeof media.addEventListener === "function") {
      media.addEventListener("change", onChange);
      return () => media.removeEventListener("change", onChange);
    }
    media.addListener?.(onChange);
    return () => media.removeListener?.(onChange);
  }, [query]);
  return useSyncExternalStore(subscribe, () => Boolean(mediaQueryList(query)?.matches), () => false);
}
