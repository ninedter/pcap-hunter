// @ts-check
import { useCallback, useLayoutEffect, useRef, useState } from "react";

/**
 * Track whether an element's content is wider than its box, so a scrollable
 * region is keyboard-reachable only while it actually scrolls.
 *
 * @param {unknown} content Re-measure when this changes.
 * @param {boolean} [enabled]
 */
export function useHorizontalOverflow(content, enabled = true) {
  const ref = useRef(/** @type {HTMLElement | null} */ (null));
  const [overflows, setOverflows] = useState(false);

  const measure = useCallback(() => {
    const element = ref.current;
    if (element) setOverflows(element.scrollWidth > element.clientWidth);
  }, []);

  useLayoutEffect(() => {
    if (enabled) measure();
  }, [content, enabled, measure]);

  useLayoutEffect(() => {
    if (!enabled || !ref.current) return;
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", measure);
      return () => window.removeEventListener("resize", measure);
    }
    const observer = new ResizeObserver(measure);
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, [enabled, measure]);

  return { ref, overflows: enabled && overflows };
}

export function ScrollableDataTable({ label, className = "", hasRowButtons = false, children }) {
  const { ref, overflows: focusable } = useHorizontalOverflow(children, !hasRowButtons);
  return (
    <div
      ref={/** @type {import("react").RefObject<HTMLDivElement>} */ (ref)}
      className={`data-table ${className}`.trim()}
      role={focusable ? "region" : undefined}
      aria-label={focusable ? label : undefined}
      tabIndex={focusable ? 0 : undefined}
    >
      {children}
    </div>
  );
}

/** Preformatted text that becomes a labelled, focusable region while it scrolls sideways. */
export function ScrollablePre({ label, children }) {
  const { ref, overflows: focusable } = useHorizontalOverflow(children);
  return (
    <pre
      ref={/** @type {import("react").RefObject<HTMLPreElement>} */ (ref)}
      role={focusable ? "region" : undefined}
      aria-label={focusable ? label : undefined}
      tabIndex={focusable ? 0 : undefined}
    >
      {children}
    </pre>
  );
}
