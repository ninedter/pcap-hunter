// @ts-check
import { useCallback, useLayoutEffect, useRef, useState } from "react";

export function ScrollableDataTable({ label, className = "", hasRowButtons = false, children }) {
  const ref = useRef(/** @type {HTMLDivElement | null} */ (null));
  const [overflows, setOverflows] = useState(false);

  const measure = useCallback(() => {
    const table = ref.current;
    if (table) setOverflows(table.scrollWidth > table.clientWidth);
  }, []);

  useLayoutEffect(() => {
    if (!hasRowButtons) measure();
  }, [children, hasRowButtons, measure]);

  useLayoutEffect(() => {
    if (hasRowButtons || !ref.current) return;
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", measure);
      return () => window.removeEventListener("resize", measure);
    }
    const observer = new ResizeObserver(measure);
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, [hasRowButtons, measure]);

  const focusable = overflows && !hasRowButtons;
  return (
    <div
      ref={ref}
      className={`data-table ${className}`.trim()}
      role={focusable ? "region" : undefined}
      aria-label={focusable ? label : undefined}
      tabIndex={focusable ? 0 : undefined}
    >
      {children}
    </div>
  );
}
