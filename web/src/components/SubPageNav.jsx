// @ts-check
// Phone-width sub-page picker. CSS shows it only at ≤ 820 px, where the menu becomes the top icon bar.
import { useEffect, useRef } from "react";
import { buildRoutePath, getSection } from "../routes.js";

/** @param {{ section: string, subPage: string | null, onNavigate: (target: string) => void }} props */
export function SubPageNav({ section, subPage, onNavigate }) {
  const navRef = useRef(/** @type {HTMLElement | null} */ (null));
  const entry = getSection(section);

  useEffect(() => {
    // Keep the current page visible in the horizontally scrolling row.
    const nav = navRef.current;
    const current = nav?.querySelector('[aria-current="page"]');
    if (!nav || !(current instanceof HTMLElement) || nav.scrollWidth <= nav.clientWidth) return;
    nav.scrollLeft = Math.max(0, current.offsetLeft - (nav.clientWidth - current.offsetWidth) / 2);
  }, [section, subPage]);

  if (!entry?.subPages.length) return null;
  const search = window.location.search;
  return (
    <nav className="subpage-nav" aria-label={`${entry.label} pages`} ref={navRef}>
      {entry.subPages.map((page) => {
        const current = page.id === subPage;
        return (
          <a
            key={page.id}
            href={buildRoutePath(entry.id, page.id, search)}
            className={current ? "active" : undefined}
            aria-current={current ? "page" : undefined}
            onClick={(event) => {
              // Let modified clicks open the page in a new tab or window.
              if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
              event.preventDefault();
              onNavigate(`${entry.id}/${page.id}`);
            }}
          >
            {page.label}
          </a>
        );
      })}
    </nav>
  );
}
