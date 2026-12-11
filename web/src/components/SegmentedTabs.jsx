// @ts-check
import { useId, useRef } from "react";
import { getNextTabIndex } from "../lib/tabs.js";

/**
 * Build the DOM id for a tab button in a tablist.
 *
 * @param {string} prefix
 * @param {string} id
 */
export function getTabId(prefix, id) {
  return `${prefix}-tab-${id}`;
}

/**
 * Build the DOM id for a controlled tabpanel in a tablist.
 *
 * @param {string} prefix
 * @param {string} id
 */
export function getTabPanelId(prefix, id) {
  return `${prefix}-panel-${id}`;
}

/**
 * Keyboard-operable tablist with roving tabindex, Arrow/Home/End navigation,
 * stable unique IDs, aria-selected, and aria-controls linkage.
 */
export function SegmentedTabs({ items, active, onChange, label = "View", idPrefix = undefined }) {
  const generatedId = useId();
  const resolvedPrefix = idPrefix || generatedId;
  const tabRefs = useRef(/** @type {Array<HTMLButtonElement | null>} */ ([]));
  const activeIndex = items.findIndex((item) => item.id === active);

  const handleKeyDown = (event, index) => {
    const nextIndex = getNextTabIndex(index, event.key, items.length, "horizontal");
    if (nextIndex === null) return;
    event.preventDefault();
    const nextItem = items[nextIndex];
    if (!nextItem) return;
    onChange(nextItem.id);
    tabRefs.current[nextIndex]?.focus();
  };

  return (
    <div className="segmented-tabs" role="tablist" aria-label={label}>
      {items.map(({ id, label: itemLabel, icon: Icon }, index) => {
        const isSelected = active === id;
        const isFocusable = isSelected || (activeIndex === -1 && index === 0);
        return (
          <button
            key={id}
            ref={(element) => { tabRefs.current[index] = element; }}
            id={getTabId(resolvedPrefix, id)}
            type="button"
            role="tab"
            aria-selected={isSelected}
            aria-controls={getTabPanelId(resolvedPrefix, id)}
            tabIndex={isFocusable ? 0 : -1}
            className={isSelected ? "active" : ""}
            onClick={() => onChange(id)}
            onKeyDown={(event) => handleKeyDown(event, index)}
          >
            {Icon && <Icon size={18} aria-hidden="true" />}
            {itemLabel}
          </button>
        );
      })}
    </div>
  );
}

/**
 * Controlled tabpanel programmatically associated with its active SegmentedTabs tab.
 */
export function TabPanel({ idPrefix, id, className = undefined, children }) {
  return (
    <div
      role="tabpanel"
      id={getTabPanelId(idPrefix, id)}
      aria-labelledby={getTabId(idPrefix, id)}
      className={className}
    >
      {children}
    </div>
  );
}
