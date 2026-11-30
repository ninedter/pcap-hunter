// @ts-check
import { useRef } from "react";
import { getNextTabIndex } from "../lib/tabs.js";

/**
 * Keyboard-operable tablist with roving tabindex, Arrow/Home/End navigation,
 * and aria-selected state.
 */
export function SegmentedTabs({ items, active, onChange, label = "View", idPrefix = undefined }) {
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
            id={idPrefix ? `${idPrefix}-tab-${id}` : undefined}
            type="button"
            role="tab"
            aria-selected={isSelected}
            aria-controls={idPrefix ? `${idPrefix}-panel-${id}` : undefined}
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
