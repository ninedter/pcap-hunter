// @ts-check
import { useId, useState } from "react";
import { CaretLeft, CaretRight, DotsSixVertical } from "@phosphor-icons/react";
import { LEVEL_LABELS } from "./model.js";

/**
 * Move one level to a new index, keeping the rest in order.
 * @param {string[]} order
 * @param {string} level
 * @param {number} to
 * @returns {string[]}
 */
export function moveLevel(order, level, to) {
  const from = order.indexOf(level);
  if (from < 0 || to < 0 || to >= order.length || from === to) return order;
  const next = order.filter((item) => item !== level);
  next.splice(to, 0, level);
  return next;
}

/**
 * Drill-down order toolbar: Machine stays first; every other level can move or hide.
 * @param {{
 *   order: string[],
 *   hidden: string[],
 *   onChange: (change: { order: string[], hidden: string[] }) => void,
 * }} props
 */
export function LevelOrderControl({ order, hidden, onChange }) {
  const headingId = useId();
  const [dragging, setDragging] = useState(/** @type {string | null} */ (null));
  const [over, setOver] = useState(/** @type {string | null} */ (null));

  /** @param {string} level @param {number} to */
  function move(level, to) {
    const next = moveLevel(order, level, to);
    if (next !== order) onChange({ order: next, hidden });
  }

  /** @param {string} level */
  function toggle(level) {
    onChange({
      order,
      hidden: hidden.includes(level) ? hidden.filter((item) => item !== level) : [...hidden, level],
    });
  }

  function endDrag() {
    setDragging(null);
    setOver(null);
  }

  return (
    <div className="level-order" role="group" aria-labelledby={headingId}>
      <h4 id={headingId}>Drill-down order</h4>
      <ol>
        <li className="level-chip level-chip--fixed" title="Machines are always the top level">
          Machine
        </li>
        {order.map((level, index) => {
          const name = LEVEL_LABELS[level] ?? level;
          const shown = !hidden.includes(level);
          const classes = ["level-chip"];
          if (!shown) classes.push("is-hidden");
          if (dragging === level) classes.push("is-dragging");
          if (over === level && dragging && dragging !== level) classes.push("is-drop-target");
          return (
            <li
              key={level}
              className={classes.join(" ")}
              draggable
              title={`Drag to reorder ${name}`}
              onDragStart={(event) => {
                event.dataTransfer.effectAllowed = "move";
                event.dataTransfer.setData("text/plain", level);
                setDragging(level);
              }}
              onDragOver={(event) => {
                if (!dragging) return;
                event.preventDefault();
                event.dataTransfer.dropEffect = "move";
                if (over !== level) setOver(level);
              }}
              onDragLeave={(event) => {
                if (event.relatedTarget instanceof Node && event.currentTarget.contains(event.relatedTarget)) return;
                setOver((current) => (current === level ? null : current));
              }}
              onDrop={(event) => {
                event.preventDefault();
                const from = dragging || event.dataTransfer.getData("text/plain");
                if (order.includes(from)) move(from, index);
                endDrag();
              }}
              onDragEnd={endDrag}
            >
              <DotsSixVertical className="level-chip-grip" size={14} weight="bold" aria-hidden />
              <label>
                <input
                  type="checkbox"
                  checked={shown}
                  aria-label={`Show ${name} level`}
                  onChange={() => toggle(level)}
                />
                <span className="level-chip-name">{name}</span>
              </label>
              <button
                type="button"
                className="level-chip-move"
                aria-label={`Move ${name} earlier`}
                title={`Move ${name} earlier`}
                disabled={index === 0}
                onClick={() => move(level, index - 1)}
              >
                <CaretLeft size={13} weight="bold" aria-hidden />
              </button>
              <button
                type="button"
                className="level-chip-move"
                aria-label={`Move ${name} later`}
                title={`Move ${name} later`}
                disabled={index === order.length - 1}
                onClick={() => move(level, index + 1)}
              >
                <CaretRight size={13} weight="bold" aria-hidden />
              </button>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
