// @ts-check
import { memo, useEffect, useRef } from "react";
import { Minus, Plus } from "@phosphor-icons/react";
// A namespace import: @xyflow/react also exports a `Handle` type alias, which checkJs rejects as a named value import.
import * as Flow from "@xyflow/react";
import { NODE_HEIGHT, NODE_WIDTH } from "./layout.js";
import { LEVEL_LABELS } from "./model.js";
import { COMPACT_BAND } from "./viewport.js";

export const LABEL_LIMIT = 28;

/** @param {string} text */
export function truncateLabel(text) {
  return text.length > LABEL_LIMIT ? text.slice(0, LABEL_LIMIT - 1) + "…" : text;
}

/** @param {number} count */
export function socketPairs(count) {
  return `${count} socket pair${count === 1 ? "" : "s"}`;
}

/**
 * One drill-down node. The body selects; the toggle expands. Handles stay hidden: links are not editable.
 * @param {{
 *   id: string,
 *   data: {
 *     node: import("./model.js").VisibleNode,
 *     color: string,
 *     selected: boolean,
 *     linked: boolean,
 *     holds?: boolean,
 *     center: import("@xyflow/react").Position,
 *     outer: import("@xyflow/react").Position,
 *     onSelect: (id: string) => void,
 *     onToggle: (id: string) => void,
 *   },
 *   positionAbsoluteX: number,
 *   positionAbsoluteY: number,
 * }} props
 */
function MapNodeView({ id, data, positionAbsoluteX, positionAbsoluteY }) {
  const { node, color, selected, linked, holds, center, outer, onSelect, onToggle } = data;
  const machine = node.level === "machine";
  const updateNodeInternals = Flow.useUpdateNodeInternals();
  const flow = Flow.useReactFlow();
  // React Flow measures handles on mount; re-measure only when a radial drag moves them to another side.
  const measuredSide = useRef(center);
  useEffect(() => {
    if (measuredSide.current === center) return;
    measuredSide.current = center;
    updateNodeInternals(id);
  }, [id, center, updateNodeInternals]);

  /** Keep a keyboard-focused node inside the canvas. */
  function reveal(/** @type {import("react").FocusEvent<HTMLButtonElement>} */ event) {
    const target = event.currentTarget;
    let keyboard = true;
    try {
      keyboard = target.matches(":focus-visible");
    } catch {
      // Older engines without :focus-visible still pan.
    }
    if (!keyboard) return;
    const frame = target.closest(".react-flow");
    if (!frame?.clientWidth || !frame.clientHeight) return;
    // At phone width nodes are clipped out of the canvas's top and bottom bands (processGraph.css).
    const band = frame.closest(".is-compact") ? COMPACT_BAND : 0;
    // Native focus can temporarily scroll the frame. The flow transform still describes the settled viewport.
    const { x, y, zoom } = flow.getViewport();
    const left = positionAbsoluteX * zoom + x;
    const top = positionAbsoluteY * zoom + y;
    const right = left + NODE_WIDTH * zoom;
    const bottom = top + NODE_HEIGHT * zoom;
    if (left >= 0 && top >= band && right <= frame.clientWidth && bottom <= frame.clientHeight - band) return;
    flow.setCenter(positionAbsoluteX + NODE_WIDTH / 2, positionAbsoluteY + NODE_HEIGHT / 2, {
      zoom,
      duration: 200,
    });
  }

  const classes = ["map-node"];
  if (machine) classes.push("map-node--machine");
  if (selected) classes.push("is-selected");
  else if (linked) classes.push("is-linked");
  // The selection sits inside this node's collapsed branch.
  if (holds) classes.push("holds-selection");
  return (
    <div className={classes.join(" ")} style={machine ? { background: color, borderColor: color } : { borderLeftColor: color }}>
      <Flow.Handle type="target" id="outer" position={outer} isConnectable={false} className="map-node-handle" />
      <Flow.Handle type="source" id="center-source" position={center} isConnectable={false} className="map-node-handle" />
      <Flow.Handle type="target" id="center-target" position={center} isConnectable={false} className="map-node-handle" />
      <button
        type="button"
        className="map-node-body"
        aria-pressed={selected}
        title={holds ? `${node.label} · contains the map selection` : node.label}
        onClick={() => onSelect(node.id)}
        onFocus={reveal}
      >
        <span className="map-node-label">{truncateLabel(node.label)}</span>
        <span className="map-node-meta">
          <span className="map-node-tag">{LEVEL_LABELS[node.level] ?? node.level}</span>
          <span className="map-node-count" title={socketPairs(node.sockets)}>
            {socketPairs(node.sockets)}
          </span>
        </span>
      </button>
      {node.expandable && (
        <button
          type="button"
          className="map-node-toggle nodrag"
          aria-label={`${node.expanded ? "Collapse" : "Expand"} ${node.label}`}
          aria-expanded={node.expanded}
          title={node.expanded ? "Collapse" : "Expand"}
          onClick={(event) => {
            event.stopPropagation();
            onToggle(node.id);
          }}
          onFocus={reveal}
        >
          {node.expanded ? <Minus size={13} weight="bold" aria-hidden /> : <Plus size={13} weight="bold" aria-hidden />}
        </button>
      )}
    </div>
  );
}

export const MapNode = memo(MapNodeView);
