// @ts-check
/**
 * Phone-width view of the process connection map. Pure data: no React, no DOM.
 * Fitting a whole two-machine map into a phone-width canvas shrinks its labels to a few pixels, so a phone
 * fits the width only down to a readable zoom, starts at the first machine and lets the analyst pan.
 */
import { NODE_HEIGHT, NODE_WIDTH } from "./layout.js";

/** The app's phone breakpoint (styles.css uses the same max-width). */
export const COMPACT_QUERY = "(max-width: 560px)";
/** Node labels are 13 px (processGraph.css); at this zoom they render at 11 px. */
export const COMPACT_ZOOM = 0.85;
/** Pixels kept clear around the graph inside the canvas. */
export const COMPACT_PADDING = 20;
/** Room for the zoom controls and attribution; processGraph.css keeps the same floor for a manual resize. */
export const COMPACT_MIN_HEIGHT = 160;
/** The desktop canvas height; a taller graph pans. */
export const COMPACT_MAX_HEIGHT = 560;

/** @typedef {{ x: number, y: number, width: number, height: number }} Rect */
/** @typedef {{ x: number, y: number, zoom: number }} Viewport */

/** @param {number} value @param {number} low @param {number} high */
const clamp = (value, low, high) => Math.min(high, Math.max(low, value));

/**
 * The box around every node, from their top-left positions.
 * @param {Iterable<{ x: number, y: number }>} positions
 * @returns {Rect}
 */
export function nodeBounds(positions) {
  let left = Infinity,
    top = Infinity,
    right = -Infinity,
    bottom = -Infinity;
  for (const { x, y } of positions) {
    left = Math.min(left, x);
    top = Math.min(top, y);
    right = Math.max(right, x + NODE_WIDTH);
    bottom = Math.max(bottom, y + NODE_HEIGHT);
  }
  if (left === Infinity) return { x: 0, y: 0, width: 0, height: 0 };
  return { x: left, y: top, width: right - left, height: bottom - top };
}

/**
 * The canvas height and viewport for a phone-width canvas. The zoom fits the width but stays between
 * COMPACT_ZOOM and natural size. A graph wider than the canvas starts at its left edge, where the first
 * machine sits; a narrower one is centred. The canvas is as tall as the graph plus padding, within the
 * limits above, and the graph is centred in it, so a taller graph shows its middle, where the roots are.
 * @param {Rect} bounds graph bounds in flow units
 * @param {number} width canvas width in pixels, 0 while unmeasured
 * @returns {{ height: number, viewport: Viewport }}
 */
export function compactView(bounds, width) {
  const inner = width - 2 * COMPACT_PADDING;
  const zoom = inner > 0 && bounds.width > 0 ? clamp(inner / bounds.width, COMPACT_ZOOM, 1) : COMPACT_ZOOM;
  const graphWidth = bounds.width * zoom;
  const graphHeight = bounds.height * zoom;
  const height = clamp(Math.ceil(graphHeight + 2 * COMPACT_PADDING), COMPACT_MIN_HEIGHT, COMPACT_MAX_HEIGHT);
  const x = graphWidth <= inner ? (width - graphWidth) / 2 : COMPACT_PADDING;
  const y = (height - graphHeight) / 2;
  return { height, viewport: { x: x - bounds.x * zoom, y: y - bounds.y * zoom, zoom } };
}
