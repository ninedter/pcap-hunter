// @ts-check
/**
 * Phone-width view of the process connection map. Pure data: no React, no DOM.
 * Fitting a whole two-machine map into a phone-width canvas shrinks its text to a few pixels, so a phone
 * shows the map at a readable zoom, anchored on the first machine, and lets the analyst pan.
 */
import { NODE_HEIGHT, NODE_WIDTH } from "./layout.js";

/** The app's phone breakpoint (styles.css uses the same max-width). */
export const COMPACT_QUERY = "(max-width: 560px)";
/**
 * The phone zoom. The smallest text that must be read is the 10.5 px socket-pair count (processGraph.css
 * .map-node-meta); at this zoom it renders at 11 px and the 13 px names at 13.65 px. A larger count font
 * would not fit beside the level tag in a 184 px node, so the map zooms instead.
 */
export const COMPACT_ZOOM = 1.05;
/** Pixels kept clear around the graph, and around a node brought into view, inside the canvas. */
export const COMPACT_PADDING = 20;
/** Room for the zoom controls and attribution; processGraph.css keeps the same floor for a manual resize. */
export const COMPACT_MIN_HEIGHT = 160;
/** The desktop canvas height; a taller graph pans. */
export const COMPACT_MAX_HEIGHT = 560;

/** @typedef {{ x: number, y: number, width: number, height: number }} Rect */
/** @typedef {{ x: number, y: number }} Point */
/** @typedef {{ x: number, y: number, zoom: number }} Viewport */

/** @param {number} value @param {number} low @param {number} high */
const clamp = (value, low, high) => Math.min(high, Math.max(low, value));

/**
 * The box around every node, from their top-left positions.
 * @param {Iterable<Point>} positions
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
 * The phone canvas height: the graph's height at the phone zoom plus padding, within the limits above.
 * @param {Rect} bounds graph bounds in flow units
 */
export function compactHeight(bounds) {
  return clamp(Math.ceil(bounds.height * COMPACT_ZOOM + 2 * COMPACT_PADDING), COMPACT_MIN_HEIGHT, COMPACT_MAX_HEIGHT);
}

/**
 * Where a span of `size` pixels starts on an axis `room` pixels long, so that it shows whole: `start` when it
 * already does, else just inside the padding, or centred when it and its padding do not fit.
 * @param {number} start @param {number} size @param {number} room
 */
function within(start, size, room) {
  if (size > room - 2 * COMPACT_PADDING) return (room - size) / 2;
  return clamp(start, COMPACT_PADDING, room - COMPACT_PADDING - size);
}

/**
 * Move a viewport just far enough that a node's whole box shows inside the canvas padding.
 * @param {Viewport} viewport
 * @param {Point} at the node's top-left, in flow units
 * @param {number} width canvas width in pixels
 * @param {number} height canvas height in pixels
 * @returns {Viewport}
 */
export function reveal(viewport, at, width, height) {
  const { zoom } = viewport;
  const left = viewport.x + at.x * zoom;
  const top = viewport.y + at.y * zoom;
  // The shift is exactly 0 when the node already shows, so an unchanged viewport compares equal.
  return {
    x: viewport.x + (within(left, NODE_WIDTH * zoom, width) - left),
    y: viewport.y + (within(top, NODE_HEIGHT * zoom, height) - top),
    zoom,
  };
}

/**
 * The phone viewport for a canvas of the given size. On each axis a graph that fits is centred. One that does
 * not is anchored on a machine root: across, the root starts at the left padding, where the first machine's
 * tree grows from; down, the root sits in the middle, where its tree centres. The root always shows whole.
 * @param {Rect} bounds graph bounds in flow units
 * @param {Point | undefined} anchor the anchoring root's top-left, in flow units
 * @param {number} width canvas width in pixels
 * @param {number} height canvas height in pixels: the measured one, which a manual resize changes
 * @returns {Viewport}
 */
export function compactViewport(bounds, anchor, width, height) {
  const zoom = COMPACT_ZOOM;
  const graphWidth = bounds.width * zoom;
  const graphHeight = bounds.height * zoom;
  const x =
    graphWidth <= width - 2 * COMPACT_PADDING
      ? (width - graphWidth) / 2 - bounds.x * zoom
      : COMPACT_PADDING - (anchor ?? bounds).x * zoom;
  let y = (height - graphHeight) / 2 - bounds.y * zoom;
  if (anchor && graphHeight > height - 2 * COMPACT_PADDING) y = height / 2 - (anchor.y + NODE_HEIGHT / 2) * zoom;
  const viewport = { x, y, zoom };
  return anchor ? reveal(viewport, anchor, width, height) : viewport;
}

/**
 * Keep a node in place on screen while the map relays out around it (it may move in flow units) and the canvas
 * changes height (it grows or shrinks at the bottom; the graph is centred, so the node keeps its distance from
 * the canvas middle). If that place falls outside the canvas, the node moves just far enough to show whole.
 * @param {Viewport} viewport the viewport before the change
 * @param {Point} before the node's top-left before, in flow units
 * @param {Point} after the node's top-left after, in flow units
 * @param {number} width canvas width in pixels
 * @param {number} heightBefore canvas height before, in pixels
 * @param {number} heightAfter canvas height after, in pixels
 * @returns {Viewport}
 */
export function follow(viewport, before, after, width, heightBefore, heightAfter) {
  const { zoom } = viewport;
  const moved = {
    x: viewport.x + (before.x - after.x) * zoom,
    y: viewport.y + (before.y - after.y) * zoom + (heightAfter - heightBefore) / 2,
    zoom,
  };
  return reveal(moved, after, width, heightAfter);
}
