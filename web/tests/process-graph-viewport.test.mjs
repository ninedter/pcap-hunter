import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  LEVELS,
  buildHierarchy,
  capturePairLinks,
  defaultExpanded,
  visibleGraph,
} from "../src/features/dashboard/processGraph/model.js";
import { NODE_HEIGHT, NODE_WIDTH, layoutGraph, mergePositions } from "../src/features/dashboard/processGraph/layout.js";
import {
  COMPACT_BAND,
  COMPACT_MAX_HEIGHT,
  COMPACT_MIN_HEIGHT,
  COMPACT_PADDING,
  COMPACT_ZOOM,
  compactHeight,
  compactViewport,
  follow,
  machineViewport,
  nodeBounds,
  reveal,
} from "../src/features/dashboard/processGraph/viewport.js";

// On a phone, map text must render at 11 px or more.
const READABLE_PX = 11;
// A 390 px phone leaves the map canvas about 290 px wide.
const PHONE_CANVAS = 290;

const css = readFileSync(new URL("../src/features/dashboard/processGraph/processGraph.css", import.meta.url), "utf8");
/** The font size a rule sets, in px. */
function fontSize(selector) {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rule = new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`).exec(css);
  assert.ok(rule, `${selector} is in processGraph.css`);
  const size = /font-size:\s*([\d.]+)px/.exec(rule[1]);
  assert.ok(size, `${selector} sets a px font size`);
  return Number(size[1]);
}

const machines = [
  { id: "client", name: "client.pcapng" },
  { id: "server", name: "server.pcapng" },
];
const owner = (pid, name) => ({ pid, name, start_time: "2026-12-09T00:00:01.500Z", section: 1, interface: 0 });
const row = (i) => ({
  transport: "TCP",
  endpoints: [
    { ip: "10.0.0.1", port: 40000 + i },
    { ip: "10.0.0.2", port: 443 + i },
  ],
  left_local: 0,
  local_basis: "direction",
  matched: 5,
  paired: 5,
  examples: [
    {
      left: owner(100 + i, `client-${i}`),
      right: owner(500 + i, `server-${i}`),
      left_frame: i + 1,
      right_frame: i + 101,
      left_uncertain: false,
      right_uncertain: false,
    },
  ],
  examples_total: 1,
});

/** A two-capture map with `processes` processes on each side, laid out for an expansion (default: the map's). */
function twoCaptures(processes) {
  const rows = Array.from({ length: processes }, (_, i) => row(i));
  const result = {
    rows,
    left_sha256: "a".repeat(64),
    right_sha256: "b".repeat(64),
    clock_window_seconds: 2,
    total: rows.length,
    paired_total: rows.length,
    matched: rows.length * 5,
    partial: false,
  };
  const address = (e) => `${e.ip}:${e.port}`;
  const links = capturePairLinks(
    result,
    machines,
    (r, ex, side) => ({ name: ex[side].name, pid: ex[side].pid, basis: "Capture" }),
    (r) => JSON.stringify([r.transport, ...r.endpoints.map(address).sort()]),
  );
  const hierarchy = buildHierarchy(machines, links, LEVELS);
  const [first, second] = hierarchy.roots;
  const laidOut = (expanded = defaultExpanded(hierarchy)) => {
    const graph = visibleGraph(hierarchy, links, expanded);
    return { graph, layout: layoutGraph(graph, machines.length) };
  };
  return { first, second, ...laidOut(), laidOut };
}

/** The node's box on screen, in canvas pixels. */
function onScreen(viewport, at) {
  const left = viewport.x + at.x * viewport.zoom;
  const top = viewport.y + at.y * viewport.zoom;
  return { left, top, right: left + NODE_WIDTH * viewport.zoom, bottom: top + NODE_HEIGHT * viewport.zoom };
}
/** True when the node's whole box is inside a canvas of this size. */
function inside(viewport, at, width, height) {
  const box = onScreen(viewport, at);
  return box.left >= 0 && box.top >= 0 && box.right <= width && box.bottom <= height;
}

test("node bounds cover every node box", () => {
  const bounds = nodeBounds([
    { x: 0, y: -52 },
    { x: 960, y: 52 },
  ]);
  assert.deepEqual(bounds, { x: 0, y: -52, width: 960 + NODE_WIDTH, height: 104 + NODE_HEIGHT });
  assert.deepEqual(nodeBounds([]), { x: 0, y: 0, width: 0, height: 0 });
});

test("the phone zoom keeps node names, socket-pair counts and level tags readable", () => {
  for (const selector of [".map-node-label", ".map-node-meta", ".map-node-tag"]) {
    const size = fontSize(selector) * COMPACT_ZOOM;
    assert.ok(size >= READABLE_PX, `${selector} renders at ${size} px`);
  }
});

test("a phone shows the default two-capture map from its first machine, with no empty bands", () => {
  // The walk's capture pair: 14 nodes, six processes per machine.
  const { graph, layout, first } = twoCaptures(6);
  assert.equal(graph.nodes.length, 14);
  const bounds = nodeBounds(layout.values());
  const height = compactHeight(bounds);
  const viewport = compactViewport(bounds, layout.get(first), PHONE_CANVAS, height);

  assert.equal(viewport.zoom, COMPACT_ZOOM);
  // The map is wider than the phone, so it starts at the first machine and pans from there.
  assert.equal(onScreen(viewport, layout.get(first)).left, COMPACT_PADDING);
  // The canvas is as tall as the graph plus the control bands and padding, and the graph sits in the middle.
  const graphHeight = bounds.height * viewport.zoom;
  assert.equal(height, Math.ceil(graphHeight + 2 * (COMPACT_BAND + COMPACT_PADDING)));
  const top = viewport.y + bounds.y * viewport.zoom;
  const bottom = height - (top + graphHeight);
  assert.ok(Math.abs(top - bottom) < 1e-9, `bands ${top} and ${bottom}`);
  assert.ok(top >= COMPACT_BAND + COMPACT_PADDING - 1e-9 && top <= COMPACT_BAND + COMPACT_PADDING + 1);
});

test("a graph that fits the phone width is centred", () => {
  const bounds = nodeBounds([{ x: 0, y: 0 }]);
  const height = compactHeight(bounds);
  assert.equal(height, COMPACT_MIN_HEIGHT);
  const viewport = compactViewport(bounds, { x: 0, y: 0 }, PHONE_CANVAS, height);
  assert.equal(viewport.zoom, COMPACT_ZOOM);
  assert.equal(viewport.x, (PHONE_CANVAS - NODE_WIDTH * COMPACT_ZOOM) / 2);
  assert.equal(viewport.y, (COMPACT_MIN_HEIGHT - NODE_HEIGHT * COMPACT_ZOOM) / 2);
});

test("a tall graph stops at the maximum height and centres on the first machine", () => {
  const { layout, first } = twoCaptures(40);
  const bounds = nodeBounds(layout.values());
  const height = compactHeight(bounds);
  assert.equal(height, COMPACT_MAX_HEIGHT);
  const viewport = compactViewport(bounds, layout.get(first), PHONE_CANVAS, height);
  const root = onScreen(viewport, layout.get(first));
  assert.equal((root.top + root.bottom) / 2, height / 2);
  assert.equal(root.left, COMPACT_PADDING);
});

test("a saved position far from the machines still opens and fits on the first machine", () => {
  // The review's case: one process restored at a valid dragged position up and to the left of everything else.
  const { graph, layout, first } = twoCaptures(6);
  const process = graph.nodes.find((node) => node.machineIndex === 0 && node.depth === 1).id;
  const positions = mergePositions(layout, { [process]: { x: -360, y: -820 } });
  const bounds = nodeBounds(positions.values());
  const height = compactHeight(bounds);
  const viewport = compactViewport(bounds, positions.get(first), PHONE_CANVAS, height);
  assert.ok(inside(viewport, positions.get(first), PHONE_CANVAS, height), JSON.stringify(onScreen(viewport, positions.get(first))));
});

test("fitting a manually resized canvas uses its measured height", () => {
  // The review's case: the analyst drags the phone canvas from 560 down to 162 px and presses Fit view.
  const { layout, first } = twoCaptures(40);
  const bounds = nodeBounds(layout.values());
  assert.equal(compactHeight(bounds), COMPACT_MAX_HEIGHT);
  const viewport = compactViewport(bounds, layout.get(first), PHONE_CANVAS, 162);
  const root = onScreen(viewport, layout.get(first));
  assert.ok(inside(viewport, layout.get(first), PHONE_CANVAS, 162), JSON.stringify(root));
  assert.equal((root.top + root.bottom) / 2, 81);
});

test("a toggled machine keeps its place on screen when the canvas shrinks under it", () => {
  // The review's case: 40 processes per machine, the second machine panned into view, then both collapsed.
  const { layout: tall, first, second, laidOut } = twoCaptures(40);
  const tallHeight = compactHeight(nodeBounds(tall.values()));
  const start = compactViewport(nodeBounds(tall.values()), tall.get(first), PHONE_CANVAS, tallHeight);
  // Pan so the second machine sits where the first did.
  const panned = { ...start, x: start.x - (tall.get(second).x - tall.get(first).x) * start.zoom };
  assert.ok(inside(panned, tall.get(second), PHONE_CANVAS, tallHeight));

  const { layout: collapsed } = laidOut(new Set());
  const shortHeight = compactHeight(nodeBounds(collapsed.values()));
  assert.equal(shortHeight, COMPACT_MIN_HEIGHT);
  const kept = follow(panned, tall.get(second), collapsed.get(second), PHONE_CANVAS, tallHeight, shortHeight);
  assert.equal(kept.zoom, panned.zoom);
  assert.ok(inside(kept, collapsed.get(second), PHONE_CANVAS, shortHeight), JSON.stringify(onScreen(kept, collapsed.get(second))));
  // Its distance from the canvas middle and its left edge do not change.
  const before = onScreen(panned, tall.get(second));
  const after = onScreen(kept, collapsed.get(second));
  assert.equal(after.left, before.left);
  assert.equal(after.top - shortHeight / 2, before.top - tallHeight / 2);
});

test("a toggled machine that the relayout moves stays where it was on screen", () => {
  // Collapsing the second machine narrows the map, so the layout moves that machine 2 columns to the left.
  const { layout: open, first, second, laidOut } = twoCaptures(2);
  const height = compactHeight(nodeBounds(open.values()));
  const start = compactViewport(nodeBounds(open.values()), open.get(first), PHONE_CANVAS, height);
  const panned = { ...start, x: start.x - (open.get(second).x - open.get(first).x) * start.zoom };
  const { layout: shut } = laidOut(new Set([first]));
  assert.ok(shut.get(second).x < open.get(second).x);
  const kept = follow(panned, open.get(second), shut.get(second), PHONE_CANVAS, height, compactHeight(nodeBounds(shut.values())));
  assert.equal(onScreen(kept, shut.get(second)).left, onScreen(panned, open.get(second)).left);
});

test("reveal moves a viewport only as far as it takes to show a node", () => {
  const viewport = { x: 0, y: 0, zoom: 1 };
  // Already inside the padding: unchanged.
  assert.deepEqual(reveal(viewport, { x: 40, y: 60 }, PHONE_CANVAS, 200), viewport);
  // Off to the right and below: its far edges move to the padding.
  const right = reveal(viewport, { x: 900, y: 600 }, PHONE_CANVAS, 200);
  assert.equal(onScreen(right, { x: 900, y: 600 }).right, PHONE_CANVAS - COMPACT_PADDING);
  // Down, the padding starts past the bottom band that holds the zoom controls.
  assert.equal(onScreen(right, { x: 900, y: 600 }).bottom, 200 - COMPACT_BAND - COMPACT_PADDING);
  // Off to the left and above: its near edges move to the padding.
  const left = reveal(viewport, { x: -900, y: -600 }, PHONE_CANVAS, 200);
  assert.equal(onScreen(left, { x: -900, y: -600 }).left, COMPACT_PADDING);
  assert.equal(onScreen(left, { x: -900, y: -600 }).top, COMPACT_BAND + COMPACT_PADDING);
  // A canvas too narrow for the node and its padding centres it.
  const narrow = reveal(viewport, { x: 0, y: 0 }, NODE_WIDTH + 10, 200);
  assert.equal(onScreen(narrow, { x: 0, y: 0 }).left, 5);
});

test("the phone bands keep every node off the zoom controls and the attribution", () => {
  // processGraph.css clips nodes out of the same bands the viewport leaves clear.
  assert.match(css, new RegExp(`\\.is-compact \\.react-flow__renderer \\{\\s*clip-path: inset\\(${COMPACT_BAND}px 0\\);`));
  assert.match(css, new RegExp(`\\.is-compact::before \\{\\s*top: ${COMPACT_BAND}px;`));
  assert.match(css, new RegExp(`\\.is-compact::after \\{\\s*bottom: ${COMPACT_BAND}px;`));
  // A bottom-right panel with a 4 px margin and a 28 px horizontal control row fits inside the band.
  assert.match(css, /\.is-compact \.react-flow__controls \{\s*margin: 4px 8px;/);
  assert.ok(4 + 28 <= COMPACT_BAND);
  // The smallest canvas still shows one node between the bands.
  assert.ok(COMPACT_MIN_HEIGHT - 2 * COMPACT_BAND >= NODE_HEIGHT * COMPACT_ZOOM);
});

test("jumping to a machine shows its root whole, with room for its tree, at the phone zoom", () => {
  const { layout, first, second } = twoCaptures(6);
  const height = compactHeight(nodeBounds(layout.values()));
  // The first tree grows right: its root starts at the left padding.
  const toFirst = machineViewport(layout.get(first), "right", PHONE_CANVAS, height);
  assert.equal(toFirst.zoom, COMPACT_ZOOM);
  assert.equal(onScreen(toFirst, layout.get(first)).left, COMPACT_PADDING);
  // The second tree grows left: its root ends at the right padding.
  const toSecond = machineViewport(layout.get(second), "left", PHONE_CANVAS, height);
  const root = onScreen(toSecond, layout.get(second));
  assert.ok(Math.abs(root.right - (PHONE_CANVAS - COMPACT_PADDING)) < 1e-9);
  // Down, the root sits in the middle, clear of both bands.
  assert.ok(Math.abs((root.top + root.bottom) / 2 - height / 2) < 1e-9);
  assert.ok(root.top >= COMPACT_BAND && root.bottom <= height - COMPACT_BAND);
  // A radial layout's root is centred across.
  const centred = onScreen(machineViewport({ x: 0, y: 0 }, "center", PHONE_CANVAS, height), { x: 0, y: 0 });
  assert.ok(Math.abs(centred.left - (PHONE_CANVAS - centred.right)) < 1e-9);
});
