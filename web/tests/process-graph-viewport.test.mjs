import assert from "node:assert/strict";
import test from "node:test";
import {
  LEVELS,
  buildHierarchy,
  capturePairLinks,
  defaultExpanded,
  visibleGraph,
} from "../src/features/dashboard/processGraph/model.js";
import { NODE_HEIGHT, NODE_WIDTH, layoutGraph } from "../src/features/dashboard/processGraph/layout.js";
import {
  COMPACT_MAX_HEIGHT,
  COMPACT_MIN_HEIGHT,
  COMPACT_PADDING,
  compactView,
  nodeBounds,
} from "../src/features/dashboard/processGraph/viewport.js";

// Node labels are 13 px in processGraph.css; on a phone they must render at 11 px or more.
const LABEL_PX = 13;
const READABLE_PX = 11;
// A 390 px phone leaves the map canvas about 290 px wide.
const PHONE_CANVAS = 290;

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

/** Default view of a two-capture map with `processes` processes on each side. */
function defaultLayout(processes) {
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
  const graph = visibleGraph(hierarchy, links, defaultExpanded(hierarchy));
  return { graph, layout: layoutGraph(graph, machines.length) };
}

test("node bounds cover every node box", () => {
  const bounds = nodeBounds([
    { x: 0, y: -52 },
    { x: 960, y: 52 },
  ]);
  assert.deepEqual(bounds, { x: 0, y: -52, width: 960 + NODE_WIDTH, height: 104 + NODE_HEIGHT });
  assert.deepEqual(nodeBounds([]), { x: 0, y: 0, width: 0, height: 0 });
});

test("a phone shows the default two-capture map at a readable size", () => {
  // The walk's capture pair: 14 nodes, six processes per machine.
  const { graph, layout } = defaultLayout(6);
  assert.equal(graph.nodes.length, 14);
  const bounds = nodeBounds(layout.values());
  const { height, viewport } = compactView(bounds, PHONE_CANVAS);

  assert.ok(LABEL_PX * viewport.zoom >= READABLE_PX, `labels render at ${LABEL_PX * viewport.zoom} px`);
  // The map is wider than the phone, so it starts at the first machine and pans from there.
  const first = layout.get(graph.nodes.find((node) => node.machineIndex === 0 && node.depth === 0).id);
  assert.equal(viewport.x + first.x * viewport.zoom, COMPACT_PADDING);
  // The canvas is as tall as the graph plus padding, and the graph sits in the middle.
  const graphHeight = bounds.height * viewport.zoom;
  assert.equal(height, Math.ceil(graphHeight + 2 * COMPACT_PADDING));
  const top = viewport.y + bounds.y * viewport.zoom;
  const bottom = height - (top + graphHeight);
  assert.ok(Math.abs(top - bottom) < 1e-9, `bands ${top} and ${bottom}`);
  assert.ok(top <= COMPACT_PADDING + 1);
});

test("a graph that fits the phone width is centred at no more than its natural size", () => {
  const bounds = nodeBounds([{ x: 0, y: 0 }]);
  const { height, viewport } = compactView(bounds, PHONE_CANVAS);
  assert.equal(viewport.zoom, 1);
  assert.equal(viewport.x, (PHONE_CANVAS - NODE_WIDTH) / 2);
  assert.equal(height, COMPACT_MIN_HEIGHT);
  assert.equal(viewport.y, (COMPACT_MIN_HEIGHT - NODE_HEIGHT) / 2);
});

test("a wide-enough canvas fits the width without passing the natural size", () => {
  const bounds = { x: 0, y: 0, width: 450, height: 100 };
  const { viewport } = compactView(bounds, 440);
  assert.equal(viewport.zoom, (440 - 2 * COMPACT_PADDING) / 450);
  assert.ok(viewport.zoom < 1 && LABEL_PX * viewport.zoom >= READABLE_PX);
  assert.equal(viewport.x, COMPACT_PADDING);
});

test("a tall graph stops at the maximum height and centres on the machine roots", () => {
  const { graph, layout } = defaultLayout(40);
  const bounds = nodeBounds(layout.values());
  const { height, viewport } = compactView(bounds, PHONE_CANVAS);
  assert.equal(height, COMPACT_MAX_HEIGHT);
  const root = layout.get(graph.nodes.find((node) => node.depth === 0).id);
  const rootMiddle = viewport.y + (root.y + NODE_HEIGHT / 2) * viewport.zoom;
  assert.ok(Math.abs(rootMiddle - height / 2) < 1, `root middle at ${rootMiddle} of ${height}`);
});

test("an unknown canvas width still gives a readable zoom and a height", () => {
  const { graph, layout } = defaultLayout(2);
  assert.equal(graph.nodes.length, 6);
  const { height, viewport } = compactView(nodeBounds(layout.values()), 0);
  assert.ok(LABEL_PX * viewport.zoom >= READABLE_PX);
  assert.ok(height >= COMPACT_MIN_HEIGHT && height <= COMPACT_MAX_HEIGHT);
});
