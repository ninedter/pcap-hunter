import assert from "node:assert/strict";
import test from "node:test";
import {
  LEVELS,
  buildHierarchy,
  capturePairLinks,
  defaultExpanded,
  expandAllWithinCap,
  visibleGraph,
} from "../src/features/dashboard/processGraph/model.js";
import {
  NODE_HEIGHT,
  NODE_WIDTH,
  layoutGraph,
  mergePositions,
} from "../src/features/dashboard/processGraph/layout.js";

const machines = [
  { id: "mac", name: "macbook.pcapng" },
  { id: "mini", name: "mac-mini.pcapng" },
];

const owner = (pid, name) => ({
  pid,
  name,
  start_time: "2026-12-09T00:00:01.500Z",
  section: 1,
  interface: 0,
});
const example = (left, right, n = 1) => ({
  left,
  right,
  left_frame: n,
  right_frame: n + 100,
  left_uncertain: false,
  right_uncertain: false,
});
const row = (i, leftName, rightName, extra = {}) => ({
  transport: "TCP",
  endpoints: [
    { ip: `10.0.${Math.floor(i / 200)}.${(i % 200) + 1}`, port: 40000 + i },
    { ip: `10.9.${Math.floor(i / 200)}.${(i % 200) + 1}`, port: 443 },
  ],
  left_local: 0,
  local_basis: "direction",
  matched: 5,
  paired: 5,
  examples: [
    example(owner(100 + i, leftName), owner(500 + i, rightName), i + 1),
  ],
  examples_total: 1,
  ...extra,
});
const address = (e) => `${e.ip}:${e.port}`;
const keyFor = (r) =>
  JSON.stringify([r.transport, ...r.endpoints.map(address).sort()]);
const ownerFor = (r, ex, side) => ({
  name: ex[side].name,
  pid: ex[side].pid,
  basis: "Capture",
});

function build(rows, order = LEVELS, expandAll = true) {
  const result = {
    rows,
    left_sha256: "a".repeat(64),
    right_sha256: "b".repeat(64),
    clock_window_seconds: 2,
    total: rows.length,
    paired_total: rows.filter((r) => r.paired > 0).length,
    matched: rows.reduce((sum, r) => sum + r.matched, 0),
    partial: false,
  };
  const links = capturePairLinks(result, machines, ownerFor, keyFor);
  const h = buildHierarchy(machines, links, order);
  const expanded = expandAll
    ? expandAllWithinCap(h).expanded
    : defaultExpanded(h);
  return { links, h, graph: visibleGraph(h, links, expanded) };
}

const mixedRows = () => [
  row(0, "ssh", "sshd"),
  row(1, "ssh", "sshd"),
  row(2, "curl", "nginx"),
  row(3, "Python", "Python"),
  row(4, "Python", "node"),
  row(5, "ruby", "nginx"),
];

const byMachine = (graph, index) =>
  graph.nodes.filter((n) => n.machineIndex === index);

test("two machines mirror toward the center", () => {
  const { graph } = build(mixedRows());
  const pos = layoutGraph(graph, 2);
  assert.equal(pos.size, graph.nodes.length);
  const mac = byMachine(graph, 0);
  const mini = byMachine(graph, 1);
  const macMax = Math.max(...mac.map((n) => pos.get(n.id).x));
  const miniMin = Math.min(...mini.map((n) => pos.get(n.id).x));
  assert.ok(macMax < miniMin);
  const macRoot = mac.find((n) => n.depth === 0);
  const miniRoot = mini.find((n) => n.depth === 0);
  assert.equal(
    pos.get(macRoot.id).x,
    Math.min(...mac.map((n) => pos.get(n.id).x)),
  );
  assert.equal(
    pos.get(miniRoot.id).x,
    Math.max(...mini.map((n) => pos.get(n.id).x)),
  );
  assert.equal(pos.get(macRoot.id).x, 0);
});

test("each depth shares a column", () => {
  const { graph } = build(mixedRows());
  const pos = layoutGraph(graph, 2);
  const columns = new Map();
  for (const n of graph.nodes) {
    const key = `${n.machineIndex}:${n.depth}`;
    const xs = columns.get(key) ?? new Set();
    xs.add(pos.get(n.id).x);
    columns.set(key, xs);
  }
  for (const xs of columns.values()) assert.equal(xs.size, 1);
  // 240 per depth step toward the middle, machines two columns apart
  const macDeepest = Math.max(...byMachine(graph, 0).map((n) => n.depth));
  assert.equal(
    pos.get(byMachine(graph, 1).find((n) => n.depth === 0).id).x,
    (macDeepest + Math.max(...byMachine(graph, 1).map((n) => n.depth))) * 240 +
      480,
  );
});

const overlaps = (pos) => {
  const pts = [...pos.values()];
  let count = 0;
  for (let i = 0; i < pts.length; i++)
    for (let j = i + 1; j < pts.length; j++)
      if (
        Math.abs(pts[i].x - pts[j].x) < NODE_WIDTH &&
        Math.abs(pts[i].y - pts[j].y) < NODE_HEIGHT
      )
        count += 1;
  return count;
};

test("siblings never overlap", () => {
  const { graph } = build(mixedRows());
  const pos = layoutGraph(graph, 2);
  const placed = graph.nodes.map((n) => pos.get(n.id));
  for (let i = 0; i < placed.length; i++)
    for (let j = i + 1; j < placed.length; j++)
      if (placed[i].x === placed[j].x)
        assert.ok(Math.abs(placed[i].y - placed[j].y) >= 52);
  assert.equal(overlaps(pos), 0);
});

test("parents sit between their children", () => {
  const { graph } = build(mixedRows());
  const pos = layoutGraph(graph, 2);
  const visible = new Set(graph.nodes.map((n) => n.id));
  let checked = 0;
  for (const n of graph.nodes) {
    const kids = n.children.filter((id) => visible.has(id));
    if (!n.expanded || !kids.length) continue;
    const ys = kids.map((id) => pos.get(id).y);
    const y = pos.get(n.id).y;
    assert.ok(Math.min(...ys) <= y && y <= Math.max(...ys));
    checked += 1;
  }
  assert.ok(checked > 2);
});

test("trees are centered on y = 0", () => {
  const { graph } = build(mixedRows());
  const pos = layoutGraph(graph, 2);
  for (const index of [0, 1]) {
    const ys = byMachine(graph, index).map((n) => pos.get(n.id).y);
    assert.ok(Math.abs(Math.min(...ys) + Math.max(...ys)) < 1e-9);
  }
});

test("custom gaps are honored", () => {
  const { graph } = build(mixedRows());
  const pos = layoutGraph(graph, 2, { columnGap: 300, rowGap: 80 });
  const mac = byMachine(graph, 0).filter((n) => n.depth === 1);
  assert.equal(pos.get(mac[0].id).x, 300);
  const sorted = mac.map((n) => pos.get(n.id).y).sort((a, b) => a - b);
  for (let i = 1; i < sorted.length; i++)
    assert.ok(sorted[i] - sorted[i - 1] >= 80);
});

test("second machine follows linked partners to reduce crossings", () => {
  // Model order puts mac "A" above "B" and mini "X" above "Y" (equal counts, label order).
  const rows = [row(0, "B", "X"), row(1, "A", "Y")];
  const { graph } = build(rows, ["process"], false);
  const pos = layoutGraph(graph, 2);
  const find = (index, label) =>
    graph.nodes.find((n) => n.machineIndex === index && n.label === label);
  assert.ok(pos.get(find(0, "A").id).y < pos.get(find(0, "B").id).y);
  assert.ok(pos.get(find(1, "Y").id).y < pos.get(find(1, "X").id).y);
});

test("a single machine or an empty graph lays out", () => {
  const { graph } = build([row(0, "ssh", "sshd")]);
  const pos = layoutGraph({ ...graph, nodes: byMachine(graph, 0), links: [] }, 1);
  assert.equal(pos.size, byMachine(graph, 0).length);
  assert.equal(
    layoutGraph({ nodes: [], treeEdges: [], links: [] }, 2).size,
    0,
  );
});

/** n-machine graph from hand-made links; each machine gets 2 * pairs leaves per level. */
function ringGraph(pairs, n = 3) {
  const three = Array.from({ length: n }, (_, i) => ({
    id: `m${i}`,
    name: `m${i}`,
  }));
  const used = new Map(three.map((m) => [m.id, 0]));
  const end = (machine) => {
    const k = used.get(machine);
    used.set(machine, k + 1);
    return {
      machine,
      process: `proc${k % 7}`,
      pid: String(1000 + k),
      ip: `10.${three.findIndex((m) => m.id === machine)}.${Math.floor(k / 200)}.${(k % 200) + 1}`,
      port: String(2000 + k),
      basis: "Capture",
    };
  };
  const links = [];
  for (let m = 0; m < n; m++)
    for (let j = 0; j < pairs; j++)
      links.push({
        id: `l${m}-${j}`,
        rowKey: `r${m}-${j}`,
        transport: "TCP",
        ends: [end(three[m].id), end(three[(m + 1) % n].id)],
        log: false,
      });
  const h = buildHierarchy(three, links, LEVELS);
  return visibleGraph(h, links, expandAllWithinCap(h).expanded);
}

test("radial boxes never intersect across machines and depths", () => {
  for (const [n, pairs] of [
    [3, 3],
    [3, 20],
    [4, 50],
  ]) {
    const graph = ringGraph(pairs, n);
    assert.ok(Math.max(...graph.nodes.map((x) => x.depth)) >= 2);
    const pos = layoutGraph(graph, n);
    assert.equal(pos.size, graph.nodes.length);
    for (const p of pos.values())
      assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y));
    assert.deepEqual(layoutGraph(graph, n), pos);
    assert.equal(overlaps(pos), 0, `${n} machines x ${pairs}`);
  }
});

test("radial roots sit on the outer ring, deeper levels closer to the middle", () => {
  const graph = ringGraph(4);
  const pos = layoutGraph(graph, 3);
  const center = (n) => ({
    x: pos.get(n.id).x + NODE_WIDTH / 2,
    y: pos.get(n.id).y + NODE_HEIGHT / 2,
  });
  const radius = (n) => Math.hypot(center(n).x, center(n).y);
  const roots = graph.nodes.filter((n) => n.depth === 0);
  assert.equal(roots.length, 3);
  for (const r of roots)
    assert.ok(Math.abs(radius(r) - radius(roots[0])) < 1e-6);
  for (const n of graph.nodes) {
    if (n.depth === 0) continue;
    const rootR = radius(roots[n.machineIndex]);
    assert.ok(Math.abs(radius(n) - (rootR - n.depth * 240)) < 1e-6);
  }
  // machine 0 starts in the upper sector
  assert.ok(center(roots[0]).y < 0);
  assert.ok(Math.abs(center(roots[0]).x) < Math.abs(center(roots[0]).y));
});

test("dragged positions override only known nodes", () => {
  const layout = new Map([
    ["a", { x: 0, y: 0 }],
    ["b", { x: 10, y: 10 }],
  ]);
  const merged = mergePositions(layout, {
    a: { x: 5, y: 6 },
    ghost: { x: 1, y: 1 },
  });
  assert.deepEqual(merged.get("a"), { x: 5, y: 6 });
  assert.deepEqual(merged.get("b"), { x: 10, y: 10 });
  assert.equal(merged.has("ghost"), false);
  assert.deepEqual(layout.get("a"), { x: 0, y: 0 });
});
