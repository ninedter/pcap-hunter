import assert from "node:assert/strict";
import test from "node:test";
import {
  LEVELS,
  MAX_VISIBLE_NODES,
  buildHierarchy,
  capturePairLinks,
  defaultExpanded,
  expandAllWithinCap,
  expandNode,
  fitExpanded,
  overCapLevel,
  rowKeysForSelection,
  selectedLinks,
  visibleAncestor,
  visibleCount,
  visibleGraph,
} from "../src/features/dashboard/processGraph/model.js";

const machines = [
  { id: "mac", name: "macbook.pcapng" },
  { id: "mini", name: "henrys-mac-mini.pcapng" },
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

const sshRow = {
  transport: "TCP",
  endpoints: [
    { ip: "100.118.168.99", port: 22 },
    { ip: "100.76.22.44", port: 64066 },
  ],
  left_local: 1,
  local_basis: "direction",
  matched: 12,
  paired: 12,
  examples: [example(owner(501, "ssh"), owner(77, "sshd-session"))],
  examples_total: 1,
};
const pythonRow = {
  transport: "UDP",
  endpoints: [
    { ip: "100.118.168.99", port: 5353 },
    { ip: "100.76.22.44", port: 5353 },
  ],
  left_local: 1,
  local_basis: "prominence",
  matched: 4,
  paired: 4,
  examples: [example(owner(900, "Python"), owner(901, "Python"), 7)],
  examples_total: 1,
};
const rubyRow = {
  transport: "TCP",
  endpoints: [
    { ip: "100.118.168.99", port: 3000 },
    { ip: "100.76.22.44", port: 50000 },
  ],
  left_local: null,
  local_basis: null,
  matched: 2,
  paired: 0,
  examples: [example(null, owner(33, "ruby"), 9)],
  examples_total: 1,
};
const pairs = (rows) => ({
  rows,
  left_sha256: "a".repeat(64),
  right_sha256: "b".repeat(64),
  clock_window_seconds: 2,
  total: rows.length,
  paired_total: rows.filter((r) => r.paired > 0).length,
  matched: rows.reduce((sum, r) => sum + r.matched, 0),
  partial: false,
});
const result = pairs([sshRow, pythonRow, rubyRow]);

const address = (e) =>
  e.ip.includes(":") ? `[${e.ip}]:${e.port}` : `${e.ip}:${e.port}`;
const keyFor = (row) =>
  JSON.stringify([row.transport, ...row.endpoints.map(address).sort()]);
const ownerFor = (row, ex, side) => {
  const o = ex[side];
  return o
    ? { name: o.name, pid: o.pid, basis: "Capture" }
    : {
        name: "Owner unavailable",
        pid: "",
        basis: "No exclusive process observation",
      };
};
const build = (order = LEVELS, rows = result.rows) => {
  const links = capturePairLinks(pairs(rows), machines, ownerFor, keyFor);
  return { links, h: buildHierarchy(machines, links, order) };
};

test("ends take the local socket for each machine", () => {
  const [ssh] = capturePairLinks(result, machines, ownerFor, keyFor);
  assert.deepEqual(
    ssh.ends.map((e) => [e.machine, e.process, e.ip, e.port]),
    [
      ["mac", "ssh", "100.76.22.44", "64066"],
      ["mini", "sshd-session", "100.118.168.99", "22"],
    ],
  );
  assert.equal(ssh.id, JSON.stringify([keyFor(sshRow), 0]));
  assert.equal(ssh.ends[0].pid, "501");
  assert.equal(ssh.log, false);
});

test("left_local 0 gives the first endpoint to the first machine", () => {
  const row = {
    ...sshRow,
    endpoints: [
      { ip: "192.0.2.10", port: 51000 },
      { ip: "192.0.2.20", port: 443 },
    ],
    left_local: 0,
  };
  const [link] = capturePairLinks(
    pairs([row]),
    machines,
    ownerFor,
    keyFor,
  );
  assert.deepEqual(
    link.ends.map((e) => [e.machine, e.ip, e.port]),
    [
      ["mac", "192.0.2.10", "51000"],
      ["mini", "192.0.2.20", "443"],
    ],
  );
});

test("socket log basis marks the link", () => {
  const logOwner = (row, ex, side) => ({
    name: "x",
    pid: 1,
    basis: side === "left" ? "Socket log only" : "Capture",
  });
  const [first] = capturePairLinks(result, machines, logOwner, keyFor);
  assert.equal(first.log, true);
});

test("unattributed sockets stay on the map", () => {
  const { links, h } = build();
  const ruby = links[2];
  assert.deepEqual(
    [ruby.ends[0].ip, ruby.ends[0].port, ruby.ends[1].ip, ruby.ends[1].port],
    ["", "", "", ""],
  );
  assert.ok(
    [...h.nodes.values()].some((n) => n.label === "Unattributed socket"),
  );
  const expanded = expandAllWithinCap(h).expanded;
  const g = visibleGraph(h, links, expanded);
  assert.equal(
    g.links.find((l) => l.linkIds.includes(ruby.id)).unattributed,
    true,
  );
  assert.equal(
    g.links.find((l) => l.linkIds.includes(links[0].id)).unattributed,
    false,
  );
});

test("default order nests machine > process > ip > port > pid", () => {
  const { links, h } = build();
  const leaf = h.endPaths.get(links[0].id)[0];
  assert.equal(leaf.length, 5);
  assert.equal(
    leaf[4],
    JSON.stringify([
      "mac",
      ["process", "ssh"],
      ["ip", "100.76.22.44"],
      ["port", "TCP/64066"],
      ["pid", "501"],
    ]),
  );
  const node = h.nodes.get(leaf[4]);
  assert.equal(node.label, "PID 501");
  assert.equal(node.depth, 4);
  assert.equal(node.level, "pid");
  assert.equal(node.parent, leaf[3]);
  assert.equal(h.nodes.get(leaf[3]).label, "TCP 64066");
});

test("same process name on both machines stays two nodes", () => {
  const { links, h } = build();
  const [a, b] = h.endPaths.get(links[1].id);
  assert.notEqual(a[1], b[1]);
  assert.equal(h.nodes.get(a[1]).label, "Python");
  assert.equal(h.nodes.get(b[1]).label, "Python");
  const g = visibleGraph(h, links, defaultExpanded(h));
  const agg = g.links.find((l) => l.linkIds.includes(links[1].id));
  assert.notEqual(agg.source, agg.target);
});

test("collapsed nodes aggregate links to the nearest visible ancestor", () => {
  const { links, h } = build();
  const expanded = defaultExpanded(h);
  assert.deepEqual([...expanded].sort(), [...h.roots].sort());
  let g = visibleGraph(h, links, expanded);
  assert.equal(g.nodes.length, 2 + 6);
  assert.equal(g.links.length, 3);
  assert.ok(
    g.nodes.every((n) => n.level === "machine" || n.level === "process"),
  );
  const macPython = h.endPaths.get(links[1].id)[0][1];
  const before = g.links.find((l) => l.linkIds.includes(links[1].id));
  const next = new Set(expanded).add(macPython);
  g = visibleGraph(h, links, next);
  const after = g.links.find((l) => l.linkIds.includes(links[1].id));
  assert.equal(h.nodes.get(after.source).level, "ip");
  assert.equal(after.target, before.target);
  const sshAfter = g.links.find((l) => l.linkIds.includes(links[0].id));
  assert.equal(h.nodes.get(sshAfter.source).level, "process");
  assert.equal(g.nodes.find((n) => n.id === macPython).expanded, true);
  assert.equal(g.nodes.find((n) => n.id === macPython).expandable, true);
});

test("reordering levels changes the first drill-down level", () => {
  const { h } = build(["port", "process", "ip", "pid"]);
  const kids = h.nodes.get(h.roots[0]).children.map((id) => h.nodes.get(id));
  assert.ok(kids.length > 0 && kids.every((n) => n.level === "port"));
  assert.ok(kids[0].id.includes('"port"'));
});

test("hiding every level joins the machines directly", () => {
  const { links, h } = build([]);
  const g = visibleGraph(h, links, defaultExpanded(h));
  assert.equal(g.nodes.length, 2);
  assert.equal(g.links.length, 1);
  assert.equal(g.links[0].sockets, 3);
  assert.equal(
    g.nodes.every((n) => !n.expandable),
    true,
  );
});

test("children sort by socket count then label", () => {
  const { h } = build();
  const kids = h.nodes
    .get(h.roots[0])
    .children.map((id) => h.nodes.get(id).label);
  const counts = h.nodes
    .get(h.roots[0])
    .children.map((id) => h.nodes.get(id).rowKeys.size);
  assert.deepEqual(
    counts,
    [...counts].sort((a, b) => b - a),
  );
  assert.deepEqual(kids, ["Owner unavailable", "Python", "ssh"]);
});

// 1000 socket pairs × 8 process combinations, every PID distinct.
function manyRows() {
  const rows = [];
  for (let i = 0; i < 1000; i++) {
    rows.push({
      transport: "TCP",
      endpoints: [
        { ip: `10.1.${Math.floor(i / 250)}.${i % 250}`, port: 443 },
        { ip: `10.2.${Math.floor(i / 250)}.${i % 250}`, port: 20000 + i },
      ],
      left_local: 0,
      local_basis: "direction",
      matched: 8,
      paired: 8,
      examples: Array.from({ length: 8 }, (_, k) =>
        example(
          owner(1000 + i * 8 + k, `proc${i % 5}`),
          owner(5000 + i * 8 + k, `srv${i % 5}`),
          k,
        ),
      ),
      examples_total: 8,
    });
  }
  return rows;
}

test("expand all stops at the visible-node cap", () => {
  const { links, h } = build(LEVELS, manyRows());
  const { expanded, capped } = expandAllWithinCap(h);
  const g = visibleGraph(h, links, expanded);
  assert.equal(capped, true);
  assert.ok(g.nodes.length <= MAX_VISIBLE_NODES);
  assert.ok(g.nodes.length > 2);
  const small = build();
  assert.equal(expandAllWithinCap(small.h).capped, false);
});

test("the default opens the machines only when their first level fits", () => {
  const rows = manyRows();
  const pidFirst = build(["pid", "process", "ip", "port"], rows);
  assert.deepEqual(overCapLevel(pidFirst.h), {
    level: "pid",
    totalNodes: 16002,
    oneFits: false,
  });
  assert.equal(visibleCount(pidFirst.h, new Set(pidFirst.h.roots)), 16002);
  const start = defaultExpanded(pidFirst.h);
  assert.equal(start.size, 0);
  assert.equal(visibleGraph(pidFirst.h, pidFirst.links, start).nodes.length, 2);
  assert.equal(expandAllWithinCap(pidFirst.h).expanded.size, 0);

  // One machine has a single local port, the other a thousand.
  const portFirst = build(["port", "process", "ip", "pid"], rows);
  assert.deepEqual(overCapLevel(portFirst.h), {
    level: "port",
    totalNodes: 1003,
    oneFits: true,
  });
  assert.equal(defaultExpanded(portFirst.h).size, 0);

  const processFirst = build(LEVELS, rows);
  assert.equal(overCapLevel(processFirst.h), null);
  assert.deepEqual(
    defaultExpanded(processFirst.h),
    new Set(processFirst.h.roots),
  );
});

test("visible count follows open ancestors only", () => {
  const { links, h } = build();
  const macSsh = h.endPaths.get(links[0].id)[0];
  // An expanded node inside a collapsed branch shows nothing.
  assert.equal(visibleCount(h, new Set([macSsh[2]])), 2);
  const open = new Set([...h.roots, macSsh[1], macSsh[2]]);
  assert.equal(
    visibleCount(h, open),
    visibleGraph(h, links, open).nodes.length,
  );
});

test("a saved expansion over the cap is trimmed shallowest first", () => {
  const { links, h } = build();
  const all = new Set(
    [...h.nodes.values()].filter((n) => n.children.length).map((n) => n.id),
  );
  assert.equal(visibleCount(h, all), h.nodes.size);
  assert.deepEqual(fitExpanded(h, all, h.nodes.size), {
    expanded: all,
    trimmed: false,
  });
  // Machines (2), their processes (6) and the first three process IPs.
  const { expanded, trimmed } = fitExpanded(h, all, 11);
  assert.equal(trimmed, true);
  assert.ok(h.roots.every((id) => expanded.has(id)));
  const g = visibleGraph(h, links, expanded);
  assert.equal(g.nodes.length, 11);
  assert.ok(g.nodes.every((n) => n.depth <= 2));
  assert.deepEqual(fitExpanded(h, all, 3), {
    expanded: new Set(),
    trimmed: true,
  });
});

test("node and edge selections resolve to socket rows", () => {
  const { links, h } = build();
  const g = visibleGraph(h, links, defaultExpanded(h));
  const macSsh = h.endPaths.get(links[0].id)[0][1];
  assert.deepEqual(
    rowKeysForSelection(h, g, links, { kind: "node", id: macSsh }),
    new Set([keyFor(sshRow)]),
  );
  const edge = g.links.find((l) => l.linkIds.includes(links[1].id));
  const selection = { kind: "edge", linkIds: edge.linkIds };
  assert.deepEqual(selectedLinks(g, selection), [edge]);
  assert.deepEqual(
    rowKeysForSelection(h, g, links, selection),
    new Set([keyFor(pythonRow)]),
  );
  assert.deepEqual(
    rowKeysForSelection(h, g, links, null),
    new Set([keyFor(sshRow), keyFor(pythonRow), keyFor(rubyRow)]),
  );
});

test("a small cap opens whole depths only", () => {
  const { links, h } = build();
  const count = (d) =>
    [...h.nodes.values()].filter((n) => n.depth === d).length;
  const cap = count(0) + count(1) + count(2) + count(3) - 1;
  const { expanded, capped } = expandAllWithinCap(h, cap);
  assert.equal(capped, true);
  const g = visibleGraph(h, links, expanded);
  assert.equal(g.nodes.length, count(0) + count(1) + count(2));
  assert.ok(g.nodes.every((n) => n.depth <= 2));
});

test("a link selection follows its socket links through expand and collapse", () => {
  const sshRow2 = {
    ...sshRow,
    endpoints: [sshRow.endpoints[0], { ip: "100.76.22.44", port: 64067 }],
    examples: [example(owner(502, "ssh"), owner(78, "sshd-session"), 3)],
  };
  const { links, h } = build(LEVELS, [sshRow, sshRow2, pythonRow]);
  const start = defaultExpanded(h);
  let g = visibleGraph(h, links, start);
  const edge = g.links.find((l) => l.linkIds.includes(links[0].id));
  assert.equal(edge.sockets, 2);
  const selection = { kind: "edge", linkIds: edge.linkIds };
  const rows = rowKeysForSelection(h, g, links, selection);
  assert.deepEqual(rows, new Set([keyFor(sshRow), keyFor(sshRow2)]));
  // Open the mac ssh process and its IP: the link splits by local port.
  const [, macSsh, macIp] = h.endPaths.get(links[0].id)[0];
  g = visibleGraph(h, links, new Set([...start, macSsh, macIp]));
  const split = selectedLinks(g, selection);
  assert.equal(split.length, 2);
  assert.ok(split.every((l) => h.nodes.get(l.source).level === "port"));
  assert.deepEqual(rowKeysForSelection(h, g, links, selection), rows);
  // Collapsing again folds them back into the original link.
  g = visibleGraph(h, links, start);
  assert.deepEqual(
    selectedLinks(g, selection).map((l) => l.id),
    [edge.id],
  );
  assert.deepEqual(selectedLinks(g, { kind: "edge", linkIds: ["gone"] }), []);
});

test("a cap below depth 1 leaves the machines collapsed", () => {
  const { links, h } = build();
  const { expanded, capped } = expandAllWithinCap(h, 3);
  assert.equal(capped, true);
  assert.deepEqual(expanded, new Set());
  assert.equal(visibleGraph(h, links, expanded).nodes.length, 2);
  assert.deepEqual(overCapLevel(h, 3), {
    level: "process",
    totalNodes: 8,
    oneFits: false,
  });
  assert.equal(overCapLevel(h, 5).oneFits, true);
});

test("three machines get distinct trees and pairwise machine links", () => {
  const three = [
    { id: "a", name: "A" },
    { id: "b", name: "B" },
    { id: "c", name: "C" },
  ];
  const end = (machine) => ({
    machine,
    process: "curl",
    pid: "1",
    ip: "10.0.0.1",
    port: "80",
    basis: "Capture",
  });
  const link = (x, y) => ({
    id: JSON.stringify([x + y, 0]),
    rowKey: x + y,
    transport: "TCP",
    ends: [end(x), end(y)],
    log: false,
  });
  const links = [link("a", "b"), link("b", "c"), link("a", "c")];
  const flat = buildHierarchy(three, links, []);
  const g = visibleGraph(flat, links, defaultExpanded(flat));
  assert.equal(g.nodes.length, 3);
  assert.equal(g.links.length, 3);
  const deep = buildHierarchy(three, links, LEVELS);
  const curl = three.map((m) => JSON.stringify([m.id, ["process", "curl"]]));
  assert.equal(new Set(curl).size, 3);
  assert.ok(curl.every((id) => deep.nodes.has(id)));
});

// One process per row on each machine; with every level open, each row adds a process, IP, port and PID node.
const processRows = (count) =>
  Array.from({ length: count }, (_, i) => ({
    transport: "TCP",
    endpoints: [
      { ip: "100.118.168.99", port: 20000 + i },
      { ip: "100.76.22.44", port: 40000 + i },
    ],
    left_local: 1,
    local_basis: "direction",
    matched: 1,
    paired: 1,
    examples: [example(owner(1000 + i, `client-${i}`), owner(5000 + i, `server-${i}`), i + 1)],
    examples_total: 1,
  }));

test("expanding a node restores its remembered sub-branches when they fit", () => {
  const { links, h } = build();
  const macSsh = h.endPaths.get(links[0].id)[0];
  const [mac, ssh] = macSsh;
  // ssh was open when the machine collapsed: reopening the machine opens ssh again.
  const result = expandNode(h, new Set([ssh]), mac);
  assert.equal(result.outcome, "restored");
  assert.deepEqual([...result.expanded].sort(), [mac, ssh].sort());
  assert.equal(result.total, visibleCount(h, new Set([mac, ssh])));
  assert.equal(result.dropped, 0);
});

test("a full restore over the cap opens one level and forgets the remembered sub-branches", () => {
  // 100 processes on each machine; opening every process under one machine adds 100 IP nodes.
  const { h } = build(LEVELS, processRows(100));
  const [mac, mini] = h.roots;
  const processes = h.nodes.get(mac).children;
  // The second machine is open; the first one's processes were all open before it collapsed.
  const before = new Set([mini, ...processes]);
  assert.equal(visibleCount(h, new Set([...before, mac])), 2 + 100 + 100 + 100);
  // A cap of 250: the full restore (302) is over it, but the machine's own level (202) fits.
  const result = expandNode(h, before, mac, 250);
  assert.equal(result.outcome, "one-level");
  assert.equal(result.total, 202);
  assert.equal(result.full, 302);
  assert.equal(result.dropped, 100);
  assert.deepEqual([...result.expanded].sort(), [mac, mini].sort());
  assert.equal(visibleCount(h, result.expanded), result.total);
  // The input set is not changed.
  assert.equal(before.size, 101);
});

test("an expand is refused, with the one-level count, only when the node's own level does not fit", () => {
  const { h } = build(LEVELS, processRows(100));
  const [mac, mini] = h.roots;
  const processes = h.nodes.get(mac).children;
  const before = new Set([mini, ...processes]);
  // A cap of 150: even the machine's own level (202) is over it.
  const result = expandNode(h, before, mac, 150);
  assert.equal(result.outcome, "refused");
  assert.equal(result.total, 202);
  assert.equal(result.expanded, before);
  // With nothing remembered, the count is the plain expand.
  const plain = expandNode(h, new Set([mini]), mac, 150);
  assert.equal(plain.outcome, "refused");
  assert.equal(plain.total, 202);
});

test("a selection inside a collapsed branch is marked on its nearest shown ancestor", () => {
  const { links, h } = build();
  const [mac, ssh, ip, port, pid] = h.endPaths.get(links[0].id)[0];
  const shown = (expanded) => new Set(visibleGraph(h, links, expanded).nodes.map((node) => node.id));
  // Machines only: a PID deep inside is marked on its machine.
  assert.equal(visibleAncestor(h, shown(new Set()), pid), mac);
  // With the machine and process open, the IP level shows and holds the PID.
  assert.equal(visibleAncestor(h, shown(new Set([mac, ssh])), pid), ip);
  assert.equal(visibleAncestor(h, shown(new Set([mac, ssh, ip])), pid), port);
  // A shown node needs no marker, and neither does one that no longer exists.
  assert.equal(visibleAncestor(h, shown(new Set([mac])), ssh), null);
  assert.equal(visibleAncestor(h, shown(new Set()), JSON.stringify(["mac", ["process", "gone"]])), null);
});
