import test from "node:test";
import assert from "node:assert/strict";

import {
  clearPerspective,
  defaultPerspective,
  loadPerspective,
  orderKey,
  perspectiveKey,
  sanitizePerspective,
  savePerspective,
} from "../src/features/dashboard/processGraph/perspective.js";

function memoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => void map.set(k, String(v)),
    removeItem: (k) => void map.delete(k),
    map,
  };
}

test("perspectiveKey keeps the machines in their given order", () => {
  assert.equal(perspectiveKey(["a", "b"]), "pcap-hunter.process-map.v1.a:b");
  // Swapping First and Second capture moves each machine to the other side, so it gets its own view.
  assert.equal(perspectiveKey(["b", "a"]), "pcap-hunter.process-map.v1.b:a");
});

test("orderKey skips hidden levels and falls back to machine", () => {
  assert.equal(orderKey(["process", "ip", "port", "pid"], ["port"]), "process>ip>pid");
  assert.equal(orderKey(["process", "ip"], ["process", "ip"]), "machine");
});

test("round trip", () => {
  const storage = memoryStorage();
  const p = defaultPerspective();
  p.order = ["ip", "process", "port", "pid"];
  p.hidden = ["pid"];
  const k = orderKey(p.order, p.hidden);
  p.expanded[k] = ["a", "b"];
  p.positions[k] = { a: { x: 1, y: 2 } };
  savePerspective(storage, "k", p);
  assert.deepEqual(loadPerspective(storage, "k"), p);
  clearPerspective(storage, "k");
  assert.deepEqual(loadPerspective(storage, "k"), defaultPerspective());
});

test("corrupt JSON gives the default", () => {
  const storage = memoryStorage();
  storage.setItem("k", "{not json");
  assert.deepEqual(loadPerspective(storage, "k"), defaultPerspective());
});

test("order is sanitized", () => {
  assert.deepEqual(sanitizePerspective({ order: ["pid", "bogus", "pid"] }).order, ["pid", "process", "ip", "port"]);
});

test("stored order and node keys cannot override object prototypes", () => {
  const storage = memoryStorage();
  storage.setItem("k", '{"expanded":{"__proto__":["a"]},"positions":{"__proto__":{"process>ip>port>pid":{"x":1,"y":2}}}}');
  const view = loadPerspective(storage, "k");
  assert.equal(view.positions["process>ip>port>pid"], undefined);
  assert.deepEqual(view, defaultPerspective());

  for (const key of ["__proto__", "prototype", "constructor"]) {
    const point = { x: 3, y: 4 };
    const cleaned = sanitizePerspective({
      expanded: { [key]: ["bad"], machine: ["ok"] },
      positions: { [key]: { bad: point }, machine: { [key]: point, ok: point } },
    });
    assert.deepEqual(cleaned.expanded, { machine: ["ok"] });
    assert.deepEqual(cleaned.positions, { machine: { ok: point } });
  }
});

test("non-finite positions are dropped", () => {
  const p = sanitizePerspective({ positions: { k: { a: { x: NaN, y: 1 }, b: { x: 3, y: 4 } } } });
  assert.deepEqual(p.positions.k, { b: { x: 3, y: 4 } });
});

test("throwing storage does not throw", () => {
  const boom = () => {
    throw new Error("denied");
  };
  const storage = { getItem: boom, setItem: boom, removeItem: boom };
  assert.deepEqual(loadPerspective(storage, "k"), defaultPerspective());
  assert.doesNotThrow(() => savePerspective(storage, "k", defaultPerspective()));
  assert.doesNotThrow(() => clearPerspective(storage, "k"));
});

test("positions trimmed to 2000 per key and 8 keys", () => {
  const big = {};
  for (let i = 0; i < 2500; i += 1) big[`n${i}`] = { x: i, y: i };
  const many = { k: big };
  for (let i = 0; i < 12; i += 1) many[`o${i}`] = { a: { x: 1, y: 1 } };
  const p = sanitizePerspective({ positions: many });
  assert.equal(Object.keys(p.positions.k).length, 2000);
  assert.equal(Object.keys(p.positions).length, 8);
});
