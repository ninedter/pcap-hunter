import test from "node:test";
import assert from "node:assert/strict";

import {
  MAX_SAVED_VIEWS,
  clearPerspective,
  defaultPerspective,
  loadPerspective,
  orderKey,
  perspectiveKey,
  sanitizePerspective,
  savePerspective,
  touchView,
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

const INDEX = "pcap-hunter.process-map-index.v1";
/** A Web Storage stand-in that can list its keys, like sessionStorage. */
function listingStorage(limit = Infinity) {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => {
      const size = [...map].reduce((sum, [key, value]) => sum + (key === k ? 0 : value.length), 0) + String(v).length;
      if (size > limit) throw Object.assign(new Error("full"), { name: "QuotaExceededError" });
      map.set(k, String(v));
    },
    removeItem: (k) => void map.delete(k),
    key: (i) => [...map.keys()][i] ?? null,
    get length() {
      return map.size;
    },
    map,
  };
}
const views = (storage) => [...storage.map.keys()].filter((k) => k.startsWith("pcap-hunter.process-map.v1."));
const pair = (i) => perspectiveKey([`left-${i}`, `right-${i}`]);

test("saved views are capped per tab, evicting the least recently used", () => {
  const storage = listingStorage();
  assert.equal(MAX_SAVED_VIEWS, 20);
  for (let i = 0; i < MAX_SAVED_VIEWS; i += 1) savePerspective(storage, pair(i), defaultPerspective());
  assert.equal(views(storage).length, MAX_SAVED_VIEWS);
  // Opening the oldest view makes it the most recent, so the next save evicts the second oldest instead.
  touchView(storage, pair(0));
  savePerspective(storage, pair(MAX_SAVED_VIEWS), defaultPerspective());
  assert.equal(views(storage).length, MAX_SAVED_VIEWS);
  assert.notEqual(storage.getItem(pair(0)), null);
  assert.equal(storage.getItem(pair(1)), null);
  assert.deepEqual(JSON.parse(storage.getItem(INDEX)).slice(0, 2), [pair(MAX_SAVED_VIEWS), pair(0)]);
});

test("views saved before the index existed count as the oldest and are pruned to the cap", () => {
  const storage = listingStorage();
  for (let i = 0; i < 30; i += 1) storage.setItem(pair(i), JSON.stringify(defaultPerspective()));
  storage.setItem("unrelated", "kept");
  savePerspective(storage, pair(99), defaultPerspective());
  assert.equal(views(storage).length, MAX_SAVED_VIEWS);
  assert.notEqual(storage.getItem(pair(99)), null);
  assert.equal(storage.getItem("unrelated"), "kept");
  // The index never counts as a view.
  assert.equal(views(storage).includes(INDEX), false);
});

test("opening a view that was never saved does not add it, and clearing one removes it from the index", () => {
  const storage = listingStorage();
  touchView(storage, pair(1));
  assert.deepEqual(JSON.parse(storage.getItem(INDEX)), []);
  savePerspective(storage, pair(1), defaultPerspective());
  savePerspective(storage, pair(2), defaultPerspective());
  clearPerspective(storage, pair(1));
  assert.deepEqual(JSON.parse(storage.getItem(INDEX)), [pair(2)]);
  // A damaged index is rebuilt from the stored views.
  storage.setItem(INDEX, "{oops");
  touchView(storage, pair(2));
  assert.deepEqual(JSON.parse(storage.getItem(INDEX)), [pair(2)]);
});

test("a full storage evicts the least recently used views to save the current one", () => {
  const view = JSON.stringify(defaultPerspective());
  // Room for three views and the index.
  const storage = listingStorage(view.length * 3 + 200);
  for (let i = 0; i < 3; i += 1) savePerspective(storage, pair(i), defaultPerspective());
  assert.equal(views(storage).length, 3);
  savePerspective(storage, pair(3), defaultPerspective());
  assert.notEqual(storage.getItem(pair(3)), null);
  assert.equal(storage.getItem(pair(0)), null);
  assert.notEqual(storage.getItem(pair(2)), null);
});

test("a storage that refuses for another reason keeps every other view", () => {
  const storage = listingStorage();
  savePerspective(storage, pair(0), defaultPerspective());
  const refuse = storage.setItem;
  storage.setItem = () => {
    throw Object.assign(new Error("denied"), { name: "SecurityError" });
  };
  assert.doesNotThrow(() => savePerspective(storage, pair(1), defaultPerspective()));
  storage.setItem = refuse;
  assert.notEqual(storage.getItem(pair(0)), null);
  assert.doesNotThrow(() => touchView({ getItem: () => { throw new Error("x"); } }, pair(0)));
});

test("pruning never removes a key that is not a saved view, even when the index names it", () => {
  const foreign = "pcap-hunter:last-subpages";
  const listed = Array.from({ length: MAX_SAVED_VIEWS }, (_, i) => pair(i));
  const seed = (storage) => {
    for (const key of listed) storage.setItem(key, JSON.stringify(defaultPerspective()));
    storage.setItem(foreign, '{"investigate":"traffic"}');
    // A damaged or hostile index that lists 20 views plus a foreign key, the foreign key last (the oldest).
    storage.setItem(INDEX, JSON.stringify([...listed, foreign]));
  };

  // touchView with one more view than the cap evicts the oldest view, not the foreign key.
  const touched = listingStorage();
  seed(touched);
  touched.setItem(pair(99), JSON.stringify(defaultPerspective()));
  touchView(touched, pair(99));
  assert.equal(touched.getItem(foreign), '{"investigate":"traffic"}');
  assert.equal(views(touched).length, MAX_SAVED_VIEWS);
  assert.equal(touched.getItem(pair(MAX_SAVED_VIEWS - 1)), null);
  assert.equal(JSON.parse(touched.getItem(INDEX)).includes(foreign), false);

  // A quota eviction removes views only, oldest first, and leaves the foreign key in place.
  const view = JSON.stringify(defaultPerspective());
  const full = listingStorage(Infinity);
  seed(full);
  const used = [...full.map].reduce((sum, [, value]) => sum + value.length, 0);
  // Room for everything already there plus one more view only once two views have gone.
  full.setItem = ((set, limit) => (k, v) => {
    const size = [...full.map].reduce((sum, [key, value]) => sum + (key === k ? 0 : value.length), 0) + String(v).length;
    if (size > limit) throw Object.assign(new Error("full"), { name: "QuotaExceededError" });
    set(k, v);
  })((k, v) => full.map.set(k, String(v)), used + view.length - 2 * view.length);
  savePerspective(full, pair(99), defaultPerspective());
  assert.equal(full.getItem(foreign), '{"investigate":"traffic"}');
  assert.notEqual(full.getItem(pair(99)), null);
  assert.equal(full.getItem(pair(MAX_SAVED_VIEWS - 1)), null);
  assert.equal(full.getItem(pair(MAX_SAVED_VIEWS - 2)), null);
  assert.notEqual(full.getItem(pair(0)), null);
});
