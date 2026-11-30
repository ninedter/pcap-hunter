import assert from "node:assert/strict";
import test from "node:test";

import { lineageQueryFromRecord } from "../src/lib/lineage.js";

test("a saved flow becomes addresses, ports, and a time window", () => {
  const built = lineageQueryFromRecord({
    src: "10.0.0.5",
    dst: "203.0.113.9",
    sport: "50000",
    dport: 4444,
    proto: "TCP",
    first_ts: 1700000000.5,
    last_ts: 1700000001,
  });
  assert.deepEqual(built.query, {
    src: "10.0.0.5",
    dst: "203.0.113.9",
    proto: "tcp",
    sport: 50000,
    dport: 4444,
    t0: 1700000000.5,
    t1: 1700000001,
  });
  assert.equal(built.canExport, true);
});

test("frame numbers and a zeek uid are copied only when they are valid tokens", () => {
  const built = lineageQueryFromRecord({
    src: "1.2.3.4 && frame",
    frames: [3, 1, true, 0, 2, 2],
    evidence: [{ source: "zeek.conn", uid: "Cabc123", frames: [] }],
  });
  assert.deepEqual(built.query, {
    frames: [3, 1, 2],
    uid: "Cabc123",
    log: "conn.log",
  });
  assert.equal(built.canExport, true);
});

test("a uid without a known log, or a row with no validated fields, is not a filter", () => {
  assert.equal(lineageQueryFromRecord({ uid: "bad uid", src: "not an ip" }), null);
  assert.equal(lineageQueryFromRecord({ uid: "Cabc123" }), null);
  assert.equal(lineageQueryFromRecord({ notice: "hidden" }), null);
});

test("a saved detector evidence row uses the first context record that has a validated ref", () => {
  const detection = {
    domain: "www.xkqjzvbnmwpl.com",
    score: 0.91,
    entropy: 4.2,
    evidence: [
      {
        source: "zeek.dns",
        uid: "D00",
        frames: [],
        t0: 10,
        t1: 10,
        src: "10.0.0.5",
        dst: "10.0.0.1",
      },
    ],
  };
  const built = lineageQueryFromRecord({
    schema_version: 1,
    id: "ev1",
    analysis_id: "an1",
    snapshot_id: "snap1",
    source_artifact_sha256: null,
    investigate_url: "/investigate",
    type: "dns",
    value: "dga_detections",
    context: [{ domain: "no-uid.example", score: 0.2 }, detection],
    severity: "observed",
  });
  assert.equal(built.query.uid, "D00");
  assert.equal(built.query.log, "dns.log");
  assert.equal(built.query.src, "10.0.0.5");
  assert.equal(built.query.dst, "10.0.0.1");
  assert.equal(built.canExport, true);
});

test("chunked detector context is read from data, and a string context is not a filter", () => {
  const built = lineageQueryFromRecord({
    type: "beacon",
    value: "records",
    severity: "observed",
    context: {
      locator: "0",
      data: {
        src: "10.0.0.5",
        dst: "203.0.113.9",
        dport: 4444,
        proto: "tcp",
        sport: null,
        evidence: [{ source: "zeek.conn", uid: "Cflow", frames: [4], t0: 10, t1: 12 }],
      },
    },
  });
  assert.equal(built.query.uid, "Cflow");
  assert.equal(built.query.log, "conn.log");
  assert.deepEqual(built.query.frames, [4]);
  assert.equal(built.query.src, "10.0.0.5");
  assert.equal(built.canExport, true);
  assert.equal(
    lineageQueryFromRecord({ type: "ip", value: "10.0.0.5 && frame", context: "Extracted from PCAP", severity: "observed" }),
    null,
  );
});

test("dns evidence keeps the uid one-liner and does not invent a display filter", () => {
  const built = lineageQueryFromRecord({
    evidence: [{ source: "zeek.dns", uid: "D00", t0: 10, t1: 10, src: "10.0.0.5", dst: "10.0.0.1" }],
  });
  assert.equal(built.query.log, "dns.log");
  assert.equal(built.query.uid, "D00");
  assert.equal(built.query.t0, 10);
  assert.equal(built.canExport, true);
});
