import assert from "node:assert/strict";
import test from "node:test";

import { lineageQueriesFromRecord, lineageQueryFromRecord } from "../src/lib/lineage.js";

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

test("a saved TLS flow keeps layer-four ports and labels the frame sample", () => {
  const built = lineageQueryFromRecord({
    proto: "tls", src: "10.0.0.5", dst: "203.0.113.9", sport: "50000", dport: "443",
    first_ts: 1700000000, last_ts: 1700000001,
    lineage: { schema_version: 1, transport: "tcp", uid: "Craw", frames: [2, 5], frames_sampled: true },
  });
  assert.deepEqual(built.query, {
    src: "10.0.0.5", dst: "203.0.113.9", proto: "tcp", sport: 50000, dport: 443,
    t0: 1700000000, t1: 1700000001, frames: [2, 5], log: "conn.log", uid: "Craw",
  });
  assert.equal(built.framesSampled, true);
});

test("each file UID remains selectable and keeps its own time and endpoints", () => {
  const selections = lineageQueriesFromRecord({ context: { locator: "/0", data: {
    evidence_sampled: true,
    evidence: [
      { source: "zeek.files", uid: "C1", t0: 1, t1: 1, src: "192.0.2.1" },
      { source: "zeek.files", uid: "C2", t0: 2, t1: 2, src: "192.0.2.2" },
    ],
  } } });
  assert.deepEqual(selections.map(({ query }) => [query.log, query.uid, query.src, query.t0]), [
    ["files.log", "C1", "192.0.2.1", 1], ["files.log", "C2", "192.0.2.2", 2],
  ]);
  assert.ok(selections.every(({ evidenceSampled }) => evidenceSampled));
  const chunked = lineageQueryFromRecord({ type: "files", context: { locator: "/0/conn_uids/2", data: "C3" } });
  assert.deepEqual(chunked.query, { log: "files.log", uid: "C3" });
  assert.equal(chunked.canExport, false);
});

test("saved file inventory exposes UID-only links outside the detailed sample", () => {
  const selections = lineageQueriesFromRecord({ type: "files", context: [{
    conn_uids: ["C1", "C2", "C2", "invalid uid"], evidence_sampled: true,
    evidence: [{ source: "zeek.files", uid: "C1", t0: 1, t1: 1 }],
  }] });
  assert.deepEqual(selections.map(({ query, canExport }) => [query.log, query.uid, canExport]), [
    ["files.log", "C1", true], ["files.log", "C2", false],
  ]);
  assert.ok(selections.every(({ evidenceSampled }) => evidenceSampled));
});
