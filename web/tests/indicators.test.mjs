import assert from "node:assert/strict";
import test from "node:test";

import { collectIndicatorContext, inferIndicatorType, isPrivateAddress, mergeIndicatorFlows } from "../src/lib/indicators.js";

test("indicator types are inferred from bare values", () => {
  assert.equal(inferIndicatorType("203.0.113.10"), "ip");
  assert.equal(inferIndicatorType("2001:db8::1"), "ip");
  assert.equal(inferIndicatorType("c2.example.test"), "domain");
  assert.equal(inferIndicatorType("d41d8cd98f00b204e9800998ecf8427e"), "hash");
  assert.equal(inferIndicatorType("not an indicator"), "indicator");
  assert.equal(inferIndicatorType(""), "");
});

test("private ranges are recognised", () => {
  for (const ip of ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "fe80::1", "fd00::1"]) {
    assert.equal(isPrivateAddress(ip), true, ip);
  }
  for (const ip of ["8.8.8.8", "172.32.0.1", "203.0.113.10", "2001:db8::1"]) {
    assert.equal(isPrivateAddress(ip), false, ip);
  }
});

test("indicator context uses production dashboard row shapes", () => {
  const dashboard = {
    map_flows: [{ ip: "203.0.113.10", city: "Paris", country: "France", packets: 40, byte_count: 4800, protocols: ["TCP"] }],
    endpoint_ranking: [{ ip: "203.0.113.10", bytes: 4800, packets: 40, flow_count: 2, sent_bytes: 800, received_bytes: 4000 }],
    osint_rows: [{ value: "203.0.113.10", hostname: "edge.example.test", kind: "IP", verdict: "Malicious", organization: "Example", score: 0.9 }],
    evidence: [{ value: "203.0.113.10", hostname: "edge.example.test", type: "IP", status: "High" }],
    attack_timeline: [
      { timestamp: "2026-07-14 08:16:06+00:00", time_observed: true, event_type: "c2_beacon", description: "C2 beaconing to 203.0.113.10:443", severity: 3, severity_label: "high", source_ip: "10.0.0.8", dest_ip: "203.0.113.10", iocs: ["203.0.113.10"] },
      { timestamp: "", time_observed: false, event_type: "dns", description: "unrelated", severity: 1, source_ip: "10.0.0.9", dest_ip: "10.0.0.1" },
    ],
    traffic_replay: { events: [
      { src: "10.0.0.8", dst: "203.0.113.10", sampled_length: 60 },
      { src: "203.0.113.10", dst: "10.0.0.8", sampled_length: 1500 },
      { src: "203.0.113.10", dst: "10.0.0.9", sampled_length: 40 },
    ] },
    dns_analysis: { top_queried: [{ domain: "c2.example.test", count: 7 }], dga_detections: [] },
  };
  const context = collectIndicatorContext(dashboard, "203.0.113.10");
  assert.equal(context.location.city, "Paris");
  assert.equal(context.volume.sent_bytes, 800);
  assert.equal(context.osint.verdict, "Malicious");
  assert.equal(context.hostname, "edge.example.test");
  assert.deepEqual(context.detections.map((event) => [event.type, event.severity]), [["c2 beacon", "High"]]);
  assert.deepEqual(context.topPeers, [{ ip: "10.0.0.8", bytes: 1560 }, { ip: "10.0.0.9", bytes: 40 }]);
  assert.equal(collectIndicatorContext(dashboard, "c2.example.test").dns.queried.count, 7);
  assert.equal(collectIndicatorContext({}, "x").location, null);
});

test("flow pages merge without duplicates, busiest first", () => {
  const merged = mergeIndicatorFlows(
    [{ id: "a", bytes: 10, count: 1 }, { id: "b", bytes: 500, count: 3 }],
    [{ id: "b", bytes: 500, count: 3 }, { id: "c", bytes: null, count: 9 }],
  );
  assert.deepEqual(merged.map((row) => row.id), ["b", "a", "c"]);
  assert.equal(mergeIndicatorFlows([{ id: "a" }, { id: "b" }], [], 1).length, 1);
});
