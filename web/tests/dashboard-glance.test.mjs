import assert from "node:assert/strict";
import test from "node:test";

import { OTHER_PROTOCOLS, describeCaptureWindow, formatCaptureDuration, summarizeCountries, summarizeHosts, summarizeProtocolMix } from "../src/dashboardGlance.js";

test("protocol mix keeps the busiest protocols, folds the rest into Other, and reuses flow colours", () => {
  const distribution = [
    { name: "DATA", bytes: 700, packets: 1, flow_count: 1, percent: 70 },
    { name: "TLS", bytes: 100 },
    { name: "DNS", bytes: 80 },
    { name: "QUIC", bytes: 60 },
    { name: "HTTP", bytes: 40 },
    { name: "SSH", bytes: 15 },
    { name: "NTP", bytes: 5 },
    { name: "EMPTY", bytes: 0 },
  ];
  const mix = summarizeProtocolMix(distribution, [{ name: "TLS", color: "#123456" }]);
  assert.equal(mix.total, 1000);
  assert.deepEqual(mix.items.map((item) => item.name), ["DATA", "TLS", "DNS", "QUIC", "HTTP", OTHER_PROTOCOLS]);
  assert.equal(mix.items[1].color, "#123456");
  assert.equal(mix.items.at(-1).bytes, 20);
  assert.equal(Math.round(mix.items.reduce((sum, item) => sum + item.percent, 0)), 100);
  assert.deepEqual(summarizeProtocolMix([], []), { total: 0, items: [] });
});

test("protocol mix never gives two listed protocols the same colour when the shared palette wraps", () => {
  // app/web/state.py::_protocol_rows cycles five colours by flow-count rank, so with
  // more than five protocols the shared colours repeat (br0.pcap: DATA and UNKNOWN
  // both green, NBSS and TDS both slate).
  const SERIES = ["#2b8de0", "#7d46c8", "#2fac55", "#f3aa35", "#5f6f89"];
  const byFlowCount = ["TCP", "UDP", "DATA", "DNS", "NBSS", "TLS", "QUIC", "UNKNOWN", "SSDP", "TDS"];
  const shared = byFlowCount.map((name, index) => ({ name, value: 100 - index, color: SERIES[index % SERIES.length] }));
  const mix = summarizeProtocolMix(
    [
      { name: "DATA", bytes: 870 },
      { name: "NBSS", bytes: 43 },
      { name: "TLS", bytes: 31 },
      { name: "UNKNOWN", bytes: 15 },
      { name: "TDS", bytes: 13 },
      { name: "SSDP", bytes: 28 },
    ],
    shared,
  );
  const colors = mix.items.map((item) => item.color);
  assert.equal(new Set(colors).size, colors.length, `duplicate colours: ${colors.join(", ")}`);
  // The busiest protocols keep the colour the Investigate charts give them.
  assert.equal(mix.items[0].color, "#2fac55");
  assert.equal(mix.items[1].color, "#5f6f89");
});

test("countries aggregate mapped destinations by packets and count distinct endpoints", () => {
  const rows = summarizeCountries([
    { ip: "1.1.1.1", country: "Australia", packets: 10, byte_count: 100 },
    { ip: "1.0.0.1", country: "Australia", packets: 5, byte_count: 50 },
    { ip: "8.8.8.8", country: "United States", packets: 30, byte_count: 900 },
    { ip: "9.9.9.9", country: "", packets: 1 },
  ]);
  assert.deepEqual(rows[0], { country: "United States", packets: 30, bytes: 900, endpoints: 1 });
  assert.deepEqual(rows[1], { country: "Australia", packets: 15, bytes: 150, endpoints: 2 });
  assert.equal(rows[2].country, "Unknown location");
});

test("hosts report their sent and received share of their own traffic", () => {
  const [host, quiet] = summarizeHosts([
    { ip: "10.0.0.5", bytes: 1000, sent_bytes: 250, received_bytes: 750 },
    { ip: "10.0.0.6", bytes: 0 },
    { bytes: 5 },
  ]);
  assert.equal(host.sentPercent, 25);
  assert.equal(host.receivedPercent, 75);
  assert.equal(quiet.sentPercent, 0);
  assert.equal(summarizeHosts([{ bytes: 5 }]).length, 0);
});

test("capture window text adapts its unit and tolerates missing timestamps", () => {
  // A non-breaking space keeps the unit on the number's line at 390 px.
  assert.equal(formatCaptureDuration(54), "54\u00a0s");
  assert.equal(formatCaptureDuration(600), "10\u00a0min");
  assert.equal(formatCaptureDuration(7200), "2\u00a0h");
  assert.equal(formatCaptureDuration(259200), "3\u00a0days");
  assert.equal(formatCaptureDuration(-1), "");
  assert.equal(describeCaptureWindow({}), "");
  assert.match(describeCaptureWindow({ first_seen: 1_700_000_000, last_seen: 1_700_000_094, duration_seconds: 94 }), / – .* · 94\u00a0s$/);
});
