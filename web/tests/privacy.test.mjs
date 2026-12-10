import assert from "node:assert/strict";
import test, { beforeEach } from "node:test";

import { isPrivacyMode, resetPrivacyRegistry, sanitizeWorkbenchPayload } from "../src/privacy.js";

beforeEach(() => resetPrivacyRegistry());

test("privacy mode is explicit and opt-in", () => {
  assert.equal(isPrivacyMode("?privacy=1"), true);
  assert.equal(isPrivacyMode("?privacy=0"), false);
  assert.equal(isPrivacyMode(""), false);
});

test("privacy sanitizer removes capture-specific identifiers without mutating input", () => {
  const source = {
    active_case_id: "case-abc123",
    active_analysis_id: "d24ff712",
    active_case_title: "Customer incident",
    dashboard: {
      top_talkers: [
        { name: "10.1.2.3" },
        { name: "203.0.113.8" },
        { name: "10.1.2.3" },
      ],
      evidence: [{ value: "edge.customer.example", source: "customer-traffic.pcap" }],
      map_flows: [{ ip: "203.0.113.8", city: "Taipei", country: "Taiwan", continent: "Asia" }],
      endpoint_ranking: [{ ip: "198.51.100.33", bytes: 99 }],
      traffic_replay: { events: [{ src: "10.1.2.3", dst: "198.51.100.33", src_scope: "private 10.1.2.3", dst_scope: "public 198.51.100.33", flow_id: "flow-correlation-42" }, { src: "198.51.100.33", dst: "10.1.2.3", flow_id: "flow-correlation-42" }] },
    },
    cases: [{ title: "Executive laptop", notes: [{ content: "Contact analyst@example.com" }] }],
    jobs: [{ name: "customer-traffic.pcap", error: "Read /Users/analyst/private/customer-traffic.pcap" }],
    config: { cfg_vt_key: "top-secret", cfg_home_lat: 25.03, cfg_home_lon: 121.56 },
    ipv6_samples: ["2001:db8::1", "::1", "fe80::a00:27ff:fe4e:66a1", "2001:4860:4860::8888", "::ffff:192.0.2.128", "2001:db8::1"],
    timestamp: "2026-10-13T02:00:00Z",
    free_text: "Address 2001:db8::1. [2001:4860:4860::8888]:443, ::ffff:192.0.2.128/128",
    embedded_ipv6: ["x2001:db8::1", "prefix2001:db8::1"],
    ipv6_urls: ["https://[2001:db8::1]:8443/a?q=one", "http://[::1]/path", "wss://[::ffff:192.0.2.128]:443/socket"],
  };

  const result = sanitizeWorkbenchPayload(source);
  const serialized = JSON.stringify(result);

  for (const sensitive of [
    "case-abc123",
    "d24ff712",
    "Customer incident",
    "10.1.2.3",
    "203.0.113.8",
    "198.51.100.33",
    "flow-correlation-42",
    "edge.customer.example",
    "customer-traffic.pcap",
    "Executive laptop",
    "analyst@example.com",
    "/Users/analyst/private",
    "top-secret",
    "Taipei",
    "Taiwan",
  ]) assert.equal(serialized.includes(sensitive), false, sensitive);

  assert.equal(result.dashboard.top_talkers[0].name, result.dashboard.top_talkers[2].name);
  assert.notEqual(result.dashboard.top_talkers[0].name, result.dashboard.top_talkers[1].name);
  assert.equal(result.config.cfg_home_lat, 0);
  assert.equal(result.config.cfg_home_lon, 0);
  assert.equal(source.dashboard.top_talkers[0].name, "10.1.2.3");
  assert.equal(result.dashboard.traffic_replay.events[0].src, result.dashboard.top_talkers[0].name);
  assert.equal(result.dashboard.traffic_replay.events[0].dst, result.dashboard.endpoint_ranking[0].ip);
  assert.equal(result.dashboard.traffic_replay.events[0].dst.includes("198.51.100.33"), false);
  assert.equal(result.dashboard.traffic_replay.events[0].flow_id, result.dashboard.traffic_replay.events[1].flow_id);
  assert.match(result.dashboard.traffic_replay.events[0].flow_id, /^\[ID \d{2}\]$/);
  assert.equal(result.ipv6_samples[0], result.ipv6_samples[5]);
  assert.match(result.ipv6_samples[0], /^\[IP \d{2}\]$/);
  assert.match(result.ipv6_samples[4], /^\[IP \d{2}\]$/);
  assert.equal(result.timestamp, "2026-10-13T02:00:00Z");
  assert.equal(result.free_text.includes("2001:db8::1"), false);
  assert.equal(result.free_text.includes("2001:4860:4860::8888"), false);
  assert.equal(result.free_text.includes("::ffff:192.0.2.128"), false);
  assert.equal(result.free_text.includes(".0.2.128"), false);
  for (const value of result.embedded_ipv6) {
    assert.match(value, /^\[IP \d{2}\]$/);
    for (const fragment of ["2001:", "db8", "::1"]) assert.equal(value.includes(fragment), false);
  }
  for (const value of result.ipv6_urls) assert.match(value, /^\[URL \d{2}\]$/);
  assert.equal(result.dashboard.traffic_replay.events[0].src_scope.includes("10.1.2.3"), false);
});

test("privacy sanitizer zeroes coordinate pairs so markers cannot plot at true positions", () => {
  const result = sanitizeWorkbenchPayload({
    dashboard: {
      map_flows: [
        { ip: "203.0.113.8", city: "Taipei", coordinates: [121.5654, 25.033], packets: 12 },
        { ip: "198.51.100.33", city: "Berlin", coordinates: [13.405, 52.52], packets: 7 },
      ],
      home: { lat: 25.03, lon: 121.56, city: "Taipei" },
    },
  });
  for (const flow of result.dashboard.map_flows) assert.deepEqual(flow.coordinates, [0, 0]);
  assert.equal(result.dashboard.map_flows[0].packets, 12);
  assert.equal(result.dashboard.home.lat, 0);
  assert.equal(result.dashboard.home.lon, 0);
  assert.equal(JSON.stringify(result).includes("121.5654"), false);
});

test("privacy sanitizer replaces whole capture filenames in saved analyses", () => {
  const result = sanitizeWorkbenchPayload({
    cases: [{ id: "c1", title: "Incident", analyses: [
      { id: "a1", name: "ACME Corp breach.pcap", packet_count: 10 },
      { id: "a2", name: "ACME Corp breach.pcap" },
      { id: "a3", name: "Initech lateral movement.pcapng" },
    ] }],
    jobs: [{ name: "ACME Corp breach.pcap" }],
  });
  const [first, second, third] = result.cases[0].analyses;
  assert.match(first.name, /^\[CAPTURE \d{2}\]$/);
  assert.equal(first.name, second.name);
  assert.notEqual(first.name, third.name);
  assert.equal(first.name, result.jobs[0].name);
  assert.equal(first.packet_count, 10);
  for (const leaked of ["ACME", "Corp", "breach", "Initech", "lateral"]) assert.equal(JSON.stringify(result).includes(leaked), false, leaked);
});

test("privacy sanitizer tokenises case tags, descriptions, and OSINT organizations", () => {
  const result = sanitizeWorkbenchPayload({
    cases: [{ title: "Incident", description: "Finance laptop of Jane Doe", tags: ["acme-finance", "jane-doe", "acme-finance"] }, { title: "Other", description: "", tags: [] }],
    dashboard: {
      osint_rows: [
        { value: "203.0.113.8", organization: "Contoso Hosting Ltd" },
        { value: "203.0.113.9", organization: "Contoso Hosting Ltd" },
        { value: "203.0.113.10", organization: "No organization data" },
      ],
      yara_results: { tags: ["trojan"] },
    },
  });
  const serialized = JSON.stringify(result);
  for (const leaked of ["Jane", "Finance laptop", "acme-finance", "jane-doe", "Contoso"]) assert.equal(serialized.includes(leaked), false, leaked);
  assert.equal(result.cases[0].description, "[CASE DESCRIPTION REDACTED]");
  assert.equal(result.cases[1].description, "");
  assert.match(result.cases[0].tags[0], /^\[TAG \d{2}\]$/);
  assert.equal(result.cases[0].tags[0], result.cases[0].tags[2]);
  assert.notEqual(result.cases[0].tags[0], result.cases[0].tags[1]);
  assert.match(result.dashboard.osint_rows[0].organization, /^\[ORG \d{2}\]$/);
  assert.equal(result.dashboard.osint_rows[0].organization, result.dashboard.osint_rows[1].organization);
  assert.equal(result.dashboard.osint_rows[2].organization, "No organization data");
  assert.deepEqual(result.dashboard.yara_results.tags, ["trojan"]);
});

test("replacement labels stay stable across separate sanitizer calls until reset", () => {
  const dashboard = sanitizeWorkbenchPayload({ dashboard: { top_talkers: [{ name: "10.1.2.3" }, { name: "203.0.113.8" }] } });
  const evidencePage = sanitizeWorkbenchPayload({ items: [{ value: "203.0.113.8" }, { value: "192.0.2.77" }, { value: "10.1.2.3" }] });
  assert.equal(evidencePage.items[0].value, dashboard.dashboard.top_talkers[1].name);
  assert.equal(evidencePage.items[2].value, dashboard.dashboard.top_talkers[0].name);
  assert.equal(new Set([evidencePage.items[0].value, evidencePage.items[1].value, evidencePage.items[2].value]).size, 3);

  resetPrivacyRegistry();
  const afterReset = sanitizeWorkbenchPayload({ items: [{ value: "192.0.2.77" }] });
  assert.equal(afterReset.items[0].value, "[IP 01]");
});

const masked = (text) => sanitizeWorkbenchPayload({ text }).text;

test("privacy sanitizer masks latitude/longitude pairs in free text", () => {
  const cases = [
    ["Beacon to 48.8566, 2.3522 every 60 s.", "Beacon to [COORDINATES] every 60 s."],
    ["Home near 25.05,121.53 (rounded).", "Home near [COORDINATES] (rounded)."],
    ["Endpoint at 48.8566 2.3522 in the report.", "Endpoint at [COORDINATES] in the report."],
    ["lat/lon 48.8566/2.3522", "lat/lon [COORDINATES]"],
    ["Sydney -33.8688, 151.2093", "Sydney [COORDINATES]"],
    ["São Paulo (-23.5505, -46.6333)", "São Paulo ([COORDINATES])"],
    ["GeoJSON order [2.3522, 48.8566]", "GeoJSON order [[COORDINATES]]"],
    ["Signed +48.85, +2.35", "Signed [COORDINATES]"],
    ["48.8566° N, 2.3522° E", "[COORDINATES]"],
    ["48.8566°N 2.3522°E", "[COORDINATES]"],
    ["33.87S 151.21E", "[COORDINATES]"],
    ["N48.8566 E2.3522", "[COORDINATES]"],
    ["Antimeridian 90.00, 180.00 and -90.00, -180.00", "Antimeridian [COORDINATES] and [COORDINATES]"],
    ["Route 40.4168,-3.7038,48.8566,2.3522 end", "Route [COORDINATES],[COORDINATES] end"],
    ["coords:48.85,2.35", "coords:[COORDINATES]"],
  ];
  for (const [input, expected] of cases) assert.equal(masked(input), expected, input);
});

test("privacy sanitizer masks labelled latitude and longitude values in free text", () => {
  assert.equal(
    masked('Saved home {"lat": 25.0478, "lon": 121.5319} for the map.'),
    'Saved home {"lat": [COORDINATES], "lon": [COORDINATES]} for the map.',
  );
  assert.equal(
    masked("Located at latitude 25.05 and longitude 121.53; lng=-3.70."),
    "Located at latitude [COORDINATES] and longitude [COORDINATES]; lng=[COORDINATES].",
  );
});

test("coordinate masking leaves version numbers, byte counts, percentages, timestamps, IPs and ports alone", () => {
  const untouched = [
    // Version numbers.
    "Zeek 6.0.10, Suricata 7.0.11",
    "OpenSSL 3.0.13 / 1.1.1w",
    "TLS 1.2, 1.3 negotiated",
    "Agent v1.25, v2.10",
    "Supported versions 3.11, 3.12",
    "User-Agent Chrome/120.0.6099.109 Safari/537.36",
    // Byte counts.
    "12.50 MB, 3.25 MB transferred",
    "12.50MB 3.25MB",
    "1,234.56 KB / 2,345.67 KB",
    "sent 1,234.56, 2,345.67 bytes",
    "1,048,576 bytes, 2,097,152 bytes",
    // Percentages.
    "CPU 12.50%, 30.25%",
    "share 45.67 % / 12.34 %",
    // Timestamps and durations.
    "2026-12-10T02:00:00.123Z, 2026-12-10T02:00:01.456Z",
    "first 02:00:00.12, last 02:00:01.34",
    "epoch 1733812345.123456 1733812346.654321",
    "window 10.12.2026 11.12.2026",
    "durations 12.34s, 56.78s",
    "durations 12.34 s, 56.78 s",
    "elapsed 45.67 89.01 ms",
    "rates 1.25, 2.50 Mbps; sizes 1.25/2.50 KB; 12.50, 30.25 %",
  ];
  for (const text of untouched) assert.equal(masked(text), text, text);

  // IP addresses and port lists: tokenised as IPs or left alone, never read as coordinates.
  for (const text of [
    "Peers 192.168.1.10, 10.0.0.1 and 203.0.113.7/198.51.100.9",
    "Subnets 10.0.0.1/24, 192.0.2.1/32",
    "ports 443, 8443, 53/udp, 80/tcp 443/tcp",
    "Ports 12345, 23456",
  ]) {
    const result = masked(text);
    assert.equal(result.includes("[COORDINATES]"), false, `${text} → ${result}`);
  }
  assert.equal(masked("ports 443, 8443, 53/udp, 80/tcp 443/tcp"), "ports 443, 8443, 53/udp, 80/tcp 443/tcp");
});

test("coordinate masking reaches nested report narratives and claims but not structured numbers", () => {
  const result = sanitizeWorkbenchPayload({
    dashboard: {
      report: "## Summary\nTraffic to Paris (48.8566, 2.3522) from the home at 25.05, 121.53.",
      llm_report: { summary: "Paris 48.8566, 2.3522", claims: [{ statement: "Beacon to 48.8566/2.3522", evidence: [] }] },
      packets: 128,
      capture_summary: { duration_seconds: 12.34 },
    },
  });
  const serialized = JSON.stringify(result);
  for (const leaked of ["48.8566", "2.3522", "25.05", "121.53"]) assert.equal(serialized.includes(leaked), false, leaked);
  assert.equal(result.dashboard.report, "## Summary\nTraffic to Paris ([COORDINATES]) from the home at [COORDINATES].");
  assert.equal(result.dashboard.llm_report.claims[0].statement, "Beacon to [COORDINATES]");
  assert.equal(result.dashboard.packets, 128);
  assert.equal(result.dashboard.capture_summary.duration_seconds, 12.34);
});
