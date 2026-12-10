import assert from "node:assert/strict";
import test, { beforeEach } from "node:test";

import { NARRATIVE_REDACTED, isPrivacyMode, resetPrivacyRegistry, sanitizeWorkbenchPayload } from "../src/privacy.js";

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

test("privacy sanitizer replaces a whole email address with one token, even when its host looks like a place code", () => {
  const result = sanitizeWorkbenchPayload({
    context: "SMTP MAIL FROM april@lon01.example.org, then april@lon01.example.org again",
    value: "april@lon01.example.org",
  });
  assert.equal(result.context, "SMTP MAIL FROM [EMAIL 01], then [EMAIL 01] again");
  assert.equal(result.value, "[EMAIL 01]");
  for (const leaked of ["april", "lon01", "example.org"]) assert.equal(JSON.stringify(result).includes(leaked), false, leaked);
});

// Synthetic positions written the ways a model or an analyst might write them.
const DECIMAL_SENTENCE = "From 25.0478°N, 121.5319°E packets reached the collector.";
const DEGREES_MINUTES_SENTENCE = "From 25°02.87′N, 121°31.91′E packets reached the collector.";

test("privacy sanitizer withholds report narratives and AI claim text but keeps their structure", () => {
  const source = {
    dashboard: {
      report: `## Summary\n${DECIMAL_SENTENCE}\n${DEGREES_MINUTES_SENTENCE}`,
      llm_report: {
        schema_version: 1, snapshot_id: "snapshot-1", outcome: "resolved", prompted_evidence_count: 2, dropped_claims: 1,
        summary: DECIMAL_SENTENCE,
        claims: [{
          statement: DEGREES_MINUTES_SENTENCE, severity: "high", confidence: "medium", techniques: ["T1071"],
          evidence_ids: ["evidence-1"], evidence: [{ id: "evidence-1", type: "ip", value: "203.0.113.10", investigate_url: "/investigate/evidence" }],
        }],
      },
      packets: 128,
    },
    cases: [{ title: "Incident", analyses: [{ id: "a1", report: DECIMAL_SENTENCE, report_updated_at: "2026-12-10T02:00:00Z" }, { id: "a2", report: "" }] }],
  };
  const result = sanitizeWorkbenchPayload(source);
  const serialized = JSON.stringify(result);
  for (const leaked of ["25.0478", "121.5319", "25°02.87", "121°31.91", "packets reached", "collector"]) {
    assert.equal(serialized.includes(leaked), false, leaked);
  }
  assert.equal(result.dashboard.report, NARRATIVE_REDACTED);
  assert.equal(result.dashboard.llm_report.summary, NARRATIVE_REDACTED);
  assert.equal(result.dashboard.llm_report.claims[0].statement, NARRATIVE_REDACTED);
  assert.equal(result.cases[0].analyses[0].report, NARRATIVE_REDACTED);
  // No narrative stays an empty narrative, so screens can still say none was generated.
  assert.equal(result.cases[0].analyses[1].report, "");
  // Structured data stays: counts, severities, techniques, timestamps, and sanitised citations.
  assert.equal(result.dashboard.packets, 128);
  assert.deepEqual(
    { ...result.dashboard.llm_report, summary: undefined, claims: undefined },
    { schema_version: 1, snapshot_id: "snapshot-1", outcome: "resolved", prompted_evidence_count: 2, dropped_claims: 1, summary: undefined, claims: undefined },
  );
  const [claim] = result.dashboard.llm_report.claims;
  assert.equal(claim.severity, "high");
  assert.equal(claim.confidence, "medium");
  assert.deepEqual(claim.techniques, ["T1071"]);
  assert.match(claim.evidence[0].value, /^\[IP \d{2}\]$/);
  assert.equal(result.cases[0].analyses[0].report_updated_at, "2026-12-10T02:00:00Z");
  assert.equal(source.dashboard.report.includes(DECIMAL_SENTENCE), true, "the input is not changed");
});

test("privacy sanitizer withholds an analyst's suppression reason", () => {
  const result = sanitizeWorkbenchPayload({
    findings: [
      { title: "Beacon", suppression_reason: "Known backup job, see ticket for April's laptop at 25.0478, 121.5319", suppressed: true },
      { title: "Scan", suppression_reason: null, suppressed: false },
    ],
  });
  assert.equal(result.findings[0].suppression_reason, "[REASON REDACTED]");
  assert.equal(result.findings[1].suppression_reason, null);
  assert.equal(result.findings[0].suppressed, true);
});
