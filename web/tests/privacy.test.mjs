import assert from "node:assert/strict";
import test, { beforeEach } from "node:test";

import { NARRATIVE_REDACTED, isPrivacyMode, resetPrivacyRegistry, sanitizeWorkbenchPayload } from "../src/privacy.js";
import {
  CUSTOM_META_KEY, FREE_TEXT_DISPOSITION, FREE_TEXT_FRAGMENTS, HTTP_ALERT_NAMES, REPRO_META_NUMBERS, REPRO_META_TEXT, isPart,
  numberDifferences, qualifiedName, qualifiedString, qualifiedTag, reassemble, savedEvidence, savedRepros, savedYaraIds, total,
} from "./helpers/saved-evidence.mjs";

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
      yara_results: { results: [{ matches: [{ rule_name: "Site_Trojan", rule_tags: ["trojan"] }] }] },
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
  assert.deepEqual(result.dashboard.yara_results.results[0].matches[0].rule_tags, ["trojan"]);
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

// The re-review's synthetic analyst note and custom YARA rule description.
const TECHNIQUE_NOTE = "Private technique memo near 25.05, 121.53.";
const RULE_DESCRIPTION = "Local rule description near 48.8566, 2.3522.";
const RULE_TEXT_FRAGMENTS = ["Private technique memo", "25.05", "121.53", "Local rule description", "48.8566", "2.3522"];

function savedTechnique(overrides = {}) {
  return {
    technique_id: "T1071.001", technique_name: "Web Protocols", tactic: "command-and-control", confidence: 0.7,
    evidence: ["Beaconing detected with score 0.91 to 203.0.113.10 over TLS"], analytic_id: null,
    data_components: ["Network Traffic Flow"], limitations: ["Network evidence only."], references: [],
    disposition: "confirmed", analyst_note: TECHNIQUE_NOTE, ...overrides,
  };
}

function savedYaraMatch(meta = { description: RULE_DESCRIPTION, author: "Site analyst", site_contact_note: "Call the Paris office", severity: 3, active: true }) {
  return {
    rule_name: "Local_Beacon_Config", rule_tags: ["suspicious", "local"], meta,
    strings: [{ offset: 12, identifier: "$cfg", data: "6265616b6f6e" }], file_path: "/srv/carved/payload.bin", file_hash: "",
  };
}

function expectNoRuleText(value, label) {
  const serialized = JSON.stringify(value);
  for (const fragment of [...RULE_TEXT_FRAGMENTS, "Site analyst", "site_contact_note", "Paris office"]) {
    assert.equal(serialized.includes(fragment), false, `${label} contains ${fragment}`);
  }
}

test("privacy sanitizer withholds an ATT&CK analyst note but keeps the technique's ID, disposition and confidence", () => {
  const source = { dashboard: { attack_mapping: { overall_severity: "high", techniques: [savedTechnique(), savedTechnique({ technique_id: "T1041", analyst_note: "" })] } } };
  const result = sanitizeWorkbenchPayload(source);
  expectNoRuleText(result, "sanitised mapping");
  const [noted, blank] = result.dashboard.attack_mapping.techniques;
  assert.equal(noted.analyst_note, "[NOTE REDACTED]");
  assert.equal(blank.analyst_note, "", "an empty note stays empty");
  assert.deepEqual(
    { id: noted.technique_id, name: noted.technique_name, tactic: noted.tactic, disposition: noted.disposition, confidence: noted.confidence },
    { id: "T1071.001", name: "Web Protocols", tactic: "command-and-control", disposition: "confirmed", confidence: 0.7 },
  );
  assert.equal(source.dashboard.attack_mapping.techniques[0].analyst_note, TECHNIQUE_NOTE, "the input is not changed");
});

test("privacy sanitizer keeps only the three analyst dispositions the workbench offers", () => {
  const result = sanitizeWorkbenchPayload({ attack_mapping: { techniques: [
    savedTechnique({ disposition: "unreviewed" }), savedTechnique({ disposition: "dismissed" }),
    savedTechnique({ disposition: "Confirmed by April near 25.05, 121.53" }),
  ] } });
  assert.deepEqual(result.attack_mapping.techniques.map((item) => item.disposition), ["unreviewed", "dismissed", "[DISPOSITION REDACTED]"]);
  // The same hypothesis saved as an evidence record, where no `techniques` key names it.
  const evidence = sanitizeWorkbenchPayload({ items: [{ type: "attack_mapping", value: "techniques", context: [savedTechnique({ disposition: "Seen by April" })] }] });
  assert.equal(evidence.items[0].context[0].disposition, "[DISPOSITION REDACTED]");
});

test("privacy sanitizer withholds YARA rule metadata, custom keys included, but keeps the rule name, tags and match counts", () => {
  const source = { dashboard: { yara_issues: 1, yara_results: {
    scanned: 2, matched: 1, rule_count: 4, by_severity: { high: 1, clean: 1 },
    results: [
      { file_path: "/srv/carved/payload.bin", severity: "high", has_matches: true, matches: [savedYaraMatch(), savedYaraMatch({})] },
      { file_path: "/srv/carved/clean.bin", severity: "clean", has_matches: false, matches: [] },
    ],
  } } };
  const result = sanitizeWorkbenchPayload(source);
  expectNoRuleText(result, "sanitised YARA results");
  const yara = result.dashboard.yara_results;
  const [withMeta, withoutMeta] = yara.results[0].matches;
  assert.equal(withMeta.meta, "[RULE METADATA REDACTED]");
  assert.deepEqual(withoutMeta.meta, {}, "a rule without metadata stays without metadata");
  assert.equal(withMeta.rule_name, "Local_Beacon_Config");
  assert.deepEqual(withMeta.rule_tags, ["suspicious", "local"]);
  assert.equal(withMeta.strings[0].identifier, "$cfg");
  assert.deepEqual(
    { scanned: yara.scanned, matched: yara.matched, rules: yara.rule_count, matches: yara.results[0].matches.length, by_severity: yara.by_severity },
    { scanned: 2, matched: 1, rules: 4, matches: 2, by_severity: { high: 1, clean: 1 } },
  );
  assert.equal(result.dashboard.yara_issues, 1);
  assert.equal(source.dashboard.yara_results.results[0].matches[0].meta.description, RULE_DESCRIPTION, "the input is not changed");
});

test("privacy sanitizer withholds the note and rule metadata in saved evidence records, whole or split into parts", () => {
  const record = (type, value, context) => ({ schema_version: 1, id: `${type}-${value}`, type, value, context, severity: "observed" });
  const yaraResult = { file_path: "/srv/carved/payload.bin", severity: "high", matches: [savedYaraMatch()] };
  const longNote = `${TECHNIQUE_NOTE} ${"More detail. ".repeat(4)}`;
  const page = { items: [
    record("attack_mapping", "techniques", [savedTechnique()]),
    record("yara", "results", [yaraResult]),
    // Oversized detector data is saved as parts, each addressed by a JSON Pointer locator.
    record("attack_mapping", "techniques", { locator: "/0/analyst_note", data: { text_fragment: longNote, part: 1, parts: 2 } }),
    record("attack_mapping", "techniques", { locator: "/0", data: savedTechnique() }),
    record("yara", "results", { locator: "/0/matches/0/meta/description", data: RULE_DESCRIPTION }),
    record("yara", "results", { locator: "/0/matches/0/meta", data: savedYaraMatch().meta }),
    record("yara", "results", { locator: "/0/matches", data: [savedYaraMatch()] }),
    record("yara", "results", { locator: "/0/matches/0/meta/site_contact_note", data: "Call the Paris office" }),
  ] };
  const result = sanitizeWorkbenchPayload(page);
  expectNoRuleText(result, "sanitised evidence page");
  const contexts = result.items.map((item) => item.context);
  assert.equal(contexts[0][0].analyst_note, "[NOTE REDACTED]");
  assert.equal(contexts[1][0].matches[0].meta, "[RULE METADATA REDACTED]");
  assert.equal(contexts[1][0].matches[0].rule_name, "Local_Beacon_Config");
  assert.deepEqual(contexts[2].data, { text_fragment: "[NOTE REDACTED]", part: 1, parts: 2 });
  assert.equal(contexts[3].data.analyst_note, "[NOTE REDACTED]");
  assert.equal(contexts[3].data.technique_id, "T1071.001");
  assert.equal(contexts[4].data, "[RULE METADATA REDACTED]");
  assert.equal(contexts[5].data, "[RULE METADATA REDACTED]");
  assert.equal(contexts[6].data[0].meta, "[RULE METADATA REDACTED]");
  assert.deepEqual(contexts[6].data[0].rule_tags, ["suspicious", "local"]);
  // A locator into the metadata names the rule author's key, so it stops at the withheld block.
  assert.equal(contexts[7].data, "[RULE METADATA REDACTED]");
  assert.equal(contexts[7].locator, "/0/matches/0/meta");
  assert.equal(contexts[4].locator, "/0/matches/0/meta");
});

test("privacy sanitizer leaves other metadata, such as the traffic replay's, untouched", () => {
  const meta = { coverage: "sampled", returned_event_count: 40, truncated: false };
  const result = sanitizeWorkbenchPayload({ dashboard: { traffic_replay: { events: [], meta } } });
  assert.deepEqual(result.dashboard.traffic_replay.meta, meta);
});

// Saved evidence records, whole and split into parts: one decision by position in the saved schema.

const record = (type, value, context) => ({ schema_version: 1, id: "0f1e2d3c4b5a69788796a5b4c3d2e1f0", type, value, context, severity: "observed" });
const contextOf = (type, value, context) => sanitizeWorkbenchPayload({ items: [record(type, value, context)] }).items[0];

function expectNoFreeText(value, label) {
  const serialized = JSON.stringify(value);
  for (const fragment of FREE_TEXT_FRAGMENTS) assert.equal(serialized.includes(fragment), false, `${label} contains ${fragment}`);
}

test("the saved-evidence fixture really carries the free text, whole and split", () => {
  const { whole, split } = savedEvidence();
  for (const [label, saved] of [["whole", whole], ["split", split]]) {
    const serialized = JSON.stringify(saved.evidence);
    assert.ok(serialized.includes(FREE_TEXT_DISPOSITION), `${label} disposition`);
    assert.ok(serialized.includes("43.60, 1.44"), `${label} metadata key`);
  }
  const locators = split.evidence.filter((item) => isPart(item.context)).map((item) => item.context.locator);
  assert.ok(locators.includes("/0/disposition"));
  assert.ok(locators.includes("/0/matches/0/meta/handover~1site 43.60, 1.44"));
  assert.equal(whole.evidence.some((item) => isPart(item.context)), false);
});

test("privacy sanitizer withholds a split-off disposition and a metadata key in the locator", () => {
  const { split } = savedEvidence();
  const result = sanitizeWorkbenchPayload({ items: split.evidence });
  expectNoFreeText(result, "sanitised split evidence");
  const parts = result.items.filter((item) => isPart(item.context));
  const at = (type, locator) => parts.filter((item) => item.type === type && item.context.locator === locator).map((item) => item.context.data);
  assert.deepEqual(at("attack_mapping", "/0/disposition"), ["[DISPOSITION REDACTED]"]);
  assert.deepEqual(at("attack_mapping", "/1/disposition"), ["confirmed"], "a disposition the workbench offers stays");
  assert.deepEqual(at("attack_mapping", "/0/technique_id"), ["T1071.001"]);
  assert.deepEqual(at("attack_mapping", "/0/confidence"), [0.7]);
  // Every part of the rule metadata is addressed at the block, never at the author's key.
  const meta = at("yara", "/0/matches/0/meta");
  assert.equal(meta.length, 6);
  assert.deepEqual([...new Set(meta)], ["[RULE METADATA REDACTED]"]);
  assert.deepEqual(at("yara", "/0/matches/0/rule_name"), ["Local_Beacon_Config"]);
  // A locator is made of schema field names and list indexes only.
  for (const item of parts) assert.match(item.context.locator, /^(?:\/(?:\d+|[a-z][a-z0-9_]*))*$/, item.context.locator);
  // Each fragment of the long note is withheld, and its place in the sequence stays.
  const fragments = at("attack_mapping", "/0/analyst_note");
  assert.ok(fragments.length > 1);
  fragments.forEach((fragment, index) => assert.deepEqual(fragment, { text_fragment: "[NOTE REDACTED]", part: index + 1, parts: fragments.length }));
});

test("privacy sanitizer gives a whole record and its split form the same redaction", () => {
  const { whole, split } = savedEvidence();
  const wholeResult = sanitizeWorkbenchPayload({ items: whole.evidence });
  expectNoFreeText(wholeResult, "sanitised whole evidence");
  const wholeValues = reassemble(wholeResult.items);
  const splitValues = reassemble(sanitizeWorkbenchPayload({ items: split.evidence }).items);
  assert.deepEqual(splitValues, wholeValues);
  const [first, second] = wholeValues["attack_mapping/techniques"];
  assert.deepEqual(
    [first.technique_id, first.disposition, first.analyst_note, second.disposition, second.analyst_note],
    ["T1071.001", "[DISPOSITION REDACTED]", "[NOTE REDACTED]", "confirmed", "[NOTE REDACTED]"],
  );
  const [match] = wholeValues["yara/results"][0].matches;
  assert.deepEqual({ name: match.rule_name, tags: match.rule_tags, meta: match.meta }, { name: "Local_Beacon_Config", tags: ["suspicious", "local"], meta: "[RULE METADATA REDACTED]" });
  assert.deepEqual(wholeValues["yara/by_severity"], { high: 1 });
  assert.equal(wholeValues["yara/matched"], 1);
  // The same sections carried whole in the workbench payload get the same decision.
  const dashboard = sanitizeWorkbenchPayload({ dashboard: { attack_mapping: whole.attack_mapping, yara_results: whole.yara_results } }).dashboard;
  expectNoFreeText(dashboard, "sanitised dashboard sections");
  assert.deepEqual(dashboard.attack_mapping.techniques, wholeValues["attack_mapping/techniques"]);
  assert.deepEqual(dashboard.yara_results.results, wholeValues["yara/results"]);
});

test("privacy sanitizer never shows part of a key that the saved schema leaves free", () => {
  const key = CUSTOM_META_KEY;
  // The name of a count: one token, the same in a whole record and in a part's locator.
  const whole = contextOf("yara", "by_severity", { high: 1, [key]: 2 });
  const [token] = Object.keys(whole.context).filter((name) => name !== "high");
  assert.match(token, /^\[KEY \d{2}\]$/);
  assert.deepEqual(whole.context, { high: 1, [token]: 2 });
  const part = contextOf("yara", "by_severity", { locator: "/handover~1site 43.60, 1.44", data: 2 });
  assert.deepEqual(part.context, { locator: `/${token}`, data: 2 });
  assert.deepEqual(contextOf("attack_mapping", "tactics_summary", { locator: "/command-and-control", data: 3 }).context, { locator: "/command-and-control", data: 3 });
  // A field the schema does not have: the key becomes a token and the value is withheld.
  const unknown = contextOf("attack_mapping", "techniques", [{ technique_id: "T1041", [key]: "Ask at the desk" }]);
  expectNoFreeText(unknown, "unknown field");
  assert.equal(unknown.context[0].technique_id, "T1041");
  assert.deepEqual(Object.values(unknown.context[0]), ["T1041", "[UNRECOGNISED VALUE REDACTED]"]);
  const unknownPart = contextOf("attack_mapping", "techniques", { locator: "/0/handover~1site 43.60, 1.44", data: "Ask at the desk" });
  assert.deepEqual(unknownPart.context, { locator: `/0/${token}`, data: "[UNRECOGNISED VALUE REDACTED]" });
  // A section key the schema does not have: the record's value is that key.
  const section = contextOf("yara", key, "Ask at the desk");
  assert.deepEqual([section.value, section.context], [token, "[UNRECOGNISED VALUE REDACTED]"]);
  expectNoFreeText(contextOf("yara", key, { locator: "/0", data: "Toulouse" }), "unknown section part");
  // A pointer that runs past a scalar, or text that is not a pointer.
  assert.deepEqual(contextOf("attack_mapping", "techniques", { locator: "/0/tactic/site 43.60, 1.44", data: "x" }).context, { locator: "/0/tactic", data: "[UNRECOGNISED VALUE REDACTED]" });
  assert.deepEqual(contextOf("attack_mapping", "techniques", { locator: "site 43.60, 1.44", data: "x" }).context, { locator: "[LOCATOR REDACTED]", data: "[UNRECOGNISED VALUE REDACTED]" });
  assert.deepEqual(contextOf("attack_mapping", "techniques", { locator: "/first/disposition", data: "confirmed" }).context, { locator: "", data: "[UNRECOGNISED VALUE REDACTED]" });
});

test("privacy sanitizer keeps rule identifiers only in their fixed form and tokenises local paths and file names whole", () => {
  const match = (overrides) => ({ rule_name: "Local_Beacon_Config", rule_tags: ["local"], strings: [{ offset: 1, identifier: "$cfg", data: "00" }], meta: {}, ...overrides });
  const yara = sanitizeWorkbenchPayload({ dashboard: { yara_results: {
    error: "Invalid directory: /Users/april/Site 43.60, 1.44/rules",
    warnings: ["yara_rule_compile_failed", "Checked at site 43.60, 1.44"],
    rule_errors: ["rule file limit reached", "Meet_at_gate_25.05N_121.53E.yar"],
    results: [{
      file_path: "/Users/april/Site 43.60, 1.44/carved/payload.bin", error: "File is empty", severity: "high",
      matches: [match({}), match({ rule_name: "handover site 43.60, 1.44", rule_tags: ["near 43.60"], strings: [{ offset: 1, identifier: "$ site 43.60", data: "00" }] })],
    }],
  } } }).dashboard.yara_results;
  const serialized = JSON.stringify(yara);
  for (const fragment of ["april", "43.60", "1.44", "Site", "Meet_at_gate", "25.05N", "handover"]) assert.equal(serialized.includes(fragment), false, fragment);
  assert.equal(yara.error, "[ERROR DETAIL REDACTED]");
  assert.equal(yara.warnings[0], "yara_rule_compile_failed");
  assert.match(yara.warnings[1], /^\[WARNING \d{2}\]$/);
  assert.equal(yara.rule_errors[0], "rule file limit reached");
  assert.match(yara.rule_errors[1], /^\[RULE FILE \d{2}\]$/);
  const [row] = yara.results;
  assert.match(row.file_path, /^\[PATH \d{2}\]$/);
  assert.equal(row.error, "File is empty");
  assert.deepEqual([row.matches[0].rule_name, row.matches[0].rule_tags, row.matches[0].strings[0].identifier], ["Local_Beacon_Config", ["local"], "$cfg"]);
  assert.match(row.matches[1].rule_name, /^\[RULE \d{2}\]$/);
  assert.match(row.matches[1].rule_tags[0], /^\[RULE \d{2}\]$/);
  assert.match(row.matches[1].strings[0].identifier, /^\[RULE STRING \d{2}\]$/);
});

test("privacy sanitizer withholds a fragment of structured text, which patterns cannot match across the cut", () => {
  // An address cut in two by the 16 384-character fragment size would otherwise show both halves.
  const first = contextOf("notice", "notices", { locator: "/0/msg", data: { text_fragment: "Scan from 203.0.", part: 1, parts: 2 } });
  const second = contextOf("notice", "notices", { locator: "/0/msg", data: { text_fragment: "113.10 seen", part: 2, parts: 2 } });
  assert.deepEqual(first.context, { locator: "/0/msg", data: { text_fragment: "[TEXT PART REDACTED]", part: 1, parts: 2 } });
  assert.deepEqual(second.context.data, { text_fragment: "[TEXT PART REDACTED]", part: 2, parts: 2 });
  // The same field saved whole keeps its ordinary pattern redaction.
  const whole = contextOf("notice", "notices", [{ msg: "Scan from 203.0.113.10 seen", src: "203.0.113.10" }]);
  assert.match(whole.context[0].msg, /^Scan from \[IP \d{2}\] seen$/);
  assert.equal(whole.context[0].src, whole.context[0].msg.slice(10, 17));
});

test("privacy sanitizer keeps an indicator row's one-line context and withholds anything else there", () => {
  const row = contextOf("ip", "203.0.113.10", "Observed in saved capture");
  assert.match(row.value, /^\[IP \d{2}\]$/);
  assert.equal(row.context, "Observed in saved capture");
  assert.equal(contextOf("ja3", "e7d705a3286e19ea42f587b344ee6865", "Known client").context, "Known client");
  assert.equal(contextOf("ip", "203.0.113.10", { locator: "/site 43.60, 1.44", data: "Toulouse" }).context, "[UNRECOGNISED VALUE REDACTED]");
});

// Round 5: the re-review's four repros, on records written by the real EvidenceStore.prepare.

const partsOf = (items, type, value) => items.filter((item) => item.type === type && item.value === value && isPart(item.context)).map((item) => item.context);
const wholeOf = (items, type, value) => items.find((item) => item.type === type && item.value === value).context;

test("privacy sanitizer withholds rule metadata that looks like a stored text fragment, numbers included", () => {
  const { whole, split } = savedRepros();
  const saved = partsOf(split.evidence, "yara", "results").find((part) => part.locator === "/0/matches/0/meta");
  assert.deepEqual(saved.data, { text_fragment: "Rule author text kept beside the numbers", part: 314159, parts: 628318 }, "the fixture has the block as one part");
  for (const [label, form] of [["whole", whole], ["split", split]]) {
    const serialized = JSON.stringify(sanitizeWorkbenchPayload({ items: form.evidence, dashboard: { yara_results: form.yara_results } }));
    for (const fragment of [...REPRO_META_NUMBERS, REPRO_META_TEXT]) assert.equal(serialized.includes(fragment), false, `${label} shows ${fragment}`);
  }
  const shown = partsOf(sanitizeWorkbenchPayload({ items: split.evidence }).items, "yara", "results");
  assert.deepEqual(shown.filter((part) => part.locator === "/0/matches/0/meta").map((part) => part.data), ["[RULE METADATA REDACTED]"]);
  // Fragment bookkeeping is read only where the schema saves one text: never at a block, a list or a row.
  const fragment = { text_fragment: "Toulouse desk", part: 314159, parts: 628318 };
  assert.equal(contextOf("yara", "results", { locator: "/0/matches/0/meta", data: fragment }).context.data, "[RULE METADATA REDACTED]");
  assert.equal(contextOf("yara", "results", { locator: "/0/matches", data: fragment }).context.data, "[UNRECOGNISED VALUE REDACTED]");
  // At a row its three keys are fields the schema does not have: each key one token, each value withheld.
  const atRow = contextOf("yara", "results", { locator: "/0", data: fragment }).context.data;
  assert.deepEqual(Object.values(atRow), Array(3).fill("[UNRECOGNISED VALUE REDACTED]"));
  for (const key of Object.keys(atRow)) assert.match(key, /^\[KEY \d{2,}\]$/);
  assert.equal(contextOf("dns", "query_types", { locator: "/A", data: fragment }).context.data, "[UNRECOGNISED VALUE REDACTED]");
  // A real fragment of a note or of a structured text keeps its numbering.
  assert.deepEqual(contextOf("attack_mapping", "techniques", { locator: "/0/analyst_note", data: { text_fragment: "Toulouse desk", part: 2, parts: 3 } }).context.data, { text_fragment: "[NOTE REDACTED]", part: 2, parts: 3 });
  assert.deepEqual(contextOf("notice", "notices", { locator: "/0/msg", data: { text_fragment: "Toulouse desk", part: 2, parts: 3 } }).context.data, { text_fragment: "[TEXT PART REDACTED]", part: 2, parts: 3 });
  // Numbering the store could not have written is not a fragment.
  assert.equal(contextOf("notice", "notices", { locator: "/0/msg", data: { text_fragment: "Toulouse desk", part: 4, parts: 3 } }).context.data, "[UNRECOGNISED VALUE REDACTED]");
});

test("privacy sanitizer redacts a case ID and a file hash in a rule name and a tag that have a valid form", () => {
  const { whole, split } = savedRepros();
  for (const [label, form] of [["whole", whole], ["split", split]]) {
    resetPrivacyRegistry();
    const result = sanitizeWorkbenchPayload({
      active_case_id: form.case_id,
      dashboard: { file_hash: form.sample_sha256, yara_results: form.yara_results },
      items: form.evidence,
    });
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes(form.case_id), false, `${label} shows the case ID`);
    assert.equal(serialized.includes(form.sample_sha256), false, `${label} shows the sample hash`);
    const [named, ordinary] = result.dashboard.yara_results.results[0].matches;
    // The same tokens the case ID and the hash get everywhere else.
    assert.equal(named.rule_name, result.active_case_id);
    assert.match(named.rule_name, /^\[ID \d{2}\]$/);
    assert.deepEqual(named.rule_tags, [result.dashboard.file_hash, "local"]);
    assert.match(named.rule_tags[0], /^\[HASH \d{2}\]$/);
    assert.deepEqual([ordinary.rule_name, ordinary.rule_tags], ["LocalRule", ["suspicious"]]);
    const rows = reassemble(result.items)["yara/results"];
    assert.deepEqual(rows[0].matches.map((match) => [match.rule_name, match.rule_tags]), [[named.rule_name, named.rule_tags], ["LocalRule", ["suspicious"]]]);
    // A warning code the scanner itself writes stays, though it has the form of a job ID.
    assert.deepEqual(result.dashboard.yara_results.warnings, ["job_deadline"]);
  }
  // Text that only passes the grammar is redacted like any other text; a rule author's code is not a fixed label.
  const yara = sanitizeWorkbenchPayload({ dashboard: { yara_results: { warnings: ["yara_budget_exceeded", "run_20261210"], results: [] } } }).dashboard.yara_results;
  assert.equal(yara.warnings[0], "yara_budget_exceeded");
  assert.match(yara.warnings[1], /^\[ID \d{2}\]$/);
});

test("privacy sanitizer keeps the pipeline's own count names and never merges two counts", () => {
  const { whole, split } = savedRepros();
  for (const [label, form] of [["whole", whole], ["split", split]]) {
    const { items } = sanitizeWorkbenchPayload({ items: form.evidence });
    assert.deepEqual(wholeOf(items, "http", "alerts"), wholeOf(form.evidence, "http", "alerts"), `${label} HTTP alert names`);
    assert.deepEqual(Object.keys(wholeOf(items, "http", "alerts")).sort(), [...HTTP_ALERT_NAMES].sort());
    assert.deepEqual(wholeOf(items, "yara", "by_severity"), { critical: 0, high: 1, medium: 0, low: 0, clean: 0 });
    // "No Error" and "NO ERROR" are two counts: 5 + 4 + 2.
    const codes = wholeOf(items, "dns", "response_codes");
    assert.deepEqual(Object.values(codes), Object.values(wholeOf(form.evidence, "dns", "response_codes")), `${label} response codes`);
    assert.deepEqual(Object.values(codes).sort(), [2, 4, 5]);
    assert.equal(total(codes), 11);
    assert.equal(codes.NXDOMAIN, 2);
    assert.equal(Object.keys(codes).filter((key) => /^\[KEY \d{2,}\]$/.test(key)).length, 2);
    // The same section carried whole in the workbench payload.
    const dashboard = sanitizeWorkbenchPayload({ dashboard: { dns_analysis: form.dns_analysis } }).dashboard.dns_analysis;
    assert.equal(total(dashboard.response_codes), 11);
    assert.equal(Object.keys(dashboard.response_codes).length, 3);
  }
  // A count map saved in parts: every count keeps its own locator, though the names differ only in case.
  const saved = partsOf(split.evidence, "attack_mapping", "tactics_summary");
  const shown = partsOf(sanitizeWorkbenchPayload({ items: split.evidence }).items, "attack_mapping", "tactics_summary");
  assert.equal(saved.length, 121);
  assert.equal(new Set(shown.map((part) => part.locator)).size, 121);
  assert.deepEqual(shown.map((part) => part.data), saved.map((part) => part.data));
  assert.equal(shown[0].locator, "/command-and-control");
  for (const part of shown.slice(1)) assert.match(part.locator, /^\/\[KEY \d{2,}\]$/);
  // One name gets one token, in a whole map and in a locator; names that differ only in case get two.
  const map = contextOf("dns", "query_types", { "Type A": 1, "TYPE A": 2, A: 3 }).context;
  assert.equal(Object.keys(map).length, 3);
  assert.equal(contextOf("dns", "query_types", { locator: "/Type A", data: 1 }).context.locator, `/${Object.keys(map)[0]}`);
  assert.equal(contextOf("dns", "query_types", { locator: "/TYPE A", data: 2 }).context.locator, `/${Object.keys(map)[1]}`);
  // A count name that is itself an identifier is replaced whole.
  const hashed = contextOf("dns", "query_types", { e7d705a3286e19ea42f587b344ee6865: 1, E7D705A3286E19EA42F587B344EE6865: 2 }).context;
  assert.deepEqual(Object.values(hashed), [1, 2]);
  for (const key of Object.keys(hashed)) assert.match(key, /^\[KEY \d{2,}\]$/);
  // Two fields the schema does not have stay two fields.
  const [row] = contextOf("attack_mapping", "techniques", [{ technique_id: "T1041", "Site Note": "a", "SITE NOTE": "b" }]).context;
  assert.equal(Object.keys(row).length, 3);
});

test("privacy sanitizer reads a whole count map with counts named locator and data as a count map", () => {
  const { whole, split } = savedRepros();
  for (const form of [whole, split]) {
    const { items } = sanitizeWorkbenchPayload({ items: form.evidence });
    assert.deepEqual(wholeOf(items, "dns", "query_types"), { A: 5, AAAA: 3, locator: 1, data: 2 });
    assert.deepEqual(wholeOf(items, "notice", "alerts"), { locator: 1, data: 2 });
    assert.deepEqual(sanitizeWorkbenchPayload({ dashboard: { dns_analysis: form.dns_analysis } }).dashboard.dns_analysis.query_types, { A: 5, AAAA: 3, locator: 1, data: 2 });
  }
  // Only the store's own wrapper is a part: a text locator and the data, and nothing else.
  assert.deepEqual(contextOf("dns", "query_types", { locator: 1, data: 2, A: 5 }).context, { locator: 1, data: 2, A: 5 });
  assert.deepEqual(contextOf("dns", "query_types", { locator: "/A", data: 5 }).context, { locator: "/A", data: 5 });
  // Inside a part, keys named locator and data are ordinary content.
  assert.deepEqual(contextOf("dns", "nxdomain_analysis", { locator: "", data: { nxdomain_count: 2, locator: "/x", data: 1 } }).context.data.nxdomain_count, 2);
});

test("privacy sanitizer changes no number, total or entry count of schema-valid saved records", () => {
  const forms = [...Object.entries(savedRepros()), ...Object.entries(savedEvidence())];
  assert.equal(forms.length, 4);
  for (const [label, form] of forms) {
    resetPrivacyRegistry();
    const sections = Object.fromEntries(["attack_mapping", "yara_results", "dns_analysis"].filter((key) => form[key]).map((key) => [key, form[key]]));
    const result = sanitizeWorkbenchPayload({ items: form.evidence, dashboard: sections });
    assert.equal(JSON.stringify(result).includes("[UNRECOGNISED VALUE REDACTED]"), false, `${label}: a schema-valid value was not recognised`);
    assert.equal(result.items.length, form.evidence.length);
    form.evidence.forEach((record, index) => {
      const shown = result.items[index];
      assert.deepEqual([shown.type, isPart(shown.context)], [record.type, isPart(record.context)]);
      // A part under a withheld block is addressed at the block; everything else is compared in full.
      const [saved, private_] = isPart(record.context) ? [record.context.data, shown.context.data] : [record.context, shown.context];
      const fragment = isPart(record.context) && saved && typeof saved === "object" && "text_fragment" in saved && typeof private_ === "object";
      assert.deepEqual(numberDifferences(fragment ? { part: saved.part, parts: saved.parts } : saved, fragment ? { part: private_.part, parts: private_.parts } : private_), [], `${label} ${record.type}/${record.value}`);
    });
    assert.deepEqual(numberDifferences(sections, result.dashboard), [], `${label} dashboard sections`);
  }
});

test("the fixed labels of the privacy schema are untouched by identifier redaction", async () => {
  const { FIXED_LABELS } = await import("../src/privacySchema.js");
  assert.ok(FIXED_LABELS.includes("job_deadline") && FIXED_LABELS.includes("basic_auth_count") && FIXED_LABELS.includes("confirmed"));
  const shown = sanitizeWorkbenchPayload({ notes_for_test: FIXED_LABELS.filter((label) => !/^(?:case|analysis|job|run)[-_]/.test(label)) }).notes_for_test;
  assert.deepEqual(shown, FIXED_LABELS.filter((label) => !/^(?:case|analysis|job|run)[-_]/.test(label)));
});

// Follow-up: a protected identifier inside a longer YARA name, where the ordinary patterns' word
// boundary does not fall (an underscore is a word character).

test("privacy sanitizer masks a case ID and a file hash inside a longer rule name, tag and string identifier with their fields' tokens", () => {
  for (const [label, form] of Object.entries(savedYaraIds())) {
    resetPrivacyRegistry();
    const result = sanitizeWorkbenchPayload({ active_case_id: form.case_id, dashboard: { yara_results: form.yara_results }, items: form.evidence });
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes(form.case_id), false, `${label} shows the case ID`);
    assert.equal(serialized.includes(form.sample_sha256), false, `${label} shows the sample hash`);
    const caseToken = result.active_case_id;
    const [row] = result.dashboard.yara_results.results;
    assert.match(caseToken, /^\[ID \d{2}\]$/);
    assert.match(row.file_hash, /^\[HASH \d{2}\]$/);
    // Only the identifier is replaced, by the token its own field gets; the rest of the name stays.
    const [named, plain] = row.matches;
    assert.equal(named.rule_name, qualifiedName(caseToken));
    assert.deepEqual(named.rule_tags, [qualifiedTag(row.file_hash), "local"]);
    assert.equal(named.strings[0].identifier, qualifiedString(caseToken));
    assert.deepEqual([plain.rule_name, plain.rule_tags], ["LocalRule", ["suspicious"]]);
    // The evidence records, whole or in parts, show the same.
    const [saved] = reassemble(result.items)["yara/results"];
    assert.equal(saved.file_hash, row.file_hash);
    assert.deepEqual(saved.matches.map((match) => [match.rule_name, match.rule_tags, match.strings[0].identifier]), row.matches.map((match) => [match.rule_name, match.rule_tags, match.strings[0].identifier]));
  }
});

test("privacy sanitizer finds a protected identifier anywhere inside a YARA name, wherever its own field sits in the payload", () => {
  // The form the case store gives a case ID, which no pattern recognises, listed after the rules.
  const caseId = "3f2a9c1b";
  const md5 = "e7d705a3286e19ea42f587b344ee6865";
  const match = (rule_name, rule_tags, identifier) => ({ rule_name, rule_tags, strings: [{ offset: 1, identifier, data: "00" }], meta: {} });
  const result = sanitizeWorkbenchPayload({
    dashboard: { yara_results: { warnings: [`late_${caseId}_x`], results: [{ file_hash: md5, matches: [
      match(`x${caseId}y`, [`Q${md5}`, `t_${md5}_u`, `_${caseId}`], `$a_${caseId}`),
      match("Review_case_other9_Beacon", ["run_20261210_b", `run_${caseId}`], "$cfg"),
      match("Showcase_Rerun_Jobs", ["Local_Beacon_Config", "suspicious"], "$cfg"),
    ] }] } },
    cases: [{ id: caseId, title: "Case" }],
  });
  const serialized = JSON.stringify(result);
  for (const secret of [caseId, md5, "case_other9"]) assert.equal(serialized.includes(secret), false, secret);
  const caseToken = result.cases[0].id;
  const { warnings, results: [row] } = result.dashboard.yara_results;
  assert.match(caseToken, /^\[ID \d{2}\]$/);
  assert.deepEqual(warnings, [`late_${caseToken}_x`]);
  const [glued, unknown, ordinary] = row.matches;
  assert.equal(glued.rule_name, `x${caseToken}y`);
  assert.deepEqual(glued.rule_tags, [`Q${row.file_hash}`, `t_${row.file_hash}_u`, `_${caseToken}`]);
  assert.equal(glued.strings[0].identifier, `$a_${caseToken}`);
  // A case ID the payload does not hold is found by its pattern, to the end of the name.
  assert.match(unknown.rule_name, /^Review_\[ID \d{2}\]$/);
  assert.notEqual(unknown.rule_name, `Review_${caseToken}`);
  assert.match(unknown.rule_tags[0], /^\[ID \d{2}\]$/);
  // A known ID keeps its own token, though the pattern would have taken the whole tag.
  assert.equal(unknown.rule_tags[1], `run_${caseToken}`);
  // Words that only contain "case", "run" or "job" are not identifiers.
  assert.deepEqual([ordinary.rule_name, ordinary.rule_tags, ordinary.strings[0].identifier], ["Showcase_Rerun_Jobs", ["Local_Beacon_Config", "suspicious"], "$cfg"]);
});
