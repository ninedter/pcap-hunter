import assert from "node:assert/strict";
import test from "node:test";

import {
  buildAttackNavigatorLayer,
  buildIocCsv,
  getVisualizationExport,
  isPrivateAddress,
} from "../src/uiActions.js";

test("IOC CSV escapes quotes and preserves all visible fields", () => {
  const csv = buildIocCsv([{
    value: "example.com",
    type: "Domain",
    context: 'Observed as "answer"',
    status: "Observed",
    source: "capture.pcap",
  }]);
  assert.match(csv, /^value,type,context,status,source\n/);
  assert.match(csv, /"Observed as ""answer"""/);
});

test("private-address filtering covers local IPv4 ranges", () => {
  for (const value of ["10.1.2.3", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.2", "100.64.1.1"]) {
    assert.equal(isPrivateAddress(value), true, value);
  }
  assert.equal(isPrivateAddress("8.8.8.8"), false);
  assert.equal(isPrivateAddress("not-an-ip"), false);
});

test("visualization export is named after its sub-page and carries only that chart's data", () => {
  const data = {
    sankey: { nodes: [{ name: "10.0.0.8" }], links: [] },
    network: [{ name: "10.0.0.8", size: 2 }],
    packet_sizes: [{ bucket: "64", count: 2 }],
    inter_arrivals: [{ bucket: "0.0", count: 1 }],
    heatmap: [1, 5],
    attack_timeline: [{ time: 1, severity: 3 }],
  };
  for (const [subPage, chart] of [
    ["sankey-flow", data.sankey],
    ["network-graph", data.network],
    ["packet-sizes", data.packet_sizes],
    ["inter-arrival-times", data.inter_arrivals],
    ["traffic-heatmap", data.heatmap],
    ["attack-timeline", data.attack_timeline],
  ]) {
    const result = getVisualizationExport(subPage, data);
    assert.equal(result.filename, `pcap-hunter-${subPage}.json`);
    assert.deepEqual(JSON.parse(result.content), { visualization: subPage, data: chart });
  }
});

test("visualization export defaults missing chart data and refuses pages without a chart export", () => {
  assert.deepEqual(JSON.parse(getVisualizationExport("sankey-flow", {}).content).data, { nodes: [], links: [] });
  assert.deepEqual(JSON.parse(getVisualizationExport("traffic-heatmap", {}).content).data, []);
  assert.throws(() => getVisualizationExport("process-connections", {}), /process-connections/);
});

test("ATT&CK Navigator export carries confidence, evidence, and limitations", () => {
  const layer = buildAttackNavigatorLayer({ techniques: [{
    technique_id: "T1071.001",
    tactic: "command-and-control",
    confidence: 0.91,
    evidence: ["Periodic TCP traffic"],
    limitations: ["Network-only hypothesis"],
  }] }, { caseId: "case-1", analysisId: "analysis-1" });
  assert.equal(layer.techniques[0].score, 91);
  assert.match(layer.techniques[0].comment, /Network-only hypothesis/);
  assert.equal(layer.metadata[0].value, "case-1");
});


test("IOC CSV cannot activate formulas or tab-prefixed spreadsheet input", () => {
  const csv = buildIocCsv([{ value: "=HYPERLINK(\"https://example.invalid\")", type: "URL", context: "\t=1+1", status: "Observed", source: "sample" }]);
  assert.ok(csv.includes("\"'=HYPERLINK"));
  assert.ok(csv.includes("\"'\t=1+1\""));
});
