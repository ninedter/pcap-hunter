import test from "node:test";
import assert from "node:assert/strict";

import { SECTIONS, buildRoutePath, defaultSubPage, getSection, parseRoute, splitTarget } from "../src/routes.js";

const EXPECTED = [
  ["analyze", "Analyze", "main", [["upload", "Upload & configure"], ["run-queue", "Run queue"]]],
  ["dashboard", "Dashboard", "main", []],
  [
    "visualizations",
    "Visualizations",
    "main",
    [
      ["sankey-flow", "Sankey flow"],
      ["network-graph", "Network graph"],
      ["process-connections", "Process connections"],
      ["packet-sizes", "Packet sizes"],
      ["inter-arrival-times", "Inter-arrival times"],
      ["traffic-heatmap", "Traffic heatmap"],
      ["attack-timeline", "Attack timeline"],
    ],
  ],
  ["findings", "Findings", "main", []],
  [
    "investigate",
    "Investigate",
    "main",
    [
      ["evidence", "Evidence"],
      ["traffic", "Traffic"],
      ["mitre-attack", "MITRE ATT&CK"],
      ["threat-intel", "Threat intel"],
      ["raw-data", "Raw data"],
    ],
  ],
  [
    "reports",
    "Reports",
    "main",
    [["full-report", "Full report"], ["ai-report", "AI threat report"], ["exports", "Exports"]],
  ],
  ["cases", "Cases", "main", []],
  [
    "settings",
    "Settings",
    "foot",
    [
      ["llm", "LLM & reports"],
      ["threat-intelligence", "Threat intelligence"],
      ["analysis-pipeline", "Analysis pipeline"],
      ["tools-yara", "Tools & YARA"],
      ["map-location", "Map & location"],
      ["api-access", "API access"],
      ["agent-access", "Agent access"],
      ["data-retention", "Data & retention"],
      ["runtime-logs", "Runtime logs"],
    ],
  ],
];

test("every section and sub-page matches the spec table", () => {
  const actual = SECTIONS.map((s) => [s.id, s.label, s.placement, s.subPages.map((p) => [p.id, p.label])]);
  assert.deepEqual(actual, EXPECTED);
  assert.equal(SECTIONS.reduce((n, s) => n + s.subPages.length, 0), 26);
  assert.equal(getSection("settings").label, "Settings");
  assert.equal(getSection("nope"), null);
  assert.equal(defaultSubPage("investigate"), "evidence");
  assert.equal(defaultSubPage("dashboard"), null);
  assert.equal(defaultSubPage("nope"), null);
});

test("root and bare sections redirect to the first sub-page", () => {
  assert.deepEqual(parseRoute("/"), { section: "analyze", subPage: "upload", redirect: "/analyze/upload" });
  assert.deepEqual(parseRoute("/investigate"), {
    section: "investigate",
    subPage: "evidence",
    redirect: "/investigate/evidence",
  });
  assert.deepEqual(parseRoute("/dashboard"), { section: "dashboard", subPage: null, redirect: null });
  assert.deepEqual(parseRoute("/investigate/traffic", "?privacy=1"), {
    section: "investigate",
    subPage: "traffic",
    redirect: null,
  });
  assert.equal(parseRoute("/reports", "?privacy=1").redirect, "/reports/full-report?privacy=1");
});

test("unknown sub-page falls back", () => {
  assert.equal(parseRoute("/investigate/trafic").redirect, "/investigate/evidence");
  assert.equal(parseRoute("/visualizations/").redirect, "/visualizations/sankey-flow");
  assert.equal(parseRoute("/findings/x").redirect, "/findings");
});

test("unknown section falls back to analyze", () => {
  assert.deepEqual(parseRoute("/nope/x"), { section: "analyze", subPage: "upload", redirect: "/analyze/upload" });
});

test("legacy dashboard hashes redirect to visualization pages", () => {
  const map = {
    "sankey-flow": "sankey-flow",
    "network-graph": "network-graph",
    "process-connections": "process-connections",
    "attack-timeline": "attack-timeline",
    "packet-size-histogram": "packet-sizes",
    "inter-arrival-histogram": "inter-arrival-times",
    "traffic-heatmap": "traffic-heatmap",
    "dashboard-deep-dives": "sankey-flow",
  };
  for (const [hash, slug] of Object.entries(map)) {
    const route = parseRoute("/dashboard", "?privacy=1", `#${hash}`);
    assert.deepEqual(route, { section: "visualizations", subPage: slug, redirect: `/visualizations/${slug}?privacy=1` });
  }
  for (const hash of ["world-flow-map", "top-10-analysis"]) {
    assert.deepEqual(parseRoute("/dashboard", "", `#${hash}`), { section: "dashboard", subPage: null, redirect: null });
  }
});

test("legacy analyze view and investigate tab state redirect", () => {
  assert.deepEqual(parseRoute("/analyze", "?view=runs&privacy=1"), {
    section: "analyze",
    subPage: "run-queue",
    redirect: "/analyze/run-queue?privacy=1",
  });
  const tabs = { traffic: "traffic", mitre: "mitre-attack", intel: "threat-intel", raw: "raw-data", evidence: "evidence" };
  for (const [tab, slug] of Object.entries(tabs)) {
    const route = parseRoute("/investigate", "", "", { investigateTab: tab });
    assert.equal(route.subPage, slug);
    assert.equal(route.redirect, `/investigate/${slug}`);
  }
  assert.equal(parseRoute("/investigate", "", "", { investigateTab: "bogus" }).subPage, "evidence");
});

test("buildRoutePath keeps the query", () => {
  assert.equal(buildRoutePath("investigate", "traffic", "?privacy=1"), "/investigate/traffic?privacy=1");
  assert.equal(buildRoutePath("investigate", "traffic", "privacy=1"), "/investigate/traffic?privacy=1");
  assert.equal(buildRoutePath("analyze", "upload"), "/analyze/upload");
  assert.equal(buildRoutePath("dashboard", null, "?privacy=1"), "/dashboard?privacy=1");
  assert.equal(buildRoutePath("reports"), "/reports/full-report");
});

test("splitTarget separates section and sub-page", () => {
  assert.deepEqual(splitTarget("investigate/traffic"), { section: "investigate", subPage: "traffic" });
  assert.deepEqual(splitTarget("investigate"), { section: "investigate", subPage: null });
});

test("legacy view=runs on the root and bare analyze maps to the run queue and the view param is dropped", () => {
  assert.equal(parseRoute("/", "?view=runs&privacy=1").redirect, "/analyze/run-queue?privacy=1");
  assert.equal(parseRoute("/", "?privacy=1&view=runs").redirect, "/analyze/run-queue?privacy=1");
  assert.equal(parseRoute("/", "?view=upload").redirect, "/analyze/upload");
  assert.equal(
    parseRoute("/dashboard", "?view=runs&privacy=1", "#sankey-flow").redirect,
    "/visualizations/sankey-flow?privacy=1",
  );
  assert.equal(parseRoute("/nope", "?view=runs").redirect, "/analyze/upload");
});

test("a legacy view param on any other URL is redirected away and other params are kept", () => {
  assert.deepEqual(parseRoute("/analyze/upload", "?view=runs"), {
    section: "analyze",
    subPage: "upload",
    redirect: "/analyze/upload",
  });
  assert.equal(parseRoute("/analyze/upload", "?view=runs&privacy=1").redirect, "/analyze/upload?privacy=1");
  assert.equal(parseRoute("/analyze/run-queue", "?privacy=1&view=upload").redirect, "/analyze/run-queue?privacy=1");
  assert.equal(parseRoute("/investigate/traffic", "?view=runs&privacy=1").redirect, "/investigate/traffic?privacy=1");
  assert.equal(parseRoute("/analyze", "?view=upload").redirect, "/analyze/upload");
  assert.deepEqual(parseRoute("/findings", "?view=runs"), { section: "findings", subPage: null, redirect: "/findings" });
  assert.deepEqual(parseRoute("/dashboard", "?view=runs&privacy=1", "#world-flow-map"), {
    section: "dashboard",
    subPage: null,
    redirect: "/dashboard?privacy=1#world-flow-map",
  });
  assert.equal(parseRoute("/dashboard", "?view=runs", "#unknown").redirect, "/dashboard");
  // Without the param a valid URL is left alone.
  assert.equal(parseRoute("/analyze/upload", "?privacy=1").redirect, null);
});

test("trailing and doubled slashes redirect to the canonical path", () => {
  assert.deepEqual(parseRoute("/investigate/traffic/"), {
    section: "investigate",
    subPage: "traffic",
    redirect: "/investigate/traffic",
  });
  assert.equal(parseRoute("//investigate//traffic").redirect, "/investigate/traffic");
  assert.equal(parseRoute("/investigate/traffic/", "?privacy=1").redirect, "/investigate/traffic?privacy=1");
  assert.equal(parseRoute("/findings/").redirect, "/findings");
  assert.deepEqual(parseRoute("/dashboard/", "?privacy=1", "#world-flow-map"), {
    section: "dashboard",
    subPage: null,
    redirect: "/dashboard?privacy=1#world-flow-map",
  });
  assert.equal(parseRoute("//dashboard").redirect, "/dashboard");
  assert.equal(parseRoute("/investigate/traffic").redirect, null);
});
