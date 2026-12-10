import test from "node:test";
import assert from "node:assert/strict";

import { LEGACY_DASHBOARD_HASHES, getSection, parseRoute, splitTarget } from "../src/routes.js";
import * as trafficViews from "../src/trafficViews.js";

const { getTrafficViewTool, trafficViewTools } = trafficViews;

test("all additional traffic tools have unique targets", () => {
  assert.equal(trafficViewTools.length, 9);
  assert.equal(new Set(trafficViewTools.map((tool) => tool.target)).size, 9);
  for (const tool of trafficViewTools) assert.equal(getTrafficViewTool(tool.target), tool);
  assert.equal(getTrafficViewTool("nope"), null);
});

test("every traffic tool route is a real section or sub-page", () => {
  for (const tool of trafficViewTools) {
    const { section, subPage } = splitTarget(tool.route);
    const found = getSection(section);
    assert.ok(found, tool.route);
    if (subPage === null) assert.equal(found.subPages.length, 0, tool.route);
    else assert.ok(found.subPages.some((p) => p.id === subPage), tool.route);
  }
  assert.equal(getTrafficViewTool("world-flow-map").route, "dashboard");
  assert.equal(getTrafficViewTool("top-10-analysis").route, "dashboard");
  assert.equal(getTrafficViewTool("packet-size-histogram").route, "visualizations/packet-sizes");
  assert.equal(getTrafficViewTool("inter-arrival-histogram").route, "visualizations/inter-arrival-times");
});

test("each visualization tool's old dashboard anchor redirects to the page the tool opens", () => {
  const visualizationTools = trafficViewTools.filter((tool) => tool.route.startsWith("visualizations/"));
  assert.equal(visualizationTools.length, 7);
  for (const tool of visualizationTools) {
    assert.equal(parseRoute("/dashboard", "", `#${tool.target}`).redirect, `/${tool.route}`, tool.target);
  }
  assert.equal("getDashboardViewForTarget" in trafficViews, false);
});

test("traffic tools and the legacy dashboard anchors cannot drift apart", () => {
  // Each tool's old /dashboard#<target> link lands where the tool now goes.
  for (const tool of trafficViewTools) {
    const route = parseRoute("/dashboard", "", `#${tool.target}`);
    if (tool.route === "dashboard") assert.deepEqual(route, { section: "dashboard", subPage: null, redirect: null }, tool.target);
    else assert.equal(route.redirect, `/${tool.route}`, tool.target);
  }
  // Every legacy anchor but the old deep-dive block's is a tool, and maps to that tool's page.
  const anchors = Object.keys(LEGACY_DASHBOARD_HASHES).filter((hash) => hash !== "dashboard-deep-dives");
  assert.equal(anchors.length, 7);
  for (const hash of anchors) {
    const tool = getTrafficViewTool(hash);
    assert.ok(tool, hash);
    assert.equal(`visualizations/${LEGACY_DASHBOARD_HASHES[hash]}`, tool.route, hash);
  }
});
