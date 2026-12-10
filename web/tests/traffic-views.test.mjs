import test from "node:test";
import assert from "node:assert/strict";

import { getSection, parseRoute, splitTarget } from "../src/routes.js";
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
