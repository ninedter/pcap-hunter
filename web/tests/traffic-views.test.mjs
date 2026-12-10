import test from "node:test";
import assert from "node:assert/strict";

import { getSection, splitTarget } from "../src/routes.js";
import { getTrafficViewTool, trafficViewTools } from "../src/trafficViews.js";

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
