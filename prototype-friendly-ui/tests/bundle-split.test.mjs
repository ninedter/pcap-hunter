import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import test from "node:test";

test("initial HTML excludes lazy chart and world-map bundles from eager load", async () => {
  const html = await readFile(new URL("../dist/client/index.html", import.meta.url), "utf8");
  assert.doesNotMatch(html, /assets\/charts-[^"]+\.js/);
  assert.doesNotMatch(html, /assets\/map-geometry-[^"]+\.js/);
  assert.doesNotMatch(html, /assets\/DashboardScreen-[^"]+\.js/);
  assert.doesNotMatch(html, /assets\/WorldFlowMap-[^"]+\.js/);

  const assets = await readdir(new URL("../dist/client/assets/", import.meta.url));
  assert.ok(assets.some((name) => /^charts-.*\.js$/.test(name)), "expected lazy charts chunk");
  assert.ok(assets.some((name) => /^map-geometry-.*\.js$/.test(name)), "expected lazy map-geometry chunk");
  assert.ok(assets.some((name) => /^DashboardScreen-.*\.js$/.test(name)), "expected lazy DashboardScreen chunk");
  assert.ok(assets.some((name) => /^WorldFlowMap-.*\.js$/.test(name)), "expected lazy WorldFlowMap chunk");
});
