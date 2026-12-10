import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { build } from "vite";

import { analyzeStaticBundleGraph } from "./helpers/bundle-graph.mjs";

const UI_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const FORBIDDEN_EAGER_PATTERNS = [
  /node_modules\/recharts\//,
  /node_modules\/victory-vendor\//,
  /node_modules\/@vnedyalk0v\/react19-simple-maps\//,
  /node_modules\/world-atlas\//,
  /node_modules\/topojson/,
  /src\/features\/dashboard\/DashboardScreen\.jsx$/,
  /src\/features\/dashboard\/WorldFlowMap\.jsx$/,
  /src\/features\/visualizations\//,
  /src\/components\/TrafficOverview\.jsx$/,
  /src\/components\/ProtocolByteDistribution\.jsx$/,
];

test("static bundle graph walker catches transitive eager imports behind arbitrary chunk names", () => {
  const syntheticOutput = [
    {
      type: "chunk",
      fileName: "assets/index-entry.js",
      isEntry: true,
      imports: ["assets/shared-utils-abc.js"],
      dynamicImports: ["assets/lazy-screen-xyz.js"],
      modules: { "/app/src/main.jsx": {}, "/app/src/App.jsx": {} },
    },
    {
      type: "chunk",
      fileName: "assets/shared-utils-abc.js",
      isEntry: false,
      imports: ["assets/hidden-chart-dep.js"],
      dynamicImports: [],
      modules: { "/app/src/shared.js": {} },
    },
    {
      type: "chunk",
      fileName: "assets/hidden-chart-dep.js",
      isEntry: false,
      imports: [],
      dynamicImports: [],
      modules: { "/app/node_modules/recharts/es6/index.js": {} },
    },
    {
      type: "chunk",
      fileName: "assets/lazy-screen-xyz.js",
      isEntry: false,
      imports: [],
      dynamicImports: [],
      modules: { "/app/src/features/dashboard/WorldFlowMap.jsx": {} },
    },
  ];

  const graph = analyzeStaticBundleGraph(syntheticOutput);
  assert.deepEqual(graph.staticChunks, [
    "assets/index-entry.js",
    "assets/shared-utils-abc.js",
    "assets/hidden-chart-dep.js",
  ]);
  assert.ok(
    graph.staticModules.some((id) => /node_modules\/recharts\//.test(id)),
    "walker must surface modules imported transitively through arbitrary static chunks",
  );
  assert.ok(
    !graph.staticModules.some((id) => /WorldFlowMap\.jsx$/.test(id)),
    "walker must not traverse dynamicImports as eager static dependencies",
  );
  assert.ok(
    graph.lazyModules.some((id) => /WorldFlowMap\.jsx$/.test(id)),
    "dynamic-only chunks must be classified as lazy",
  );
});

test("fresh Vite build keeps chart, map, and dashboard modules out of the entry static import graph", async () => {
  const result = await build({
    configFile: path.join(UI_ROOT, "vite.config.mjs"),
    root: UI_ROOT,
    logLevel: "silent",
    build: {
      write: false,
    },
  });

  const outputs = Array.isArray(result) ? result.flatMap((entry) => entry.output) : result.output;
  const graph = analyzeStaticBundleGraph(outputs);

  assert.ok(graph.entryFiles.length > 0, "fresh build must produce an entry chunk");

  const normalizedStatic = graph.staticModules.map((id) => id.replaceAll("\\", "/"));
  for (const pattern of FORBIDDEN_EAGER_PATTERNS) {
    const violations = normalizedStatic.filter((id) => pattern.test(id));
    assert.deepEqual(
      violations,
      [],
      `entry static import graph must not eagerly pull ${pattern}: found ${violations.join(", ")}`,
    );
  }

  const normalizedLazy = graph.lazyModules.map((id) => id.replaceAll("\\", "/"));
  assert.ok(
    normalizedLazy.some((id) => /src\/features\/dashboard\/DashboardScreen\.jsx$/.test(id)),
    "DashboardScreen must be emitted in a lazy chunk",
  );
  assert.ok(
    normalizedLazy.some((id) => /src\/features\/visualizations\/VisualizationsScreen\.jsx$/.test(id)),
    "VisualizationsScreen must be emitted in a lazy chunk",
  );
  assert.ok(
    normalizedLazy.some((id) => /src\/features\/dashboard\/WorldFlowMap\.jsx$/.test(id)),
    "WorldFlowMap must be emitted in a lazy chunk",
  );
  assert.ok(
    normalizedLazy.some((id) => /node_modules\/recharts\//.test(id)),
    "recharts must be emitted in a lazy chunk",
  );
  assert.ok(
    normalizedLazy.some((id) => /node_modules\/world-atlas\//.test(id)),
    "world-atlas must be emitted in a lazy chunk",
  );
});
