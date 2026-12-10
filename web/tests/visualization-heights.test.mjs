import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const VISUALIZATIONS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/features/visualizations");
const css = fs.readFileSync(path.join(VISUALIZATIONS, "visualizations.css"), "utf8");

// Fixed chart heights on the old Dashboard deep-dive tabs (FamiliarVisualizations.jsx, before
// 37cf821), the same at every width. Each visualization page must be taller at every breakpoint.
const OLD_CHART_HEIGHTS = [
  { id: "sankey-flow", file: "SankeyFlow.jsx", height: 300 },
  { id: "network-graph", file: "NetworkGraph.jsx", height: 355 },
  { id: "packet-size-histogram", file: "PacketSizes.jsx", height: 245 },
  { id: "inter-arrival-histogram", file: "InterArrivalTimes.jsx", height: 245 },
  { id: "attack-timeline", file: "AttackTimeline.jsx", height: 350 },
];
const OLD_HEATMAP_CELL_HEIGHT = 17;

/** Flatten the stylesheet into rules, each tagged with the max-width of its @media block (Infinity outside one). */
function parseRules(source) {
  const text = source.replace(/\/\*[\s\S]*?\*\//g, "");
  const rules = [];
  const preludes = [];
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === "{") {
      preludes.push(text.slice(start, index).trim());
      start = index + 1;
    } else if (text[index] === "}") {
      const prelude = preludes.pop();
      if (prelude && !prelude.startsWith("@")) {
        const media = preludes.find((entry) => entry.startsWith("@media"));
        const maxWidth = media ? Number(/max-width:\s*(\d+)px/.exec(media)?.[1]) : Infinity;
        rules.push({ selectors: prelude.split(",").map((entry) => entry.trim()), body: text.slice(start, index), maxWidth });
      }
      start = index + 1;
    }
  }
  return rules;
}

/** The smallest height a declaration can resolve to, in px: a px length, or the lower bound of clamp(). */
function pxFloor(value) {
  const clamp = /^clamp\(\s*(\d+(?:\.\d+)?)px\s*,/.exec(value);
  if (clamp) return Number(clamp[1]);
  const px = /^(\d+(?:\.\d+)?)px$/.exec(value);
  return px ? Number(px[1]) : null;
}

/** Every height declared for `selector` (or a more specific selector ending in it), per breakpoint. */
function declaredHeights(selector, chartId) {
  return parseRules(css)
    .filter((rule) => rule.selectors.some((entry) => {
      if (entry === selector) return true;
      if (!entry.endsWith(` ${selector}`)) return false;
      const scopedId = /#([\w-]+)/.exec(entry)?.[1];
      return !scopedId || scopedId === chartId;
    }))
    .flatMap((rule) => [...rule.body.matchAll(/(?:^|;)\s*height\s*:\s*([^;]+)/g)]
      .map((match) => ({ maxWidth: rule.maxWidth, value: match[1].trim() })));
}

function breakpointName(maxWidth) {
  return maxWidth === Infinity ? "desktop" : `≤ ${maxWidth} px`;
}

test("every visualization chart draws into the CSS-sized canvas, not a fixed-height container", () => {
  for (const chart of OLD_CHART_HEIGHTS) {
    const source = fs.readFileSync(path.join(VISUALIZATIONS, chart.file), "utf8");
    assert.match(source, new RegExp(`id="${chart.id}"`), `${chart.file} renders #${chart.id}`);
    assert.match(source, /className="visualization-canvas"/, `${chart.file} sizes its chart with .visualization-canvas`);
    assert.match(source, /<ResponsiveContainer width="100%" height="100%">/, `${chart.file} fills the canvas`);
    assert.doesNotMatch(source, /height=\{\d+\}/, `${chart.file} has no fixed pixel chart height`);
  }
});

test("every visualization chart is taller than its old dashboard height at every breakpoint", () => {
  for (const chart of OLD_CHART_HEIGHTS) {
    const heights = declaredHeights(".visualization-canvas", chart.id);
    const breakpoints = new Set(heights.map((entry) => entry.maxWidth));
    for (const expected of [Infinity, 820, 560]) {
      assert.ok(breakpoints.has(expected), `#${chart.id} declares a canvas height at ${breakpointName(expected)}`);
    }
    for (const entry of heights) {
      const floor = pxFloor(entry.value);
      assert.notEqual(floor, null, `#${chart.id} canvas height at ${breakpointName(entry.maxWidth)} has a px floor (got "${entry.value}")`);
      assert.ok(
        floor > chart.height,
        `#${chart.id} canvas at ${breakpointName(entry.maxWidth)} can shrink to ${floor} px (${entry.value}); the old dashboard chart was ${chart.height} px`,
      );
    }
  }
});

test("traffic heatmap cells are taller than the old dashboard cells at every breakpoint", () => {
  const heights = declaredHeights(".traffic-heatmap .heatmap-cell", "traffic-heatmap");
  assert.ok(heights.some((entry) => entry.maxWidth === Infinity), "the heatmap declares a desktop cell height");
  for (const entry of heights) {
    const floor = pxFloor(entry.value);
    assert.ok(
      floor !== null && floor > OLD_HEATMAP_CELL_HEIGHT,
      `heatmap cells at ${breakpointName(entry.maxWidth)} can shrink to ${floor} px (${entry.value}); the old dashboard cells were ${OLD_HEATMAP_CELL_HEIGHT} px`,
    );
  }
});
