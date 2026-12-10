import test from "node:test";
import assert from "node:assert/strict";
import { getReplayPathLayout, REPLAY_PATH_COMPACT_BELOW } from "../src/trafficReplay.js";

const LANES = ["internal", "external", "special"];
const PAIRS = LANES.flatMap((source) => LANES.map((destination) => [source, destination]));
// trafficReplay.css: endpoint labels are 15 px, lane and protocol text 14 px, dots r=15 with a 3-unit stroke.
// Text boxes are generous (a full em above the baseline, 0.3 em below) so the check holds for any UI font.
const text = (y, size) => ({ top: y - size, bottom: y + size * 0.3 });
const dot = (point, radius) => ({ top: point.y - radius - 1.5, bottom: point.y + radius + 1.5 });
const apart = (a, b) => a.bottom <= b.top || b.bottom <= a.top;

test("the replay path switches to its compact drawing below 800 px", () => {
  assert.equal(REPLAY_PATH_COMPACT_BELOW, 800);
  assert.equal(getReplayPathLayout("internal", "external", 799).compact, true);
  assert.equal(getReplayPathLayout("internal", "external", 800).compact, false);
  // An unmeasured (hidden or server-rendered) card keeps the desktop drawing.
  assert.equal(getReplayPathLayout("internal", "external", 0).compact, false);
});

test("desktop keeps the 1000-unit drawing and lifts each endpoint label clear of its dot", () => {
  for (const width of [0, 800, 1096]) {
    for (const [sourceLane, destinationLane] of PAIRS) {
      const layout = getReplayPathLayout(sourceLane, destinationLane, width);
      const ys = 40 + LANES.indexOf(sourceLane) * 82;
      const yd = 40 + LANES.indexOf(destinationLane) * 82;
      assert.equal(layout.viewBox, "0 0 1000 250");
      assert.deepEqual(layout.lanes.map(({ lane, x, y, anchor, line }) => [lane, x, y, anchor, line]), LANES.map((lane, index) => [lane, 35, 45 + index * 82, "start", { x1: 155, y1: 40 + index * 82, x2: 960, y2: 40 + index * 82 }]));
      assert.deepEqual([layout.source.x, layout.source.y, layout.destination.x, layout.destination.y], [220, ys, 820, yd]);
      assert.equal(layout.connector, `M220 ${ys} C 450 ${ys}, 590 ${yd}, 820 ${yd}`);
      assert.equal(layout.motion, `M0 0 C 230 0, 370 ${yd - ys}, 600 ${yd - ys}`);
      assert.deepEqual(layout.protocol, { x: 520, y: 232 });
      for (const endpoint of [layout.source, layout.destination]) {
        assert.deepEqual([endpoint.label.x, endpoint.label.anchor], [endpoint.x, "middle"]);
        assert.ok(apart(text(endpoint.label.y, 15), dot(endpoint, layout.radius)), `${sourceLane}→${destinationLane}: label at ${endpoint.label.y} touches the dot at ${endpoint.y}`);
        assert.ok(text(endpoint.label.y, 15).top >= -1, `${sourceLane}→${destinationLane}: label leaves the drawing`);
      }
    }
  }
});

test("below 800 px the path is drawn 1:1 in stacked lane columns with no text touching a dot", () => {
  for (const width of [280, 308, 600, 799]) {
    for (const [sourceLane, destinationLane] of PAIRS) {
      const layout = getReplayPathLayout(sourceLane, destinationLane, width);
      const label = `${width}px ${sourceLane}→${destinationLane}`;
      // One user unit per CSS pixel, so 14 and 15 px text renders at 14 and 15 px.
      assert.equal(layout.viewBox, `0 0 ${width} ${layout.height}`, label);
      assert.ok(layout.height >= 235, `${label}: shorter than the card's 235 px minimum`);
      const rows = [
        ...layout.lanes.map((lane) => text(lane.y, 14)),
        text(layout.source.label.y, 15),
        text(layout.destination.label.y, 15),
        text(layout.protocol.y, 14),
      ];
      const rowsByY = [...rows].sort((a, b) => a.top - b.top);
      for (let index = 1; index < rowsByY.length; index += 1) {
        if (rowsByY[index].top === rowsByY[index - 1].top) continue; // the three lane headers share a row
        assert.ok(apart(rowsByY[index - 1], rowsByY[index]), `${label}: text rows overlap`);
      }
      for (const row of rows) {
        assert.ok(row.top >= 0 && row.bottom <= layout.height, `${label}: text leaves the drawing`);
        for (const endpoint of [layout.source, layout.destination]) {
          assert.ok(apart(row, dot(endpoint, layout.radius)), `${label}: text touches a dot`);
        }
      }
      for (const lane of layout.lanes) {
        assert.ok(apart(text(layout.source.label.y, 15), { top: lane.line.y1, bottom: lane.line.y2 }), `${label}: source label crosses a lane line`);
        assert.ok(apart(text(layout.destination.label.y, 15), { top: lane.line.y1, bottom: lane.line.y2 }), `${label}: destination label crosses a lane line`);
      }
      assert.equal(layout.source.x, layout.lanes[LANES.indexOf(sourceLane)].x);
      assert.equal(layout.destination.x, layout.lanes[LANES.indexOf(destinationLane)].x);
      assert.ok(layout.destination.y > layout.source.y);
      // Unmeasured labels are anchored so even a label as wide as labelWidth stays inside the card.
      assert.equal(layout.labelWidth, width - 8);
      for (const endpoint of [layout.source, layout.destination]) {
        const { x, anchor } = endpoint.label;
        const [left, right] = anchor === "start" ? [x, x + layout.labelWidth] : anchor === "end" ? [x - layout.labelWidth, x] : [x - layout.labelWidth / 2, x + layout.labelWidth / 2];
        assert.ok(left >= 0 && right <= width, `${label}: ${anchor} label at ${x} can leave the card`);
      }
    }
  }
});

test("measured compact labels centre on their dot inside the card and longer ones are fitted to it", () => {
  for (const width of [308, 708]) {
    for (const [sourceLane, destinationLane] of PAIRS) {
      for (const lengths of [{ source: 116, destination: 90 }, { source: 260, destination: 40 }, { source: 420, destination: width - 8 }]) {
        const layout = getReplayPathLayout(sourceLane, destinationLane, width, lengths);
        const label = `${width}px ${sourceLane}→${destinationLane} ${JSON.stringify(lengths)}`;
        for (const [endpoint, length] of [[layout.source, lengths.source], [layout.destination, lengths.destination]]) {
          const { x, anchor, fit } = endpoint.label;
          assert.equal(anchor, "middle", label);
          if (length > layout.labelWidth) {
            assert.deepEqual([x, fit], [width / 2, layout.labelWidth], `${label}: an overlong label is centred and fitted`);
            continue;
          }
          assert.equal(fit, undefined, label);
          assert.ok(x - length / 2 >= 4 - 1e-9 && x + length / 2 <= width - 4 + 1e-9, `${label}: label leaves the card`);
          // Centred on the dot unless that would push it past the card edge.
          if (endpoint.x - length / 2 >= 4 && endpoint.x + length / 2 <= width - 4) assert.equal(x, endpoint.x, `${label}: label is not centred on its dot`);
        }
      }
    }
  }
  // The desktop drawing never fits or moves its labels.
  const desktop = getReplayPathLayout("internal", "external", 1096, { source: 900, destination: 900 });
  assert.deepEqual([desktop.source.label, desktop.destination.label].map(({ x, anchor, fit }) => [x, anchor, fit]), [[220, "middle", undefined], [820, "middle", undefined]]);
});
