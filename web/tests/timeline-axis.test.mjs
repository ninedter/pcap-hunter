import assert from "node:assert/strict";
import test from "node:test";

import { timelineAxis } from "../src/lib/timelineAxis.js";

// Rows as app/web/state.py (_attack_timeline_chart_rows) builds them: `time` is minutes from capture start.
const event = (time, severity = 3) => ({ time, severity, size: severity + 1, severity_label: "high" });

test("a ~1.5-minute capture is measured in seconds and ends just past its duration", () => {
  const axis = timelineAxis([event(0.07)], 92.4);
  assert.equal(axis.unit, "s");
  assert.deepEqual(axis.domain, [0, 100]);
  assert.deepEqual(axis.ticks, [0, 20, 40, 60, 80, 100]);
  assert.equal(axis.points.length, 1);
  assert.equal(axis.points[0].x, 4.2);
});

test("a capture under two hours is measured in minutes", () => {
  const axis = timelineAxis([event(12.5)], 2700);
  assert.equal(axis.unit, "min");
  assert.deepEqual(axis.domain, [0, 50]);
  assert.deepEqual(axis.ticks, [0, 10, 20, 30, 40, 50]);
  assert.equal(axis.points[0].x, 12.5);
});

test("a longer capture is measured in hours", () => {
  const axis = timelineAxis([event(150)], 5 * 3600);
  assert.equal(axis.unit, "h");
  assert.deepEqual(axis.domain, [0, 5]);
  assert.deepEqual(axis.ticks, [0, 1, 2, 3, 4, 5]);
  assert.equal(axis.points[0].x, 2.5);
});

test("the axis switches from hours to days at the 48-hour capture boundary", () => {
  assert.equal(timelineAxis([], 48 * 3600 - 1).unit, "h");
  const axis = timelineAxis([event(36 * 60)], 48 * 3600);
  assert.equal(axis.unit, "days");
  assert.deepEqual(axis.domain, [0, 2]);
  assert.deepEqual(axis.ticks, [0, 0.5, 1, 1.5, 2]);
  assert.equal(axis.points[0].x, 1.5);
});

test("events past the recorded capture window stay inside the axis", () => {
  const axis = timelineAxis([event(0.9)], 30);
  assert.equal(axis.unit, "s");
  assert.equal(axis.points[0].x, 54);
  assert.ok(axis.domain[1] >= 54, `domain ${axis.domain} must reach the event at 54 s`);
});

test("without a capture window the events size the axis", () => {
  // The unit-test fixture and beacon-only analyses report no window (duration 0 or null).
  for (const duration of [null, undefined, 0, Number.NaN]) {
    const axis = timelineAxis([event(0), event(3, 1)], duration);
    assert.equal(axis.unit, "min", String(duration));
    assert.deepEqual(axis.domain, [0, 3], String(duration));
    assert.deepEqual(axis.points.map((point) => point.x), [0, 3], String(duration));
  }
});

test("a single event at the capture start still gets a readable axis", () => {
  const axis = timelineAxis([event(0)], null);
  assert.equal(axis.unit, "s");
  assert.deepEqual(axis.domain, [0, 10]);
  assert.deepEqual(axis.ticks, [0, 2, 4, 6, 8, 10]);
  assert.equal(axis.points[0].x, 0);
});

test("an empty timeline yields a finite axis and no points", () => {
  for (const rows of [[], undefined, null]) {
    const axis = timelineAxis(rows, null);
    assert.deepEqual(axis.points, []);
    assert.equal(axis.unit, "s");
    assert.deepEqual(axis.domain, [0, 10]);
    assert.ok(axis.ticks.every(Number.isFinite));
  }
});

test("ticks are clean decimals for sub-unit steps", () => {
  const axis = timelineAxis([event(1.5)], 120);
  assert.equal(axis.unit, "min");
  assert.deepEqual(axis.ticks, [0, 0.5, 1, 1.5, 2]);
});

test("rows without a plottable time are left out, and the input rows are not changed", () => {
  const rows = [event(0.5), { severity: 2 }, { time: "x", severity: 2 }, event(1)];
  const before = structuredClone(rows);
  const axis = timelineAxis(rows, 90);
  assert.deepEqual(axis.points.map((point) => point.x), [30, 60]);
  assert.equal(axis.points[0].severity_label, "high");
  assert.deepEqual(rows, before);
});

test("hours-axis values keep at most two decimals, trailing zeros trimmed", () => {
  // 100 minutes into a 5-hour capture is 1.666… h; the tooltip shows the plotted value.
  const axis = timelineAxis([event(100), event(90)], 5 * 3600);
  assert.equal(axis.unit, "h");
  assert.deepEqual(axis.points.map((point) => point.x), [1.67, 1.5]);
});

test("days-axis values keep at most two decimals, trailing zeros trimmed", () => {
  // 25 hours into a 3-day capture is 1.041666… days; 36 hours is exactly 1.5 days.
  const axis = timelineAxis([event(25 * 60), event(36 * 60)], 3 * 86400);
  assert.equal(axis.unit, "days");
  assert.deepEqual(axis.points.map((point) => point.x), [1.04, 1.5]);
});
