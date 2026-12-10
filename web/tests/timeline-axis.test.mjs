import assert from "node:assert/strict";
import test from "node:test";

import { formatTimelineTime, timelineAxis } from "../src/lib/timelineAxis.js";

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

test("hours-axis tooltips show at most two decimals, and nearby events keep distinct positions", () => {
  // 60 and 60.2 minutes into a 5-hour capture: 1 h and 1.00333… h; 100 minutes is 1.666… h.
  const axis = timelineAxis([event(60), event(60.2), event(100)], 5 * 3600);
  assert.equal(axis.unit, "h");
  const [first, second, third] = axis.points.map((point) => point.x);
  assert.equal(first, 1);
  assert.ok(second > first, `60.2 min must plot after 60 min, got ${second}`);
  assert.equal(formatTimelineTime(third, axis.unit), "1.67 h");
  assert.equal(formatTimelineTime(1.5, axis.unit), "1.5 h");
  assert.equal(formatTimelineTime(first, axis.unit), "1 h");
});

test("days-axis tooltips show at most two decimals, and nearby events keep distinct positions", () => {
  // 1,440 and 1,445 minutes into a 3-day capture: 1 day and 1.00347… days; 25 hours is 1.041666… days.
  const axis = timelineAxis([event(1440), event(1445), event(25 * 60), event(36 * 60)], 3 * 86400);
  assert.equal(axis.unit, "days");
  const [first, second, third, fourth] = axis.points.map((point) => point.x);
  assert.equal(first, 1);
  assert.ok(second > first, `1,445 min must plot after 1,440 min, got ${second}`);
  assert.equal(formatTimelineTime(first, axis.unit), "1 day");
  assert.equal(formatTimelineTime(second, axis.unit), "1 day");
  assert.equal(formatTimelineTime(third, axis.unit), "1.04 days");
  assert.equal(formatTimelineTime(fourth, axis.unit), "1.5 days");
});

test("seconds and minutes tooltips keep the cleaned value", () => {
  assert.equal(formatTimelineTime(4.2, "s"), "4.2 s");
  assert.equal(formatTimelineTime(12.5, "min"), "12.5 min");
});
