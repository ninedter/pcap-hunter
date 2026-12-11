import assert from "node:assert/strict";
import test from "node:test";

import { estimateLabelWidth, fitLabel, labelAxisWidth } from "../src/lib/chartLabels.js";

const IPV6 = "2001:db8:85a3:8d3:1319:8a2e:370:7348";
const FULL_IPV6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
const IPV4 = ["255.255.255.255", "192.168.100.200", "10.0.0.2", "[IP 01]"];

test("IPv4 labels fit the 104 px axis whole at any chart width", () => {
  for (const chartWidth of [0, 300, 1000]) assert.equal(labelAxisWidth(IPV4, chartWidth, { min: 104, fontSize: 11 }), 104);
  for (const label of IPV4) assert.equal(fitLabel(label, 104 - 8, 11), label);
});

test("a long IPv6 label widens the axis and shows in full when the chart has room", () => {
  const width = labelAxisWidth([IPV6, "10.0.0.2"], 700, { min: 104, fontSize: 11 });
  assert.ok(width > 104, `axis ${width}`);
  assert.equal(fitLabel(IPV6, width - 8, 11), IPV6);
});

test("on a narrow chart the axis is capped at half its width and the IPv6 label keeps both ends", () => {
  for (const label of [IPV6, FULL_IPV6]) {
    const width = labelAxisWidth([label, "10.0.0.2"], 300, { min: 104, fontSize: 11 });
    assert.equal(width, 150);
    const shown = fitLabel(label, width - 8, 11);
    assert.match(shown, /^[\da-f:]+…[\da-f:]+$/);
    assert.ok(shown.length < label.length);
    assert.ok(label.startsWith(shown.split("…")[0]) && label.endsWith(shown.split("…")[1]), shown);
    assert.ok(estimateLabelWidth(shown, 11) <= width - 8, shown);
  }
});

test("a fitted label never needs more room than it was given", () => {
  for (let room = 0; room <= 260; room += 1) {
    const shown = fitLabel(FULL_IPV6, room, 11);
    assert.ok(shown === "" || estimateLabelWidth(shown, 11) <= room, `${room}: ${shown}`);
    assert.ok(shown === FULL_IPV6 || shown === "" || shown.includes("…"), `${room}: ${shown}`);
  }
});

test("width estimates never undercut the widest common sans-serif glyphs", () => {
  // DejaVu Sans, the widest fallback, at 11 px: digits 7.0, colon 3.7, period 3.5, ellipsis 11.0.
  assert.ok(estimateLabelWidth("0", 11) >= 7.0);
  assert.ok(estimateLabelWidth(":", 11) >= 3.7);
  assert.ok(estimateLabelWidth(".", 11) >= 3.5);
  assert.ok(estimateLabelWidth("…", 11) >= 11);
  assert.ok(estimateLabelWidth("W", 11) >= 10.9);
});
