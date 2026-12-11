import { render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TrafficReplay } from "../src/TrafficReplay.jsx";

const event = {
  timestamp: 1796803200, offset_seconds: 0, flow_id: "flow-1",
  src: "10.0.0.2", sport: 52000, src_scope: "private",
  dst: "192.0.2.5", dport: 443, dst_scope: "public", protocol: "TCP", sampled_length: 1024,
};
const replayOf = (events) => ({ events, coverage: "complete", returned_event_count: events.length });

// trafficReplay.css draws endpoint labels at 15 px and dots at r=15 with a 3-unit stroke.
const LABEL = 15;
const DOT_REACH = 15 + 1.5;

function observeWidth(width) {
  vi.stubGlobal("ResizeObserver", class {
    constructor(callback) { this.callback = callback; }
    observe(target) { this.callback([{ target, contentRect: { width, height: 240 } }]); }
    disconnect() {}
  });
}

function drawing(name = /10\.0\.0\.2 port 52000 to 192\.0\.2\.5 port 443/) {
  const svg = screen.getByRole("img", { name });
  const [source, destination] = svg.querySelectorAll(".traffic-replay__endpoint");
  const [sourceLabel, destinationLabel] = svg.querySelectorAll(".traffic-replay__endpoint-label");
  const y = (element, attribute) => Number(element.getAttribute(attribute));
  return { svg, source, destination, sourceLabel, destinationLabel, y };
}

afterEach(() => {
  delete SVGElement.prototype.getComputedTextLength;
});

it("draws the selected path 1:1 in stacked lanes on a phone-width card, labels off their dots", () => {
  observeWidth(308);
  render(<TrafficReplay replay={replayOf([event])} />);
  const { svg, source, destination, sourceLabel, destinationLabel, y } = drawing();
  expect(svg).toHaveAttribute("viewBox", "0 0 308 240");
  expect(sourceLabel).toHaveTextContent("10.0.0.2:52000");
  expect(destinationLabel).toHaveTextContent("192.0.2.5:443");
  expect(y(sourceLabel, "y") + LABEL * 0.3).toBeLessThanOrEqual(y(source, "cy") - DOT_REACH);
  expect(y(destinationLabel, "y") - LABEL).toBeGreaterThanOrEqual(y(destination, "cy") + DOT_REACH);
  expect(svg.querySelectorAll(".traffic-replay__svg-lane")).toHaveLength(3);
  expect(svg.querySelector(".traffic-replay__protocol-label").textContent).toBe("TCP · 1.0\u00a0KiB · 1 packet");
});

it("keeps the 1000-unit desktop drawing and lifts each endpoint label off its dot", () => {
  observeWidth(1096);
  render(<TrafficReplay replay={replayOf([event])} />);
  const { svg, source, destination, sourceLabel, destinationLabel, y } = drawing();
  expect(svg).toHaveAttribute("viewBox", "0 0 1000 250");
  expect([y(source, "cx"), y(destination, "cx")]).toEqual([220, 820]);
  for (const [label, dot] of [[sourceLabel, source], [destinationLabel, destination]]) {
    expect(y(label, "x")).toBe(y(dot, "cx"));
    expect(y(label, "y") + LABEL * 0.3).toBeLessThanOrEqual(y(dot, "cy") - DOT_REACH);
  }
});

it("fits an endpoint label wider than a phone card inside it instead of letting it clip", () => {
  observeWidth(308);
  SVGElement.prototype.getComputedTextLength = function getComputedTextLength() {
    return this.textContent.length > 30 ? 420 : 120;
  };
  const longSource = { ...event, src: "2001:db8:85a3:1234:5678:8a2e:370:7334", sport: 65535 };
  render(<TrafficReplay replay={replayOf([longSource])} />);
  const { sourceLabel, destinationLabel } = drawing(/2001:db8:85a3:1234:5678:8a2e:370:7334 port 65535/);
  expect(sourceLabel).toHaveTextContent("2001:db8:85a3:1234:5678:8a2e:370:7334:65535");
  expect(sourceLabel).toHaveAttribute("textLength", "300");
  expect(sourceLabel).toHaveAttribute("lengthAdjust", "spacingAndGlyphs");
  expect(destinationLabel).not.toHaveAttribute("textLength");
});
