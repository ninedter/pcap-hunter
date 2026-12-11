import { act, cleanup, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { TrafficOverview } from "../src/components/TrafficOverview.jsx";

// A 36-character address: longer than the 104 px axis that IPv4 labels use.
const IPV6 = "2001:db8:85a3:8d3:1319:8a2e:370:7348";

function renderTopTalkers(talkers, chartWidth) {
  vi.stubGlobal("ResizeObserver", class {
    constructor(callback) { this.callback = callback; }
    observe(target) { this.callback([{ target, contentRect: { width: chartWidth, height: 190 } }]); }
    unobserve() {}
    disconnect() {}
  });
  render(<TrafficOverview expanded data={{ flows: 3, protocols: [], traffic: [], top_talkers: talkers }} />);
  const panel = screen.getByText("Top talkers").closest(".chart-panel");
  const labels = [...panel.querySelectorAll(".recharts-yAxis-tick-labels .recharts-cartesian-axis-tick-label")];
  return { panel, labels, text: (label) => label.querySelector("text") };
}

it("keeps IPv4 talker labels whole on the 104 px axis at desktop and phone widths", () => {
  for (const width of [800, 320]) {
    const { labels, text } = renderTopTalkers([{ name: "255.255.255.255", bytes: 9000 }, { name: "10.0.0.2", bytes: 1200 }], width);
    expect(labels.map((label) => text(label).textContent)).toEqual(["255.255.255.255", "10.0.0.2"]);
    for (const label of labels) {
      // The label ends at margin (8) + axis width (104) − tick gap (8), as it did before long labels were fitted.
      expect(text(label).getAttribute("x")).toBe("104");
      expect(label.querySelector("title")).toBeNull();
      expect(text(label)).not.toHaveAttribute("aria-hidden");
    }
    cleanup();
  }
});

it("widens the axis to show a long IPv6 talker in full when the chart has room", () => {
  const { labels, text } = renderTopTalkers([{ name: IPV6, bytes: 9000 }, { name: "10.0.0.2", bytes: 1200 }], 800);
  expect(labels.map((label) => text(label).textContent)).toEqual([IPV6, "10.0.0.2"]);
  expect(Number(text(labels[0]).getAttribute("x"))).toBeGreaterThan(104);
  expect(labels[0].querySelector("title")).toBeNull();
});

it("shortens a long IPv6 talker around a visible ellipsis at phone width and exposes the full value", async () => {
  const { panel, labels, text } = renderTopTalkers([{ name: IPV6, bytes: 9000 }, { name: "10.0.0.2", bytes: 1200 }], 320);
  const shown = text(labels[0]).textContent;
  expect(shown).toContain("…");
  expect(shown).not.toBe(IPV6);
  expect(shown.startsWith("2001:db8")).toBe(true);
  expect(shown.endsWith("7348")).toBe(true);
  // Hover: the SVG title is the native tooltip. Screen readers: a group named by that title, with the
  // shortened text hidden so it is not read as a different address. (jsdom only names an <svg> from
  // its title; Chromium names the group, which the e2e smoke checks.)
  const group = within(panel).getByRole("group");
  expect(group.firstElementChild?.tagName).toBe("title");
  expect(group.firstElementChild).toHaveTextContent(IPV6);
  expect(group).toContainElement(text(labels[0]));
  expect(text(labels[0])).toHaveAttribute("aria-hidden", "true");
  expect(text(labels[1]).textContent).toBe("10.0.0.2");
  // Keyboard focus on the chart opens its tooltip, a live region, on the first talker's full address.
  const surface = panel.querySelector("svg.recharts-surface");
  expect(surface).toHaveAttribute("tabindex", "0");
  await act(async () => { surface.focus(); });
  expect(await within(panel).findByRole("status")).toHaveTextContent(IPV6);
});
