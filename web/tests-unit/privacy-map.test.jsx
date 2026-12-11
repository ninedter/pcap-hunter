import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { resetPrivacyRegistry, sanitizeWorkbenchPayload } from "../src/privacy.js";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { installWorkbenchFetch } from "./fetch.js";

const flow = (ip, city, country, continent, coordinates, packets) => ({
  ip, city, country, continent, coordinates, packets, bytes: "1 KB", byte_count: 1024, protocols: ["TCP"],
  traffic_slices: [], status: "Expected", assessed: true, assessment: "Expected", color: "#47a8ff",
});

// True positions whose printed values are easy to search for in the DOM.
const HOME = { lat: 25.0478, lon: 121.5319, city: "Taipei", country: "Taiwan", continent: "Asia" };
const FLOWS = [
  flow("203.0.113.10", "Paris", "France", "Europe", [2.3522, 48.8566], 40),
  flow("203.0.113.11", "Madrid", "Spain", "Europe", [-3.7038, 40.4168], 30),
  flow("198.51.100.20", "Tokyo", "Japan", "Asia", [139.6917, 35.6895], 20),
  flow("198.51.100.30", "Chicago", "United States", "North America", [-87.6298, 41.8781], 18),
  flow("198.51.100.40", "Sydney", "Australia", "Oceania", [151.2093, -33.8688], 16),
  flow("198.51.100.50", "Sao Paulo", "Brazil", "South America", [-46.6333, -23.5505], 14),
  flow("198.51.100.60", "Nairobi", "Kenya", "Africa", [36.8219, -1.2921], 12),
  flow("198.51.100.70", "McMurdo", "Antarctica", "Antarctica", [166.6681, -77.8463], 10),
  flow("192.0.2.80", "Unknown", "Unknown", "Unknown", [12.4964, 41.9028], 5),
];
const TRUE_COORDINATE_STRINGS = [HOME.lat, HOME.lon, ...FLOWS.flatMap((item) => item.coordinates)].map(String);
const CONTINENTS = ["Africa", "Antarctica", "Asia", "Europe", "North America", "Oceania", "South America"];

beforeEach(() => resetPrivacyRegistry());

function maskedDashboard() {
  return sanitizeWorkbenchPayload({ dashboard: { home: HOME, map_flows: FLOWS } }).dashboard;
}

async function renderMap(dashboard, { privacy }) {
  window.history.replaceState(null, "", privacy ? "/dashboard?privacy=1" : "/dashboard");
  const client = installWorkbenchFetch({}, () => undefined);
  const view = render(<DashboardScreen workbench={completedAnalysis({ dashboard })} onNavigate={vi.fn()} />);
  // The map module loads lazily; allow for a cold import on a busy machine.
  await screen.findByText("Selected destination", {}, { timeout: 15_000 });
  const map = /** @type {HTMLElement} */ (view.container.querySelector("#world-flow-map"));
  return { ...view, ...client, map };
}

function translateOf(node) {
  const match = /translate\(\s*(-?[\d.e+-]+)[\s,]+(-?[\d.e+-]+)\s*\)/.exec(node?.getAttribute("transform") || "");
  return match ? [Number(match[1]), Number(match[2])] : null;
}

/** Destination markers by label, with their projected [x, y] on the map canvas. */
function markerPoints(map) {
  return Object.fromEntries([...map.querySelectorAll(".map-marker")].map((node) => [
    node.getAttribute("aria-label").split(",")[0],
    translateOf(node),
  ]));
}

const apart = ([ax, ay], [bx, by]) => Math.hypot(ax - bx, ay - by) > 1;

/** The map's current zoom factor, read from the zoomable group's transform. */
function mapZoom(map) {
  return Number(/scale\(([^)]+)\)/.exec(map.querySelector(".rsm-zoomable-group")?.getAttribute("transform") || "")?.[1]);
}

/** Wheel-zoom the map canvas, then let d3-zoom end the gesture (it waits 150 ms after the last wheel). */
async function wheelZoom(map, deltaY) {
  await act(async () => {
    fireEvent.wheel(map.querySelector(".rsm-svg > g"), { deltaY, clientX: 400, clientY: 300 });
    await new Promise((resolve) => setTimeout(resolve, 300));
  });
}

async function pressEnterOn(map, label) {
  const marker = [...map.querySelectorAll(".map-marker")].find((node) => node.getAttribute("aria-label").startsWith(`${label},`));
  await act(async () => {
    fireEvent.keyDown(marker, { key: "Enter" });
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

const markerLabels = (map) => [...map.querySelectorAll(".map-marker .map-label")].map((node) => node.textContent).sort();

it("plots privacy-view destinations on fixed continent points, not at 0,0 and not at their true positions", async () => {
  const masked = maskedDashboard();
  const zeroView = await renderMap(masked, { privacy: false });
  const zeroPoints = Object.values(markerPoints(zeroView.map));
  zeroView.unmount();
  const trueView = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: false });
  const truePoints = Object.values(markerPoints(trueView.map));
  trueView.unmount();

  const privateView = await renderMap(masked, { privacy: true });
  const privatePoints = markerPoints(privateView.map);
  privateView.unmount();

  expect(Object.keys(privatePoints).sort()).toEqual(CONTINENTS);
  for (const [label, point] of Object.entries(privatePoints)) {
    expect(point, label).not.toBeNull();
    for (const zero of zeroPoints) expect(apart(point, zero), `${label} sits at 0,0`).toBe(true);
    for (const real of truePoints) expect(apart(point, real), `${label} sits at a true position`).toBe(true);
  }

  // Placement comes from the continent alone: unmasked input lands on the same points.
  const rawPrivateView = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: true });
  expect(markerPoints(rawPrivateView.map)).toEqual(privatePoints);
});

it("keeps every continent label clear of the others in privacy view", async () => {
  const { map } = await renderMap(maskedDashboard(), { privacy: true });
  const labels = [...map.querySelectorAll(".map-marker")].map((node) => ({
    text: node.querySelector(".map-label")?.textContent || "",
    point: translateOf(node),
  }));
  expect(labels.map((label) => label.text).sort()).toEqual(CONTINENTS);
  for (const [index, a] of labels.entries()) {
    for (const b of labels.slice(index + 1)) {
      // 10px labels centred over their markers: about 3.3px per character either side, plus the halo.
      const dx = Math.abs(a.point[0] - b.point[0]);
      const dy = Math.abs(a.point[1] - b.point[1]);
      const clear = dx >= (a.text.length + b.text.length) * 3.3 + 8 || dy >= 24;
      expect(clear, `${a.text} overlaps ${b.text} (dx ${dx}, dy ${dy})`).toBe(true);
    }
  }
});

it("hides the home anchor and its flow arcs in privacy view", async () => {
  const publicView = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: false });
  const homeTransform = publicView.map.querySelector(".map-label.home")?.parentElement?.getAttribute("transform");
  expect(homeTransform).toBeTruthy();
  publicView.unmount();

  const { map } = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: true });
  expect(map.querySelector(".map-label.home")).toBeNull();
  expect(map.querySelectorAll(".map-flow")).toHaveLength(0);
  expect(map.innerHTML).not.toContain(homeTransform);
  expect(map.textContent).not.toContain("Taipei");
  expect(within(map).getByLabelText(/^World map showing/).getAttribute("aria-label")).not.toContain("Taipei");
});

it("leaves no true coordinate in the privacy-view map container", async () => {
  const publicView = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: false });
  const trueTransforms = [...publicView.map.querySelectorAll("g[transform]")]
    .filter((node) => node.matches(".map-marker") || node.querySelector(":scope > .map-label.home"))
    .map((node) => node.getAttribute("transform"));
  expect(trueTransforms.length).toBeGreaterThan(1);
  publicView.unmount();

  const { map } = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: true });
  const html = map.innerHTML;
  for (const value of TRUE_COORDINATE_STRINGS) expect(html, value).not.toContain(value);
  for (const transform of trueTransforms) expect(html, transform).not.toContain(transform);
  for (const element of map.querySelectorAll("*")) {
    for (const attribute of element.getAttributeNames().filter((name) => name.startsWith("data-"))) {
      for (const value of TRUE_COORDINATE_STRINGS) expect(element.getAttribute(attribute)).not.toContain(value);
    }
  }
});

it("makes no network request from the privacy-view map, even while selecting and zooming", async () => {
  const xhrOpen = vi.spyOn(XMLHttpRequest.prototype, "open");
  const { map, fetchMock } = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: true });
  for (const label of CONTINENTS) await pressEnterOn(map, label);
  await wheelZoom(map, -800);
  await pressEnterOn(map, "Europe");
  await wheelZoom(map, 800);

  // The map draws from bundled geometry: no fetch, no XHR, and nothing that loads a tile or image.
  expect(fetchMock).not.toHaveBeenCalled();
  expect(xhrOpen).not.toHaveBeenCalled();
  expect(map.querySelectorAll("img, image, picture, source, iframe, object, embed, link, script, video, audio")).toHaveLength(0);
  for (const element of map.querySelectorAll("*")) {
    for (const attribute of ["src", "srcset", "href", "xlink:href", "poster"]) {
      expect(element.getAttribute(attribute), `${element.tagName} ${attribute}`).toBeNull();
    }
  }
  expect(map.innerHTML).not.toMatch(/url\(/i);
});

it("says in privacy view which destinations are not plotted and that the home anchor is hidden", async () => {
  const masked = maskedDashboard();
  const unknown = masked.map_flows.find((item) => item.continent === "Unknown");
  const { container, map } = await renderMap(masked, { privacy: true });

  expect(container.querySelector(".filter-count")).toHaveTextContent(
    "8 mapped destinations · 1 without a known continent, not plotted · home anchor hidden",
  );
  const notPlotted = within(map).getByText("Not plotted · continent unknown").closest(".flow-list-title");
  expect(notPlotted).toHaveTextContent("1");
  expect(within(map).getByRole("button", { name: new RegExp(unknown.ip.replace(/[[\]]/g, "\\$&")) })).toBeVisible();
});

it("shows one packet and handles a missing packet count in unplotted rows", async () => {
  const masked = maskedDashboard();
  const unknown = masked.map_flows.find(item => item.continent === "Unknown");
  unknown.packets = 1;
  const missing = { ...unknown, ip: "[IP 99]", packets: undefined };
  masked.map_flows.push(missing);
  const { map } = await renderMap(masked, { privacy: true });
  const row = ip => within(map).getByText(ip, { selector: ".flow-tree-endpoint strong" }).closest("button");
  expect(within(row(unknown.ip)).getByText("1 packet", { exact: true })).toBeVisible();
  expect(row(missing.ip)).not.toHaveTextContent("NaN");
  expect(row(missing.ip)).toHaveTextContent("Packet count unavailable");
});

it("keeps the home anchor, arcs and zoom-detail copy outside privacy view", async () => {
  const { container, map } = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: false });

  expect(map.querySelector(".map-label.home")).toHaveTextContent("Taipei");
  expect(map.querySelectorAll(".map-flow").length).toBe(map.querySelectorAll(".map-marker").length);
  expect(map).toHaveTextContent("Taipei → public destinations · zoom reveals continent, country, then city detail");
  expect(container.querySelector(".filter-count")).toHaveTextContent("9 mapped destinations · home anchor included");
  expect(within(map).queryByText("Not plotted · continent unknown")).toBeNull();
});

it("keeps the current zoom when a privacy-view marker is selected", async () => {
  const { map } = await renderMap(maskedDashboard(), { privacy: true });
  expect(mapZoom(map)).toBe(1);
  await pressEnterOn(map, "Europe");
  expect(mapZoom(map)).toBe(1);

  await wheelZoom(map, -800);
  const zoomed = mapZoom(map);
  expect(zoomed).toBeGreaterThan(2.75);
  await pressEnterOn(map, "Asia");
  expect(mapZoom(map)).toBe(zoomed);
  expect(markerLabels(map)).toEqual(CONTINENTS);
  expect(map.querySelector(".map-marker.selected")?.getAttribute("aria-label")).toMatch(/^Asia,/);
});

it("still drills down from a continent marker outside privacy view", async () => {
  const { map } = await renderMap({ home: HOME, map_flows: FLOWS }, { privacy: false });
  expect(mapZoom(map)).toBe(1);
  await pressEnterOn(map, "Europe");
  expect(mapZoom(map)).toBe(1.9);
  expect(markerLabels(map)).toContain("France");
});
