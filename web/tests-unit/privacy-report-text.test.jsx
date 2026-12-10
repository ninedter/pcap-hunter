import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { resetPrivacyRegistry } from "../src/privacy.js";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { renderScreen } from "./render.jsx";

// True positions, as the bootstrap carries them: GeoJSON [lon, lat] per destination, lat/lon for home.
const PARIS = [2.3522, 48.8566];
const TOKYO = [139.6917, 35.6895];
const HOME = { lat: 25.0478, lon: 121.5319, city: "Taipei", country: "Taiwan", continent: "Asia" };

const destination = (ip, city, country, continent, coordinates, packets) => ({
  ip, city, country, continent, coordinates, packets,
  bytes: "1.0 KB", byte_count: 1024, protocols: ["TCP", "TLS"], traffic_slices: [{ protocol: "TCP", packets, bytes: 1024 }],
  status: "Review", assessed: true, assessment: "Review", color: "#ffbd59",
});

// Free text names every position: exact destination pairs in both orders and units, and the home rounded.
const REPORT = [
  "## Summary",
  `The host beaconed to Paris (${PARIS[1]}, ${PARIS[0]}) every 60 s and to Tokyo at ${TOKYO[1]}°N ${TOKYO[0]}°E.`,
  `GeoIP placed the capture host at ${HOME.lat.toFixed(2)}, ${HOME.lon.toFixed(2)}; the raw fix was ${HOME.lat}/${HOME.lon}.`,
].join("\n");

/** A completed analysis with the fields and shapes the server sends for a geolocated capture. */
function geolocatedAnalysis() {
  return completedAnalysis({
    config: { cfg_home_lat: HOME.lat, cfg_home_lon: HOME.lon, cfg_home_city: HOME.city, cfg_home_country: HOME.country, cfg_home_continent: HOME.continent },
    dashboard: {
      report: REPORT,
      llm_report: {
        schema_version: 1, snapshot_id: "snapshot-1", outcome: "resolved", prompted_evidence_count: 2, dropped_claims: 0,
        summary: `Beaconing to ${PARIS[1]}, ${PARIS[0]}.`,
        claims: [{ statement: `Destination near ${TOKYO[1]}, ${TOKYO[0]} received 20 packets.`, evidence: [] }],
      },
      home: HOME,
      map_flows: [
        destination("203.0.113.10", "Paris", "France", "Europe", PARIS, 40),
        destination("198.51.100.20", "Tokyo", "Japan", "Asia", TOKYO, 20),
      ],
      map_flows_total: 2,
    },
  });
}

/** Every printed form of a true coordinate that the fixture's data and free text contain. */
const TRUE_COORDINATES = [...PARIS, ...TOKYO, HOME.lat, HOME.lon]
  .flatMap((value) => [String(value), value.toFixed(2)]);

let downloads;
let restore;

beforeEach(() => {
  resetPrivacyRegistry();
  downloads = [];
  const originalCreate = URL.createObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  let pending = null;
  URL.createObjectURL = (blob) => {
    pending = blob;
    return "blob:privacy-test";
  };
  HTMLAnchorElement.prototype.click = function recordDownload() {
    if (this.download && pending) downloads.push({ name: this.download, blob: pending });
    pending = null;
  };
  restore = () => {
    URL.createObjectURL = originalCreate;
    HTMLAnchorElement.prototype.click = originalClick;
  };
});

afterEach(() => restore());

async function downloaded(name) {
  await waitFor(() => expect(downloads.map((item) => item.name)).toContain(name));
  return downloads.find((item) => item.name === name).blob.text();
}

function expectNoTrueCoordinate(text, label) {
  for (const value of TRUE_COORDINATES) expect(text.includes(value), `${label} contains ${value}`).toBe(false);
}

it("exports a privacy-view dashboard without destination or home coordinates, even in the report text", async () => {
  window.history.replaceState(null, "", "/dashboard?privacy=1");
  const { user } = await renderScreen(DashboardScreen, {}, geolocatedAnalysis());
  await user.click(screen.getByRole("button", { name: "Export dashboard" }));

  const text = await downloaded("pcap-hunter-dashboard.json");
  expectNoTrueCoordinate(text, "Dashboard JSON");
  const { dashboard } = JSON.parse(text);
  expect(dashboard.report).toContain("Paris ([COORDINATES]) every 60 s");
  expect(dashboard.report).toContain("capture host at [COORDINATES]; the raw fix was [COORDINATES].");
  expect(dashboard.home).toMatchObject({ lat: 0, lon: 0 });
  for (const flow of dashboard.map_flows) expect(flow.coordinates).toEqual([0, 0]);
});

it("exports the same dashboard with its coordinates outside privacy view", async () => {
  window.history.replaceState(null, "", "/dashboard");
  const { user } = await renderScreen(DashboardScreen, {}, geolocatedAnalysis());
  await user.click(screen.getByRole("button", { name: "Export dashboard" }));

  const { dashboard } = JSON.parse(await downloaded("pcap-hunter-dashboard.json"));
  expect(dashboard.report).toBe(REPORT);
  expect(dashboard.home).toMatchObject({ lat: HOME.lat, lon: HOME.lon });
});

it("shows and downloads the AI report in privacy view without coordinates", async () => {
  window.history.replaceState(null, "", "/reports/ai-report?privacy=1");
  const { user, show } = await renderScreen(ReportsScreen, { subPage: "ai-report" }, geolocatedAnalysis());
  const report = /** @type {HTMLElement} */ (document.querySelector(".report-document"));
  await within(report).findByText(/every 60 s/, {}, { timeout: 15_000 });
  expectNoTrueCoordinate(report.textContent || "", "AI report page");
  expect(report).toHaveTextContent("Paris ([COORDINATES]) every 60 s");

  show("exports");
  const card = screen.getByRole("heading", { name: "Markdown investigation report" }).closest("article");
  await user.click(within(card).getByRole("button", { name: /Download/ }));
  const markdown = await downloaded("pcap-hunter-report.md");
  expectNoTrueCoordinate(markdown, "Markdown report");
  expect(markdown).toContain("Paris ([COORDINATES]) every 60 s");
});
