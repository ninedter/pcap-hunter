import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useEffect } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "../src/App.jsx";
import { PageHeading } from "../src/components/PageHeading.jsx";
import { lastSubPage, rememberSubPage } from "../src/lib/lastSubPage.js";
import { SECTIONS } from "../src/routes.js";
import { installWorkbenchFetch } from "./fetch.js";
import { buildBootstrap } from "./fixtures/bootstrap.js";

// The lazy section screens are replaced by probes that record the props App passes, so these
// tests check routing alone. Screens render from `subPage` in their own tasks.
const probe = vi.hoisted(() => ({ props: {}, mounts: {}, scopes: {} }));

function ProbeScreen({ name, ...props }) {
  probe.props[name] = props;
  useEffect(() => {
    probe.mounts[name] = (probe.mounts[name] || 0) + 1;
    // The map-flow scope this mount was created for (EvidenceExplorer reads it on mount).
    probe.scopes[name] = window.history.state?.mapFlows ?? null;
  }, []);
  const section = SECTIONS.find((item) => item.id === name);
  const page = section.subPages.find((item) => item.id === props.subPage);
  return (
    <div className="screen">
      <PageHeading section={page ? section.label : undefined} title={page ? page.label : section.label} description={`${name} probe`} />
    </div>
  );
}

function probeModule(name, exportName) {
  const Screen = (props) => <ProbeScreen name={name} {...props} />;
  return { default: Screen, [exportName]: Screen };
}

vi.mock("../src/features/dashboard/DashboardScreen.jsx", () => probeModule("dashboard", "DashboardScreen"));
vi.mock("../src/features/visualizations/VisualizationsScreen.jsx", () => probeModule("visualizations", "VisualizationsScreen"));
vi.mock("../src/features/findings/FindingsScreen.jsx", () => probeModule("findings", "FindingsScreen"));
vi.mock("../src/features/investigate/InvestigateScreen.jsx", () => probeModule("investigate", "InvestigateScreen"));
vi.mock("../src/features/reports/ReportsScreen.jsx", () => probeModule("reports", "ReportsScreen"));
vi.mock("../src/features/cases/CasesScreen.jsx", () => probeModule("cases", "CasesScreen"));
vi.mock("../src/features/settings/SettingsScreen.jsx", () => probeModule("settings", "SettingsScreen"));

const STORAGE_KEY = "pcap-hunter:last-subpages";

function renderAt(url, state = null) {
  window.history.replaceState(state, "", url);
  installWorkbenchFetch(buildBootstrap());
  return render(<App />);
}

/** Wait until the named probe has rendered `subPage`, then return the props it received. */
async function screenProps(name, subPage = null) {
  await waitFor(() => expect(probe.props[name]?.subPage ?? null).toBe(subPage));
  return probe.props[name];
}

const fullPath = () => `${window.location.pathname}${window.location.search}${window.location.hash}`;

beforeEach(() => {
  probe.props = {};
  probe.mounts = {};
  probe.scopes = {};
});

/** Raw data's "clear", as EvidenceExplorer does it: drop the scope from the entry and report it. */
function clearFlowScope() {
  const { mapFlows: _cleared, ...rest } = window.history.state;
  window.history.replaceState(rest, "");
  act(() => probe.props.investigate.onFlowScopeCleared());
}

describe("app shell routing", () => {
  it("root redirects to analyze upload with replace", async () => {
    window.history.replaceState(null, "", "/");
    const entries = window.history.length;
    installWorkbenchFetch(buildBootstrap());
    render(<App />);

    expect(window.location.pathname).toBe("/analyze/upload");
    expect(window.history.length).toBe(entries);
    // Analyze is the eager screen, so this is its real heading: the sub-page name, with the
    // section as a plain label above it.
    const heading = await screen.findByRole("heading", { level: 1, name: "Upload & configure" });
    expect(heading).toBeVisible();
    expect(heading.previousElementSibling).toHaveTextContent("Analyze");
    await screen.findByText("Ready to analyze");
  });

  it("legacy investigate tab state redirects with replace and keeps the pivot", async () => {
    const mapFlows = { analysisId: "analysis-1", endpoint: "9.9.9.9" };
    window.history.replaceState(null, "", "/findings");
    const entries = window.history.length;
    renderAt("/investigate?analysis_id=analysis-1", { investigateTab: "raw", mapFlows });

    expect(fullPath()).toBe("/investigate/raw-data?analysis_id=analysis-1");
    expect(window.history.length).toBe(entries);
    expect(window.history.state.mapFlows).toEqual(mapFlows);
    await screenProps("investigate", "raw-data");
  });

  it("bare section uses the last visited sub-page", async () => {
    renderAt("/investigate/raw-data");
    const investigate = await screenProps("investigate", "raw-data");

    act(() => investigate.onNavigate("findings"));
    const findings = await screenProps("findings");
    act(() => findings.onNavigate("investigate"));

    expect(window.location.pathname).toBe("/investigate/raw-data");
    await screenProps("investigate", "raw-data");
  });

  it("bare section without a visit opens its first sub-page", async () => {
    renderAt("/findings");
    const findings = await screenProps("findings");

    act(() => findings.onNavigate("reports"));

    expect(window.location.pathname).toBe("/reports/full-report");
    await screenProps("reports", "full-report");
  });

  it("popstate restores sub-page and pivot state", async () => {
    renderAt("/findings");
    const findings = await screenProps("findings");

    act(() => findings.onNavigate("investigate/traffic", { trafficProtocol: "UDP" }));
    const investigate = await screenProps("investigate", "traffic");
    expect(window.history.state).toEqual({ trafficProtocol: "UDP" });
    act(() => investigate.onNavigate("reports/exports"));
    await screenProps("reports", "exports");
    expect(window.history.state?.trafficProtocol).toBeUndefined();

    delete probe.props.investigate;
    act(() => window.history.back());

    await waitFor(() => expect(window.location.pathname).toBe("/investigate/traffic"));
    await screenProps("investigate", "traffic");
    expect(window.history.state.trafficProtocol).toBe("UDP");
  });

  it("switching sub-pages keeps the section screen mounted", async () => {
    renderAt("/investigate/evidence");
    const investigate = await screenProps("investigate", "evidence");

    act(() => investigate.onNavigate("investigate/traffic"));
    await screenProps("investigate", "traffic");

    expect(probe.mounts.investigate).toBe(1);
  });

  it("switching sub-pages keeps a map-flow pivot and the mounted screen", async () => {
    const mapFlows = { analysisId: "analysis-1", snapshotId: "s-1", endpoint: "9.9.9.9" };
    renderAt("/investigate/raw-data", { mapFlows, evidenceQuery: "9.9.9.9" });
    const investigate = await screenProps("investigate", "raw-data");

    act(() => investigate.onNavigate("investigate/traffic"));
    await screenProps("investigate", "traffic");
    expect(window.location.pathname).toBe("/investigate/traffic");
    expect(window.history.state).toEqual({ mapFlows, evidenceQuery: "9.9.9.9" });
    expect(probe.mounts.investigate).toBe(1);

    // Back to Raw data through the picker: the flow list is still scoped to the pivot.
    const picker = screen.getByRole("navigation", { name: "Investigate pages" });
    fireEvent.click(within(picker).getByRole("link", { name: "Raw data" }));
    await screenProps("investigate", "raw-data");
    expect(window.history.state.mapFlows).toEqual(mapFlows);
    expect(probe.mounts.investigate).toBe(1);

    act(() => window.history.back());
    await screenProps("investigate", "traffic");
    expect(window.history.state.mapFlows).toEqual(mapFlows);
    expect(probe.mounts.investigate).toBe(1);
  });

  it("a sub-page switch after the flow scope was cleared keeps the screen mounted", async () => {
    renderAt("/investigate/raw-data", { mapFlows: { analysisId: "analysis-1", endpoint: "9.9.9.9" } });
    const investigate = await screenProps("investigate", "raw-data");
    clearFlowScope();

    act(() => investigate.onNavigate("investigate/traffic"));
    await screenProps("investigate", "traffic");
    expect(window.history.state?.mapFlows).toBeUndefined();
    expect(probe.mounts.investigate).toBe(1);

    act(() => window.history.back());
    await screenProps("investigate", "raw-data");
    expect(probe.mounts.investigate).toBe(1);
  });

  it("a new flow scope within the section remounts and leaves the frame return behind", async () => {
    const first = { analysisId: "analysis-1", snapshotId: "s-1", instanceKey: "worker", endpoint: "9.9.9.9" };
    const second = { analysisId: "analysis-1", snapshotId: "s-1", instanceKey: "broker", endpoint: "9.9.9.9" };
    const frameReturn = { analysisId: "analysis-1", snapshotId: "s-1", flowId: "flow-1", frame: 2, index: 1 };
    renderAt("/investigate/raw-data", { mapFlows: first, frameReturn });
    const investigate = await screenProps("investigate", "raw-data");

    act(() => investigate.onNavigate("investigate/raw-data", { mapFlows: second }));
    await waitFor(() => expect(probe.mounts.investigate).toBe(2));
    expect(window.history.state).toEqual({ mapFlows: second });

    act(() => window.history.back());
    await waitFor(() => expect(probe.mounts.investigate).toBe(3));
    expect(window.history.state).toEqual({ mapFlows: first, frameReturn });
  });

  it("Back and Forward across a cleared frame pivot mount the scope each entry shows", async () => {
    const first = { analysisId: "analysis-1", snapshotId: "s-1", instanceKey: "worker", endpoint: "9.9.9.9" };
    const second = { analysisId: "analysis-1", snapshotId: "s-1", instanceKey: "broker", endpoint: "9.9.9.9" };
    renderAt("/investigate/raw-data", { mapFlows: first });
    const investigate = await screenProps("investigate", "raw-data");
    act(() => investigate.onNavigate("investigate/raw-data", { mapFlows: second }));
    await waitFor(() => expect(probe.mounts.investigate).toBe(2));
    clearFlowScope();

    act(() => window.history.back());
    await waitFor(() => expect(probe.mounts.investigate).toBe(3));
    expect(probe.scopes.investigate).toEqual(first);

    // The second entry was cleared, so it must not show the first entry's scope.
    act(() => window.history.forward());
    await waitFor(() => expect(probe.mounts.investigate).toBe(4));
    expect(probe.scopes.investigate).toBeNull();
  });

  it("a multi-entry Back to an unscoped entry drops the mounted scope", async () => {
    const mapFlows = { analysisId: "analysis-1", snapshotId: "s-1", endpoint: "9.9.9.9" };
    renderAt("/investigate/evidence");
    const investigate = await screenProps("investigate", "evidence");
    act(() => investigate.onNavigate("investigate/raw-data", { mapFlows }));
    await waitFor(() => expect(probe.mounts.investigate).toBe(2));
    act(() => probe.props.investigate.onNavigate("investigate/traffic"));
    await screenProps("investigate", "traffic");
    expect(probe.mounts.investigate).toBe(2);

    act(() => window.history.go(-2));
    await screenProps("investigate", "evidence");
    await waitFor(() => expect(probe.mounts.investigate).toBe(3));
    expect(probe.scopes.investigate).toBeNull();
  });

  it("returning to a scoped entry after a clear mounts that scope again", async () => {
    const mapFlows = { analysisId: "analysis-1", snapshotId: "s-1", endpoint: "9.9.9.9" };
    renderAt("/investigate/raw-data", { mapFlows });
    const investigate = await screenProps("investigate", "raw-data");
    act(() => investigate.onNavigate("investigate/traffic"));
    await screenProps("investigate", "traffic");
    act(() => probe.props.investigate.onNavigate("investigate/raw-data"));
    await screenProps("investigate", "raw-data");
    clearFlowScope();
    expect(probe.mounts.investigate).toBe(1);

    // Straight back to the first Raw data entry (same sub-page), which still carries the scope.
    act(() => window.history.go(-2));
    await waitFor(() => expect(probe.mounts.investigate).toBe(2));
    expect(window.history.state.mapFlows).toEqual(mapFlows);
    expect(probe.scopes.investigate).toEqual(mapFlows);
  });

  it("another section never inherits the previous section's pivots", async () => {
    const mapFlows = { analysisId: "analysis-1", endpoint: "9.9.9.9" };
    renderAt("/investigate/raw-data", { mapFlows, trafficProtocol: "UDP" });
    const investigate = await screenProps("investigate", "raw-data");

    act(() => investigate.onNavigate("findings"));
    const findings = await screenProps("findings");
    expect(window.history.state).toEqual({});

    act(() => findings.onNavigate("dashboard", { mapProcess: { pid: 42 } }));
    const dashboard = await screenProps("dashboard");
    expect(window.history.state).toEqual({ mapProcess: { pid: 42 } });

    // A later visit from the menu opens the last sub-page without the old scope.
    act(() => dashboard.onNavigate("investigate"));
    await screenProps("investigate", "raw-data");
    expect(window.location.pathname).toBe("/investigate/raw-data");
    expect(window.history.state).toEqual({});
    expect(probe.mounts.investigate).toBe(2);
  });

  it("focus moves to the page heading after navigation", async () => {
    renderAt("/findings");
    const findingsHeading = await screen.findByRole("heading", { level: 1, name: "Findings" });
    expect(findingsHeading).not.toHaveFocus();

    act(() => probe.props.findings.onNavigate("investigate/evidence"));
    const evidence = await screen.findByRole("heading", { level: 1, name: "Evidence" });
    await waitFor(() => expect(evidence).toHaveFocus());

    act(() => probe.props.investigate.onNavigate("investigate/traffic"));
    const traffic = await screen.findByRole("heading", { level: 1, name: "Traffic" });
    await waitFor(() => expect(traffic).toHaveFocus());

    act(() => window.history.back());
    const back = await screen.findByRole("heading", { level: 1, name: "Evidence" });
    await waitFor(() => expect(back).toHaveFocus());
  });

  it("the skip link leaves focus on main, with no route change and no new entry", async () => {
    const mapFlows = { analysisId: "analysis-1", snapshotId: "s-1", endpoint: "9.9.9.9" };
    renderAt("/investigate/raw-data", { mapFlows });
    const heading = await screen.findByRole("heading", { level: 1, name: "Raw data" });
    const main = document.getElementById("main-content");
    const entries = window.history.length;

    await userEvent.setup().click(screen.getByRole("link", { name: "Skip to main content" }));
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)));

    expect(main).toHaveFocus();
    expect(heading).not.toHaveFocus();
    expect(probe.mounts.investigate).toBe(1);
    expect(fullPath()).toBe("/investigate/raw-data");
    expect(window.history.length).toBe(entries);
    expect(window.history.state.mapFlows).toEqual(mapFlows);
  });

  it("a hash-only history move is not a route change", async () => {
    const mapFlows = { analysisId: "analysis-1", snapshotId: "s-1", endpoint: "9.9.9.9" };
    renderAt("/investigate/raw-data", { mapFlows });
    const heading = await screen.findByRole("heading", { level: 1, name: "Raw data" });
    const main = document.getElementById("main-content");
    let popstates = 0;
    const countPopstate = () => { popstates += 1; };
    window.addEventListener("popstate", countPopstate);
    try {
      act(() => main.focus());

      // A fragment move adds an entry with no state; the page on screen stays as it is.
      act(() => { window.location.hash = "#main-content"; });
      await waitFor(() => expect(popstates).toBe(1));
      await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
      expect(main).toHaveFocus();
      expect(heading).not.toHaveFocus();
      expect(probe.mounts.investigate).toBe(1);

      act(() => window.history.back());
      await waitFor(() => expect(popstates).toBe(2));
      await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
      expect(fullPath()).toBe("/investigate/raw-data");
      expect(main).toHaveFocus();
      expect(probe.mounts.investigate).toBe(1);
      expect(window.history.state.mapFlows).toEqual(mapFlows);
    } finally {
      window.removeEventListener("popstate", countPopstate);
    }

    // A real sub-page change afterwards still focuses its heading and keeps the scope.
    act(() => probe.props.investigate.onNavigate("investigate/traffic"));
    const traffic = await screen.findByRole("heading", { level: 1, name: "Traffic" });
    await waitFor(() => expect(traffic).toHaveFocus());
    expect(probe.mounts.investigate).toBe(1);
    expect(window.history.state.mapFlows).toEqual(mapFlows);
  });

  it("privacy query survives navigation", async () => {
    renderAt("/investigate/evidence?privacy=1");
    const investigate = await screenProps("investigate", "evidence");

    act(() => investigate.onNavigate("findings"));

    expect(fullPath()).toBe("/findings?privacy=1");
    await screenProps("findings");
  });

  it("a trailing slash is replaced once, so the current page's menu link adds no entry", async () => {
    window.history.replaceState(null, "", "/findings");
    const entries = window.history.length;
    renderAt("/investigate/traffic/?privacy=1");
    expect(fullPath()).toBe("/investigate/traffic?privacy=1");
    expect(window.history.length).toBe(entries);
    await screenProps("investigate", "traffic");

    const menu = screen.getByRole("navigation", { name: "Primary navigation" });
    fireEvent.click(within(menu).getByRole("link", { name: "Traffic" }));
    expect(fullPath()).toBe("/investigate/traffic?privacy=1");
    expect(window.history.length).toBe(entries);
  });

  it("a legacy view param is dropped once and never carried to later URLs", async () => {
    renderAt("/?view=runs&privacy=1");
    expect(fullPath()).toBe("/analyze/run-queue?privacy=1");
    expect(await screen.findByRole("heading", { level: 1, name: "Run queue" })).toBeVisible();

    await userEvent.setup().click(screen.getByRole("button", { name: "New analysis" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Upload & configure" })).toBeVisible();
    expect(fullPath()).toBe("/analyze/upload?privacy=1");

    const picker = screen.getByRole("navigation", { name: "Analyze pages" });
    fireEvent.click(within(picker).getByRole("link", { name: "Run queue" }));
    expect(fullPath()).toBe("/analyze/run-queue?privacy=1");
  });

  it("the menu marks a section with sub-pages as current and only its sub-page link as the page", async () => {
    renderAt("/investigate/traffic?privacy=1");
    const investigate = await screenProps("investigate", "traffic");
    const menu = screen.getByRole("navigation", { name: "Primary navigation" });
    expect(within(menu).getByRole("button", { name: "Investigate", exact: true })).toHaveAttribute("aria-current", "true");
    const pages = () => within(menu).queryAllByRole("link").filter((link) => link.getAttribute("aria-current") === "page");
    expect(pages().map((link) => link.textContent)).toEqual(["Traffic"]);
    expect(within(menu).getByRole("link", { name: "Evidence" })).toHaveAttribute("href", "/investigate/evidence?privacy=1");

    act(() => investigate.onNavigate("findings"));
    await screenProps("findings");
    expect(within(menu).getByRole("button", { name: "Findings", exact: true })).toHaveAttribute("aria-current", "page");
    expect(within(menu).getByRole("button", { name: "Investigate", exact: true })).not.toHaveAttribute("aria-current");
    expect(pages()).toEqual([]);
  });

  it("pivots no longer write the legacy investigate tab", async () => {
    renderAt("/findings");
    const findings = await screenProps("findings");

    act(() => findings.onNavigate("investigate/threat-intel", { evidenceQuery: "198.51.100.7" }));

    expect(window.location.pathname).toBe("/investigate/threat-intel");
    expect(window.history.state).toEqual({ evidenceQuery: "198.51.100.7" });
  });

  it("additional traffic views open visualization pages and dashboard anchors", async () => {
    renderAt("/investigate/traffic?privacy=1");
    const investigate = await screenProps("investigate", "traffic");

    act(() => investigate.onOpenTrafficView("packet-size-histogram"));
    expect(fullPath()).toBe("/visualizations/packet-sizes?privacy=1");
    const visualizations = await screenProps("visualizations", "packet-sizes");
    expect(visualizations.onNavigate).toBeTypeOf("function");
    const chart = await screen.findByRole("heading", { level: 1, name: "Packet sizes" });
    await waitFor(() => expect(chart).toHaveFocus());

    act(() => investigate.onOpenTrafficView("world-flow-map"));
    expect(fullPath()).toBe("/dashboard?privacy=1#world-flow-map");
    const dashboard = await screen.findByRole("heading", { level: 1, name: "Dashboard" });
    expect(dashboard).not.toHaveFocus();
  });

  it("passes the sub-page and navigation to every section screen", async () => {
    renderAt("/settings/runtime-logs");
    const settings = await screenProps("settings", "runtime-logs");
    expect(settings.onNavigate).toBeTypeOf("function");

    act(() => settings.onNavigate("cases"));
    const cases = await screenProps("cases");
    expect(cases.onNavigate).toBeTypeOf("function");
  });
});

describe("last visited sub-page", () => {
  it("remembers one sub-page per section in session storage", () => {
    rememberSubPage("investigate", "traffic");
    rememberSubPage("settings", "runtime-logs");

    expect(lastSubPage("investigate")).toBe("traffic");
    expect(lastSubPage("reports")).toBeNull();
    expect(JSON.parse(sessionStorage.getItem(STORAGE_KEY))).toEqual({ investigate: "traffic", settings: "runtime-logs" });
  });

  it("ignores corrupt or stale stored values", () => {
    sessionStorage.setItem(STORAGE_KEY, "{not json");
    expect(lastSubPage("investigate")).toBeNull();

    sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ investigate: "trafic", settings: 3 }));
    expect(lastSubPage("investigate")).toBeNull();
    expect(lastSubPage("settings")).toBeNull();
  });

  it("ignores storage failures", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage disabled");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("storage disabled");
    });

    expect(() => rememberSubPage("investigate", "traffic")).not.toThrow();
    expect(lastSubPage("investigate")).toBeNull();
  });
});
