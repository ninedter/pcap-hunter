import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { InvestigateScreen } from "../src/features/investigate/InvestigateScreen.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { evidencePage, evidenceRecord } from "./fixtures/evidence.js";
import { installWorkbenchFetch, jsonResponse } from "./fetch.js";

const IP = "203.0.113.10";

// [sub-page id, h1 label, role and name of a landmark only that sub-page renders]
const PAGES = [
  ["evidence", "Evidence", "heading", { level: 2, name: "Complete saved evidence inventory" }],
  ["traffic", "Traffic", "heading", { level: 2, name: "Additional traffic views" }],
  ["mitre-attack", "MITRE ATT&CK", "tablist", { name: "MITRE view" }],
  ["threat-intel", "Threat intel", "heading", { level: 2, name: "IOC triage" }],
  ["raw-data", "Raw data", "heading", { level: 2, name: "Complete saved flow inventory" }],
];

function workbenchFor(overrides = {}) {
  const payload = completedAnalysis(overrides);
  return {
    ...payload,
    analysisChoices: [],
    activeResourceId: () => payload.active_analysis_id,
    selectAnalysis: vi.fn(),
    lookupWhois: vi.fn(async () => null),
  };
}

function serveEvidence() {
  return installWorkbenchFetch(completedAnalysis(), (call) => {
    if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
    const kind = new URL(call.url, "http://127.0.0.1").searchParams.get("kind");
    if (kind === "evidence") return jsonResponse(evidencePage({ items: [evidenceRecord({ value: IP })] }));
    return jsonResponse(evidencePage({ items: [] }));
  });
}

function renderInvestigate(subPage, workbench = workbenchFor()) {
  const onNavigate = vi.fn();
  const view = render(<InvestigateScreen workbench={workbench} subPage={subPage} onNavigate={onNavigate} onOpenTrafficView={vi.fn()} />);
  const show = (next) => view.rerender(<InvestigateScreen workbench={workbench} subPage={next} onNavigate={onNavigate} onOpenTrafficView={vi.fn()} />);
  return { ...view, onNavigate, show };
}

describe("investigate sub-pages", () => {
  it("renders the sub-page named in the route", async () => {
    serveEvidence();
    const { show } = renderInvestigate("evidence");
    for (const [id, label, role, options] of PAGES) {
      show(id);
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(label);
      expect(await screen.findByRole(role, options)).toBeVisible();
      // Only the named sub-page is mounted; the others' content is gone.
      for (const [otherId, , otherRole, otherOptions] of PAGES) {
        if (otherId !== id) expect(screen.queryByRole(otherRole, otherOptions)).toBeNull();
      }
    }
  });

  it("falls back to Evidence for a missing or unknown sub-page and ignores the legacy tab state", async () => {
    serveEvidence();
    window.history.replaceState({ investigateTab: "raw" }, "", "/investigate");
    const { show } = renderInvestigate(null);
    expect(screen.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
    expect(await screen.findByRole("heading", { level: 2, name: "Complete saved evidence inventory" })).toBeVisible();
    show("trafic");
    expect(screen.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
  });

  it("evidence → open traffic for an IP keeps the IP on the traffic page", async () => {
    serveEvidence();
    const user = userEvent.setup();
    const { onNavigate, show } = renderInvestigate("evidence");
    await user.click(await screen.findByRole("button", { name: new RegExp(IP.replaceAll(".", "\\.")) }));
    const panel = (await screen.findByRole("heading", { level: 2, name: IP })).closest("section");
    await user.click(within(panel).getByRole("button", { name: "Open in traffic replay" }));
    expect(onNavigate).toHaveBeenLastCalledWith("investigate/traffic");

    // The router answers with the Traffic sub-page on the same (not remounted) screen.
    show("traffic");
    expect(screen.getByRole("heading", { level: 1, name: "Traffic" })).toBeVisible();
    expect(await screen.findByLabelText("Filter traffic by IP", {}, { timeout: 5_000 })).toHaveValue(IP);

    // A traffic shortcut drops the pending IP and opens its sub-page.
    await user.click(screen.getByRole("button", { name: /^Flow anomalies\s*\..*— open Raw data$/ }));
    expect(onNavigate).toHaveBeenLastCalledWith("investigate/raw-data");
    show("raw-data");
    expect(await screen.findByRole("heading", { level: 2, name: "Complete saved flow inventory" })).toBeVisible();
    show("traffic");
    expect(await screen.findByRole("heading", { level: 2, name: "Additional traffic views" })).toBeVisible();
    expect(screen.queryByLabelText("Filter traffic by IP")).toBeNull();
  });

  it("keeps the pivot IP into Traffic and drops it once the menu leaves Traffic", async () => {
    serveEvidence();
    const user = userEvent.setup();
    const { onNavigate, show } = renderInvestigate("evidence");
    await user.click(await screen.findByRole("button", { name: new RegExp(IP.replaceAll(".", "\\.")) }));
    const panel = (await screen.findByRole("heading", { level: 2, name: IP })).closest("section");
    await user.click(within(panel).getByRole("button", { name: "Open in traffic replay" }));
    expect(onNavigate).toHaveBeenLastCalledWith("investigate/traffic");

    // Evidence → Traffic is the pivot itself: the IP survives the sub-page switch.
    show("traffic");
    expect(await screen.findByLabelText("Filter traffic by IP", {}, { timeout: 5_000 })).toHaveValue(IP);

    // The menu or the phone picker (no in-page shortcut) leaves Traffic after it used the IP.
    show("threat-intel");
    expect(await screen.findByRole("heading", { level: 2, name: "IOC triage" })).toBeVisible();
    show("traffic");
    expect(await screen.findByRole("heading", { level: 2, name: "Additional traffic views" })).toBeVisible();
    expect(screen.queryByLabelText("Filter traffic by IP")).toBeNull();
  });

  it("reports a cleared Raw data scope to the app shell", async () => {
    serveEvidence();
    const user = userEvent.setup();
    const workbench = workbenchFor();
    const mapFlows = { analysisId: workbench.activeResourceId(), endpoint: IP };
    window.history.replaceState({ mapFlows, trafficProtocol: "UDP" }, "", "/investigate/raw-data");
    const onFlowScopeCleared = vi.fn();
    render(<InvestigateScreen workbench={workbench} subPage="raw-data" onNavigate={vi.fn()} onOpenTrafficView={vi.fn()} onFlowScopeCleared={onFlowScopeCleared} />);
    await screen.findByRole("heading", { level: 2, name: "Complete saved flow inventory" });

    await user.click(screen.getByRole("button", { name: "Clear", exact: true }));
    expect(window.history.state).toEqual({ trafficProtocol: "UDP" });
    expect(onFlowScopeCleared).toHaveBeenCalledTimes(1);
  });

  it("no investigation tablist remains", async () => {
    serveEvidence();
    const { show } = renderInvestigate("evidence");
    for (const [id, , role, options] of PAGES) {
      show(id);
      await screen.findByRole(role, options);
      expect(screen.queryByRole("tablist", { name: "Investigation workspace" })).toBeNull();
      expect(screen.queryByRole("tab", { name: "Evidence" })).toBeNull();
      expect(screen.queryByRole("tab", { name: "Raw data" })).toBeNull();
    }
    // MITRE ATT&CK keeps its own inner tabs.
    show("mitre-attack");
    expect(await screen.findByRole("tablist", { name: "MITRE view" })).toBeVisible();
  });
});
