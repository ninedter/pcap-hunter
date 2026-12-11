import { readFileSync } from "node:fs";
import { join } from "node:path";

import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { Sidebar } from "../src/components/AppShell.jsx";

const SYSTEM = { healthy: true, tools: [{ name: "Zeek", ready: true }] };

function sidebarProps(route, extra = {}) {
  return { route, onNavigate: vi.fn(), system: SYSTEM, version: "3.2.0", ...extra };
}

function renderSidebar(route, extra) {
  const props = sidebarProps(route, extra);
  const user = userEvent.setup();
  const view = render(<Sidebar {...props} />);
  const rerender = (nextRoute, nextExtra = {}) => view.rerender(<Sidebar {...props} route={nextRoute} {...nextExtra} />);
  return { user, onNavigate: props.onNavigate, rerender };
}

describe("accordion sidebar", () => {
  it("current section is open and marks the current page", () => {
    renderSidebar({ section: "investigate", subPage: "traffic" });

    const list = document.getElementById("nav-sub-investigate");
    expect(list).toBeVisible();
    const links = within(list).getAllByRole("link");
    expect(links.map((link) => link.textContent)).toEqual(["Evidence", "Traffic", "MITRE ATT&CK", "Threat intel", "Raw data"]);
    expect(within(list).getByRole("link", { name: "Traffic" })).toHaveAttribute("aria-current", "page");
    for (const name of ["Evidence", "MITRE ATT&CK", "Threat intel", "Raw data"]) {
      expect(within(list).getByRole("link", { name })).not.toHaveAttribute("aria-current");
    }
    // Exactly one "current page" in the menu: the sub-page, not its section.
    expect(document.querySelectorAll('[aria-current="page"]')).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Investigate" })).toHaveAttribute("aria-current", "true");

    // The current section's arrow is decorative, never a control.
    expect(screen.queryByRole("button", { name: /Investigate pages/ })).not.toBeInTheDocument();
    // Other sections stay closed.
    expect(screen.queryByRole("link", { name: "Full report" })).not.toBeInTheDocument();
    expect(document.getElementById("nav-sub-reports")).not.toBeVisible();
  });

  it("arrow opens another section without navigating", async () => {
    const { user, onNavigate } = renderSidebar({ section: "investigate", subPage: "traffic" });

    const arrow = screen.getByRole("button", { name: "Show Visualizations pages" });
    expect(arrow).toHaveAttribute("aria-expanded", "false");
    expect(arrow).toHaveAttribute("aria-controls", "nav-sub-visualizations");
    expect(document.getElementById("nav-sub-visualizations")).not.toBeVisible();

    await user.click(arrow);

    expect(arrow).toHaveAttribute("aria-expanded", "true");
    expect(arrow).toHaveAccessibleName("Hide Visualizations pages");
    const list = document.getElementById("nav-sub-visualizations");
    expect(list).toBeVisible();
    expect(within(list).getAllByRole("link").map((link) => link.textContent)).toEqual([
      "Sankey flow",
      "Network graph",
      "Process connections",
      "Packet sizes",
      "Inter-arrival times",
      "Traffic heatmap",
      "Attack timeline",
    ]);
    // Opening another section does not close the current one.
    expect(document.getElementById("nav-sub-investigate")).toBeVisible();
    expect(onNavigate).not.toHaveBeenCalled();

    await user.click(arrow);
    expect(arrow).toHaveAttribute("aria-expanded", "false");
    expect(arrow).toHaveAccessibleName("Show Visualizations pages");
    expect(list).not.toBeVisible();
    expect(onNavigate).not.toHaveBeenCalled();
  });

  it("arrow-opened sections close after navigating to another section", async () => {
    const { user, rerender } = renderSidebar({ section: "investigate", subPage: "traffic" });
    await user.click(screen.getByRole("button", { name: "Show Visualizations pages" }));
    await user.click(screen.getByRole("button", { name: "Show Settings pages" }));

    // Moving between sub-pages of the same section keeps them open.
    rerender({ section: "investigate", subPage: "raw-data" });
    expect(document.getElementById("nav-sub-visualizations")).toBeVisible();
    expect(document.getElementById("nav-sub-settings")).toBeVisible();

    rerender({ section: "reports", subPage: "exports" });

    expect(document.getElementById("nav-sub-reports")).toBeVisible();
    expect(screen.getByRole("link", { name: "Exports" })).toHaveAttribute("aria-current", "page");
    for (const id of ["visualizations", "settings", "investigate"]) {
      expect(document.getElementById(`nav-sub-${id}`)).not.toBeVisible();
    }
    expect(screen.getByRole("button", { name: "Show Visualizations pages" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: "Show Investigate pages" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("button", { name: /Reports pages/ })).not.toBeInTheDocument();

    // Coming back (Back, or the section button) does not bring them back.
    rerender({ section: "investigate", subPage: "traffic" });
    for (const id of ["visualizations", "settings"]) {
      expect(document.getElementById(`nav-sub-${id}`)).not.toBeVisible();
    }
    expect(screen.getByRole("button", { name: "Show Visualizations pages" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: "Show Settings pages" })).toHaveAttribute("aria-expanded", "false");
  });

  it("the current section's caret lets clicks through to its button", () => {
    // Unit tests run with `css: false`, so load the menu's own stylesheet for this check.
    const style = document.createElement("style");
    style.textContent = readFileSync(join(import.meta.dirname, "../src/components/sidebar.css"), "utf8");
    document.head.append(style);
    try {
      renderSidebar({ section: "investigate", subPage: "traffic" });
      const caret = document.querySelector(".nav-caret");
      expect(caret).toHaveAttribute("aria-hidden", "true");
      // The caret is painted over the button's right edge; it must never swallow the click.
      expect(getComputedStyle(caret).pointerEvents).toBe("none");
    } finally {
      style.remove();
    }
  });

  it("section button navigates to the bare section", async () => {
    const { user, onNavigate } = renderSidebar({ section: "dashboard", subPage: null });

    await user.click(screen.getByRole("button", { name: "Reports" }));
    expect(onNavigate).toHaveBeenLastCalledWith("reports");

    await user.click(screen.getByRole("button", { name: "Settings" }));
    expect(onNavigate).toHaveBeenLastCalledWith("settings");

    await user.click(screen.getByRole("button", { name: "Visualizations" }));
    expect(onNavigate).toHaveBeenLastCalledWith("visualizations");
    expect(onNavigate).toHaveBeenCalledTimes(3);
  });

  it("sub-page links keep the query", () => {
    window.history.replaceState(null, "", "/investigate/traffic?privacy=1");
    const { onNavigate } = renderSidebar({ section: "investigate", subPage: "traffic" });

    const evidence = screen.getByRole("link", { name: "Evidence" });
    expect(evidence).toHaveAttribute("href", "/investigate/evidence?privacy=1");
    expect(screen.getByRole("link", { name: "Raw data" })).toHaveAttribute("href", "/investigate/raw-data?privacy=1");

    // A plain click stays in the app: the default navigation is cancelled.
    expect(fireEvent.click(evidence)).toBe(false);
    expect(onNavigate).toHaveBeenCalledWith("investigate/evidence");
    expect(window.location.pathname).toBe("/investigate/traffic");

    // A modified click (open in a new tab) is left to the browser.
    onNavigate.mockClear();
    expect(fireEvent.click(evidence, { ctrlKey: true })).toBe(true);
    expect(fireEvent.click(evidence, { metaKey: true })).toBe(true);
    expect(onNavigate).not.toHaveBeenCalled();
  });

  it("flagged settings rows show needs attention", () => {
    const flags = new Set(["threat-intelligence", "data-retention"]);
    const { rerender } = renderSidebar({ section: "settings", subPage: "llm" }, { flags });

    const list = document.getElementById("nav-sub-settings");
    expect(list).toBeVisible();
    expect(within(list).getAllByRole("link")).toHaveLength(9);
    const intel = within(list).getByRole("link", { name: /^Threat intelligence/ });
    expect(intel).toHaveAccessibleName("Threat intelligence Needs attention");
    expect(within(intel).getByRole("img", { name: "Needs attention" })).toBeInTheDocument();
    expect(within(list).getByRole("link", { name: /^Data & retention/ })).toHaveAccessibleName("Data & retention Needs attention");
    expect(within(list).getByRole("link", { name: "LLM & reports" })).toHaveAttribute("aria-current", "page");
    expect(within(list).getAllByRole("img", { name: "Needs attention" })).toHaveLength(2);

    rerender({ section: "settings", subPage: "llm" }, { flags: new Set() });
    expect(screen.queryByRole("img", { name: "Needs attention" })).not.toBeInTheDocument();
  });

  it("sections without sub-pages have no arrow", () => {
    renderSidebar({ section: "dashboard", subPage: null });

    for (const label of ["Dashboard", "Findings", "Cases"]) {
      expect(screen.getByRole("button", { name: label })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: new RegExp(`${label} pages`) })).not.toBeInTheDocument();
      expect(document.getElementById(`nav-sub-${label.toLowerCase()}`)).toBeNull();
    }
    expect(screen.getByRole("button", { name: "Dashboard" })).toHaveAttribute("aria-current", "page");
    for (const label of ["Analyze", "Visualizations", "Investigate", "Reports", "Settings"]) {
      expect(screen.getByRole("button", { name: `Show ${label} pages` })).toHaveAttribute("aria-expanded", "false");
    }
  });

  it("lists every section in order with Settings in the menu foot", () => {
    renderSidebar({ section: "analyze", subPage: "upload" });

    const primary = screen.getByRole("navigation", { name: "Primary navigation" });
    const sectionButtons = within(primary)
      .getAllByRole("button")
      .filter((button) => !button.hasAttribute("aria-expanded"))
      .map((button) => button.textContent);
    expect(sectionButtons).toEqual(["Analyze", "Dashboard", "Visualizations", "Findings", "Investigate", "Reports", "Cases", "Settings"]);
    // Every section row carries its own icon, Visualizations included.
    for (const name of sectionButtons) {
      expect(within(primary).getByRole("button", { name }).querySelector("svg")).not.toBeNull();
    }
    const settings = within(primary).getByRole("button", { name: "Settings" });
    expect(settings.closest(".sidebar-foot")).not.toBeNull();
    expect(screen.getByText("v3.2.0 · Zeek")).toBeInTheDocument();
  });

  it("keyboard order runs section, arrow, then its open sub-pages", async () => {
    const { user } = renderSidebar({ section: "analyze", subPage: "run-queue" });
    await user.click(screen.getByRole("button", { name: "Show Reports pages" }));
    screen.getByRole("button", { name: "Analyze" }).focus();

    const order = [];
    for (let step = 0; step < 9; step += 1) {
      await user.tab();
      order.push(document.activeElement.getAttribute("aria-label") || document.activeElement.textContent);
    }
    expect(order).toEqual([
      "Upload & configure",
      "Run queue",
      "Dashboard",
      "Visualizations",
      "Show Visualizations pages",
      "Findings",
      "Investigate",
      "Show Investigate pages",
      "Reports",
    ]);
    await user.tab();
    expect(document.activeElement).toHaveAccessibleName("Hide Reports pages");
    await user.tab();
    expect(document.activeElement).toHaveAccessibleName("Full report");
  });

  it("scrolls the current section and page into view when the route changes", () => {
    const scrolled = [];
    vi.spyOn(Element.prototype, "scrollIntoView").mockImplementation(function record(options) {
      scrolled.push([this.getAttribute("aria-label") || this.textContent, options]);
    });
    const nearest = { block: "nearest", inline: "nearest" };
    const { rerender } = renderSidebar({ section: "analyze", subPage: "upload" });
    expect(scrolled).toEqual([["Analyze", nearest], ["Upload & configure", nearest]]);

    // Settings sits at the foot of a menu that can be taller than the window (desktop), and the
    // current section can sit past the edge of the phone icon bar.
    scrolled.length = 0;
    rerender({ section: "settings", subPage: "runtime-logs" });
    expect(scrolled).toEqual([["Settings", nearest], ["Runtime logs", nearest]]);

    scrolled.length = 0;
    rerender({ section: "cases", subPage: null });
    expect(scrolled).toEqual([["Cases", nearest]]);

    // Re-rendering without a route change leaves the menu's scroll position alone.
    scrolled.length = 0;
    rerender({ section: "cases", subPage: null }, { version: "3.1.1" });
    expect(scrolled).toEqual([]);
  });
});
