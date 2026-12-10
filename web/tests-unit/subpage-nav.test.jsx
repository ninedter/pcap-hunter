import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { PageHeading } from "../src/components/PageHeading.jsx";
import { SubPageNav } from "../src/components/SubPageNav.jsx";

describe("phone sub-page picker", () => {
  it("lists the section's sub-pages as links in route-table order", () => {
    render(<SubPageNav section="investigate" subPage="evidence" onNavigate={vi.fn()} />);

    const nav = screen.getByRole("navigation", { name: "Investigate pages" });
    expect(nav).toHaveClass("subpage-nav");
    expect(within(nav).getAllByRole("link").map((link) => link.textContent)).toEqual([
      "Evidence",
      "Traffic",
      "MITRE ATT&CK",
      "Threat intel",
      "Raw data",
    ]);
  });

  it("marks only the current sub-page with aria-current", () => {
    render(<SubPageNav section="settings" subPage="runtime-logs" onNavigate={vi.fn()} />);

    const nav = screen.getByRole("navigation", { name: "Settings pages" });
    const current = within(nav).getAllByRole("link").filter((link) => link.getAttribute("aria-current") === "page");
    expect(current).toHaveLength(1);
    expect(current[0]).toHaveTextContent("Runtime logs");
  });

  it("keeps the current query string in every href", () => {
    window.history.replaceState(null, "", "/investigate/evidence?privacy=1");
    render(<SubPageNav section="investigate" subPage="evidence" onNavigate={vi.fn()} />);

    expect(screen.getByRole("link", { name: "Traffic" })).toHaveAttribute("href", "/investigate/traffic?privacy=1");
    expect(screen.getByRole("link", { name: "Evidence" })).toHaveAttribute("href", "/investigate/evidence?privacy=1");
  });

  it("navigates in the app instead of reloading the page", () => {
    const onNavigate = vi.fn();
    render(<SubPageNav section="investigate" subPage="evidence" onNavigate={onNavigate} />);

    // jsdom does not follow links, so the default being cancelled is the evidence of no reload.
    const followed = fireEvent.click(screen.getByRole("link", { name: "Traffic" }));

    expect(followed).toBe(false);
    expect(onNavigate).toHaveBeenCalledWith("investigate/traffic");
  });

  it.each([{ metaKey: true }, { ctrlKey: true }, { shiftKey: true }, { button: 1 }])(
    "leaves a modified click (%o) to the browser",
    (modifier) => {
      const onNavigate = vi.fn();
      render(<SubPageNav section="investigate" subPage="evidence" onNavigate={onNavigate} />);

      const followed = fireEvent.click(screen.getByRole("link", { name: "Traffic" }), modifier);

      expect(followed).toBe(true);
      expect(onNavigate).not.toHaveBeenCalled();
    },
  );

  it("flags the sub-pages that need attention", () => {
    const flags = new Set(["threat-intelligence", "map-location"]);
    const { rerender } = render(<SubPageNav section="settings" subPage="llm" flags={flags} onNavigate={vi.fn()} />);

    const nav = screen.getByRole("navigation", { name: "Settings pages" });
    const flagged = within(nav).getAllByRole("img", { name: "Needs attention" }).map((icon) => icon.closest("a"));
    expect(flagged.map((link) => link.getAttribute("href"))).toEqual([
      "/settings/threat-intelligence",
      "/settings/map-location",
    ]);
    expect(within(nav).getByRole("link", { name: /^Map & location/ })).toHaveAccessibleName("Map & location Needs attention");
    expect(within(nav).getByRole("link", { name: "LLM & reports" })).toHaveAttribute("aria-current", "page");

    rerender(<SubPageNav section="settings" subPage="llm" flags={new Set()} onNavigate={vi.fn()} />);
    expect(within(nav).queryByRole("img", { name: "Needs attention" })).toBeNull();
  });

  it.each(["dashboard", "findings", "cases"])("renders nothing for %s, which has no sub-pages", (section) => {
    const { container } = render(<SubPageNav section={section} subPage={null} onNavigate={vi.fn()} />);

    expect(container).toBeEmptyDOMElement();
  });
});

describe("page heading", () => {
  it("names the section as plain text above the sub-page h1", () => {
    render(<PageHeading section="Investigate" title="Traffic" description="Replay and charts." />);

    const heading = screen.getByRole("heading", { level: 1, name: "Traffic" });
    const label = screen.getByText("Investigate");
    expect(label.tagName).toBe("P");
    expect(label).toHaveClass("page-section-label");
    expect(label.closest("a, button")).toBeNull();
    // The label comes first in the document, directly above the h1.
    expect(label.nextElementSibling).toBe(heading);
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
    expect(heading).toHaveAttribute("tabindex", "-1");
  });

  it("renders no label for a single-page section", () => {
    const { container } = render(<PageHeading title="Findings" description="Verdict first." />);

    expect(container.querySelector(".page-section-label")).toBeNull();
    expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  });
});
