import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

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

  it("navigates in the app instead of reloading the page", async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    window.history.replaceState(null, "", "/investigate/evidence");
    render(<SubPageNav section="investigate" subPage="evidence" onNavigate={onNavigate} />);

    await user.click(screen.getByRole("link", { name: "Traffic" }));

    expect(onNavigate).toHaveBeenCalledWith("investigate/traffic");
    expect(window.location.pathname).toBe("/investigate/evidence");
  });

  it.each(["dashboard", "findings", "cases"])("renders nothing for %s, which has no sub-pages", (section) => {
    const { container } = render(<SubPageNav section={section} subPage={null} onNavigate={vi.fn()} />);

    expect(container).toBeEmptyDOMElement();
  });
});
