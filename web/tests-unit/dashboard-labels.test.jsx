import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { computeAccessibleName } from "dom-accessibility-api";
import { expect, it, vi } from "vitest";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { TrafficGlance } from "../src/features/dashboard/TrafficGlance.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";
import { installWorkbenchFetch } from "./fetch.js";

function visibleTextParts(element) {
  const parts = [];
  const walk = (node) => {
    if (node.nodeType === Node.TEXT_NODE) {
      const text = node.textContent.trim();
      if (text) parts.push(text);
      return;
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    if (node.getAttribute("aria-hidden") === "true") return;
    if (node.classList.contains("visually-hidden")) return;
    for (const child of node.childNodes) walk(child);
  };
  walk(element);
  return parts;
}

function expectAccessibleNameContainsVisibleText(button) {
  const name = computeAccessibleName(button);
  const parts = visibleTextParts(button);
  expect(parts.length).toBeGreaterThan(0);
  let cursor = 0;
  for (const part of parts) {
    const index = name.toLowerCase().indexOf(part.toLowerCase(), cursor);
    expect(index, `expected "${name}" to contain visible text "${part}" after offset ${cursor}`).toBeGreaterThanOrEqual(cursor);
    cursor = index + part.length;
  }
  return name;
}

it("gives Busiest hosts and Destination countries buttons accessible names containing their visible text", async () => {
  const onOpenHost = vi.fn();
  const onCountrySelect = vi.fn();
  const user = userEvent.setup();
  const dashboard = {
    protocol_distribution: [{ name: "TCP", bytes: 4096, packets: 12, flow_count: 2, percent: 100 }],
    protocols: [{ name: "TCP", value: 2, color: "#2b8de0" }],
    map_flows: [
      { ip: "198.51.100.10", country: "United States", packets: 1200, byte_count: 2048 },
      { ip: "203.0.113.5", country: "Germany", packets: 1, byte_count: 512 },
    ],
    endpoint_ranking: [
      { ip: "192.0.2.10", bytes: 1536, sent_bytes: 1024, received_bytes: 512 },
      { ip: "198.51.100.10", bytes: 2048, sent_bytes: 0, received_bytes: 2048 },
    ],
  };

  const { rerender } = render(
    <TrafficGlance
      dashboard={dashboard}
      activeProtocol="All"
      activeQuery=""
      onProtocolSelect={vi.fn()}
      onCountrySelect={onCountrySelect}
      onOpenHost={onOpenHost}
      onOpenProtocolBreakdown={vi.fn()}
    />,
  );

  const hostsCard = screen.getByRole("heading", { name: "Busiest hosts" }).closest("article");
  const hostButtons = within(hostsCard).getAllByRole("button");
  expect(hostButtons).toHaveLength(2);
  for (const button of hostButtons) {
    const name = expectAccessibleNameContainsVisibleText(button);
    expect(name).not.toMatch(/[↑↓]/);
    expect(name).toContain("sent");
    expect(name).toContain("received");
    expect(name).toContain("open drill-down");
  }

  const hostButton = within(hostsCard).getByRole("button", {
    name: "192.0.2.10 1.5\u00a0KiB 1.0\u00a0KiB sent, 512\u00a0B received — open drill-down",
  });
  await user.click(hostButton);
  expect(onOpenHost).toHaveBeenCalledWith("192.0.2.10");

  const countriesCard = screen.getByRole("heading", { name: "Destination countries" }).closest("article");
  const countryButtons = within(countriesCard).getAllByRole("button");
  expect(countryButtons).toHaveLength(2);
  for (const button of countryButtons) {
    const name = expectAccessibleNameContainsVisibleText(button);
    expect(name).toContain("show on the map");
  }

  const usButton = within(countriesCard).getByRole("button", {
    name: "United States 1,200 packets 1 endpoint 2.0\u00a0KiB — show on the map",
  });
  await user.click(usButton);
  expect(onCountrySelect).toHaveBeenCalledWith("United States");

  rerender(
    <TrafficGlance
      dashboard={dashboard}
      activeProtocol="All"
      activeQuery="United States"
      onProtocolSelect={vi.fn()}
      onCountrySelect={onCountrySelect}
      onOpenHost={onOpenHost}
      onOpenProtocolBreakdown={vi.fn()}
    />,
  );

  const activeUsButton = within(countriesCard).getByRole("button", {
    name: "United States 1,200 packets 1 endpoint 2.0\u00a0KiB — clear map filter",
  });
  expect(activeUsButton).toHaveAttribute("aria-pressed", "true");
  expectAccessibleNameContainsVisibleText(activeUsButton);
});

it("gives Top 10 IP and domain buttons accessible names starting with their visible text", async () => {
  const onNavigate = vi.fn();
  const user = userEvent.setup();
  installWorkbenchFetch();
  const data = completedAnalysis({
    dashboard: {
      top_ips: [
        { name: "192.0.2.10", value: 42 },
        { name: "198.51.100.10", value: 17 },
      ],
      top_domains: [
        { name: "beacon.example", value: 9 },
      ],
      endpoint_ranking: [
        { ip: "192.0.2.10", bytes: 1536, sent_bytes: 1024, received_bytes: 512 },
      ],
    },
  });

  render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "analysis-1" }} onNavigate={onNavigate} />);

  const topSection = screen.getByRole("heading", { name: "Top 10 analysis" }).closest("section");
  const ipButton = within(topSection).getByRole("button", { name: "192.0.2.10 42 — open evidence" });
  expectAccessibleNameContainsVisibleText(ipButton);
  expect(computeAccessibleName(ipButton).startsWith("192.0.2.10 42")).toBe(true);

  await user.click(ipButton);
  expect(onNavigate).toHaveBeenCalledWith("investigate/evidence", {
    evidenceQuery: "192.0.2.10",
    evidenceFocus: "192.0.2.10",
  });

  await user.click(within(topSection).getByRole("button", { name: "Domain view" }));
  const domainButton = within(topSection).getByRole("button", { name: "beacon.example 9 — open evidence" });
  expectAccessibleNameContainsVisibleText(domainButton);
  expect(computeAccessibleName(domainButton).startsWith("beacon.example 9")).toBe(true);
});
