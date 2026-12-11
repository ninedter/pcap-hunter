// @ts-check
import { afterEach, expect, test, vi } from "vitest";
import { cleanup, render } from "@testing-library/react";

import { LogsSettings } from "../src/features/settings/LogsSettings.jsx";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const jobs = [
  {
    submitted_at: "2026-12-10T04:00:00Z",
    status: "done",
    name: "macbook-capture-with-a-long-name.pcapng",
    stage: "Complete",
    error: "",
  },
];

test("an overflowing runtime log is a labelled, keyboard-reachable region", () => {
  // jsdom has no layout: report a log wider than its box, as on a 390 px screen.
  vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(1040);
  const { container } = render(<LogsSettings jobs={jobs} />);
  const log = /** @type {HTMLElement} */ (container.querySelector("pre"));
  expect(log.getAttribute("role")).toBe("region");
  expect(log.getAttribute("aria-label")).toBe("Runtime log entries");
  expect(log.tabIndex).toBe(0);
  expect(log.textContent).toContain("macbook-capture-with-a-long-name.pcapng");
});

test("a log that fits adds no tab stop", () => {
  const { container } = render(<LogsSettings jobs={jobs} />);
  const log = /** @type {HTMLElement} */ (container.querySelector("pre"));
  expect(log.hasAttribute("tabindex")).toBe(false);
  expect(log.hasAttribute("role")).toBe(false);
});
