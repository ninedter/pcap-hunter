import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { AXE_ALLOWLIST } from "./axe-allowlist.js";

const tinyPcap = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../tests/fixtures/tiny.pcap");

test.describe("workbench smokes", () => {
  test.describe.configure({ mode: "serial", timeout: 180_000 });

  test("bootstrap loads without serious accessibility violations", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveTitle("PCAP Hunter");
    await expect(page.getByRole("heading", { level: 1, name: "Analyze" })).toBeVisible();
    await expect(page.getByText("Ready to analyze")).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Primary navigation" })).toBeVisible();
    await expectNoSeriousAxeViolations(page, "bootstrap");
  });

  test("uploading tiny.pcap reaches a completed analysis", async ({ page }) => {
    await page.goto("/");
    await page.locator("input[type=file]").setInputFiles(tinyPcap);
    await expect(page.getByText("tiny.pcap")).toBeVisible();
    // Offline policy still allows the default local LM Studio endpoint.
    // Leaving the toggle on makes the job call localhost:1234 and the smoke can hang.
    await page.getByRole("checkbox", { name: /Generate AI threat report/ }).uncheck();
    await page.getByRole("button", { name: "Analyze capture" }).click();

    const completed = page.getByText("Analysis completed and was autosaved to its case.");
    const failed = page.getByText("Analysis failed", { exact: true });
    await expect(completed.or(failed)).toBeVisible({ timeout: 150_000 });
    if (await failed.isVisible()) {
      throw new Error(`Analysis failed:\n${await page.locator(".run-layout").innerText()}`);
    }
    await expect(page.getByText("Analysis complete", { exact: true })).toBeVisible();
  });

  test("findings and evidence render on a new page", async ({ page }) => {
    await page.goto("/findings");
    const verdict = page.locator("[aria-live=polite] h2");
    await expect(verdict).toBeVisible();
    await expect(verdict).not.toHaveText(/No analysis yet|Loading analysis|Verdict unavailable/);
    await expect(verdict).toHaveText(/risk/i);

    await page.getByRole("button", { name: "Investigate" }).click();
    await expect(page.getByRole("heading", { name: "Complete saved evidence inventory" })).toBeVisible({ timeout: 30_000 });
  });

  test("findings and investigate have no serious accessibility violations", async ({ page }) => {
    await page.goto("/findings");
    const verdict = page.locator("[aria-live=polite] h2");
    await expect(verdict).toBeVisible();
    await expect(verdict).toHaveText(/risk/i);
    await expectNoSeriousAxeViolations(page, "findings");

    await page.goto("/investigate");
    await expect(page.getByRole("heading", { name: "Complete saved evidence inventory" })).toBeVisible({ timeout: 30_000 });
    await expectNoSeriousAxeViolations(page, "investigate");
  });
});

async function expectNoSeriousAxeViolations(page, label) {
  const results = await new AxeBuilder({ page }).analyze();
  const blocking = results.violations.flatMap((violation) => {
    const serious = violation.impact === "serious" || violation.impact === "critical";
    if (!serious) return [];
    const entries = AXE_ALLOWLIST.filter((entry) => entry.id === violation.id);
    if (entries.some((entry) => !entry.target)) return [];
    const nodes = violation.nodes.filter((node) => {
      const target = node.target.join(" ");
      return !entries.some((entry) => entry.target && target.includes(entry.target));
    });
    return nodes.length ? [{ ...violation, nodes }] : [];
  });
  const detail = blocking.map((violation) => {
    const nodes = violation.nodes.map((node) => node.target.join(" ")).slice(0, 5).join("; ");
    return `${violation.id} (${violation.impact}): ${violation.help} [${nodes}]`;
  }).join("\n");
  expect(blocking, `${label}\n${detail}`).toEqual([]);
}
