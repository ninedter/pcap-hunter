import { expect, test as playwrightTest } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { allowlistedContrastNode, contrastFingerprint } from "./axe-allowlist.js";

const fixtures = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../tests/fixtures");
const tinyPcap = path.join(fixtures, "tiny.pcap");

const test = playwrightTest.extend({
  baseURL: async ({}, use) => {
    const port = Number(process.env.PCAP_HUNTER_E2E_BOUND_PORT);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("The smoke server did not announce its bound loopback port.");
    }
    await use(`http://127.0.0.1:${port}`);
  },
});

let uploadedAnalysisId = "";

test.describe("workbench smokes", () => {
  test.describe.configure({ mode: "serial", timeout: 180_000 });

  test("bootstrap loads without serious accessibility violations", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveTitle("PCAP Hunter");
    // `/` opens Analyze → Upload & configure; the h1 is the sub-page name.
    await expect(page).toHaveURL(/\/analyze\/upload$/);
    await expect(page.getByRole("heading", { level: 1, name: "Upload & configure" })).toBeVisible();
    await expect(page.getByText("Ready to analyze")).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Primary navigation" })).toBeVisible();
    await expectNoSeriousAxeViolations(page, "analyze");
  });

  test("uploading tiny.pcap reaches a completed analysis", async ({ page }) => {
    await page.goto("/");
    await page.locator("input[type=file]").setInputFiles(tinyPcap);
    await expect(page.getByText("tiny.pcap")).toBeVisible();
    // Offline policy still allows the default local LM Studio endpoint.
    // Leaving the toggle on makes the job call localhost:1234 and the smoke can hang.
    await page.getByRole("checkbox", { name: /Generate AI threat report/ }).uncheck();
    const uploadPromise = page.waitForRequest((request) => (
      request.method() === "POST" && new URL(request.url()).pathname === "/api/ui/uploads"
    ));
    await page.getByRole("button", { name: "Analyze capture" }).click();
    const upload = await uploadPromise;
    const uploadUrl = new URL(upload.url());
    expect(uploadUrl.searchParams.get("include_llm")).toBe("false");
    expect(uploadUrl.searchParams.get("egress_policy")).toBe("offline");

    const completed = page.getByText("Analysis completed and was autosaved to its case.");
    const failed = page.getByText("Analysis failed", { exact: true });
    const rejected = page.getByText("invalid_run_settings");
    await expect(completed.or(failed).or(rejected)).toBeVisible({ timeout: 150_000 });
    if (await rejected.isVisible()) {
      throw new Error("Upload was rejected: invalid_run_settings");
    }
    if (await failed.isVisible()) {
      throw new Error(`Analysis failed:\n${await page.locator(".run-layout").innerText()}`);
    }
    await expect(page.getByText("Analysis complete", { exact: true })).toBeVisible();
    const bootstrap = await page.request.get("/api/ui/bootstrap");
    expect(bootstrap.ok()).toBeTruthy();
    const body = await bootstrap.json();
    expect(body.active_analysis_id).toBeTruthy();
    expect(body.dashboard.egress).toMatchObject({ capture_execution: "in-process", isolation: "none" });
    uploadedAnalysisId = body.active_analysis_id;
    await page.goto("/reports/ai-report");
    await expect(page.getByRole("heading", { level: 1, name: "AI threat report" })).toBeVisible();
    await expect(page.getByText("In process · No container isolation")).toBeVisible();
  });

  test("findings and evidence render on a new page", async ({ page }) => {
    await page.goto("/findings");
    const verdict = page.locator("[aria-live=polite] h2");
    await expect(verdict).toBeVisible();
    await expect(verdict).not.toHaveText(/No analysis yet|Loading analysis|Verdict unavailable/);
    await expect(verdict).toHaveText(/risk/i);

    const evidence = waitForEvidence(page, uploadedAnalysisId);
    await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("button", { name: "Investigate", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
    await expectSavedEvidence(page, await evidence);
  });

  test("findings and investigate have no serious accessibility violations", async ({ page }) => {
    await page.goto("/findings");
    const verdict = page.locator("[aria-live=polite] h2");
    await expect(verdict).toBeVisible();
    await expect(verdict).toHaveText(/risk/i);
    await expectNoSeriousAxeViolations(page, "findings");

    const evidence = waitForEvidence(page, uploadedAnalysisId);
    // A bare section path opens its first sub-page.
    await page.goto("/investigate");
    await expect(page).toHaveURL(/\/investigate\/evidence$/);
    await expectSavedEvidence(page, await evidence);
    await expectNoSeriousAxeViolations(page, "investigate");
  });

  test("the process connections map reorders levels and filters matching socket pairs", async ({ page }) => {
    const client = "map-client.pcapng";
    const server = "map-server.pcapng";
    await test.step("Analyze two endpoint captures in one case", async () => {
      await page.goto("/");
      await page.getByLabel("Choose PCAP or PCAPNG files").setInputFiles([
        path.join(fixtures, client),
        path.join(fixtures, server),
      ]);
      await page.getByRole("checkbox", { name: /Generate AI threat report/ }).uncheck();
      await page.getByRole("button", { name: "Analyze 2 captures" }).click();
      const run = page.locator(".run-layout").filter({
        has: page.getByRole("heading", { name: "2-capture threat hunting run", exact: true }),
      });
      const uploadPanel = page.locator(".upload-panel");
      const completed = run.getByText("Analysis completed and was autosaved to its case.");
      const failed = run.getByText("Analysis failed", { exact: true }).first();
      const rejected = uploadPanel.getByRole("alert");
      await expect(completed.or(failed).or(rejected)).toBeVisible({ timeout: 150_000 });
      if (await failed.isVisible() || await rejected.isVisible()) {
        const details = await run.or(uploadPanel).allInnerTexts();
        throw new Error(`Two-capture analysis did not complete:\n${details.join("\n")}`);
      }
    });

    // Process connections moved from the Dashboard's deep-dive tabs to its own Visualizations page.
    await page.goto("/visualizations/process-connections");
    await expect(page.getByRole("heading", { level: 1, name: "Process connections" })).toBeVisible();
    const map = page.getByRole("region", { name: "Process connection map" });
    const portGroup = map.getByRole("group", { name: `Port UDP 42000 on ${client}`, exact: true });
    const inventory = page.getByLabel("Matching socket pairs").getByRole("button");
    await expect(map.getByRole("group", { name: `Machine ${client}`, exact: true })).toBeVisible();
    await expect(map.getByRole("group", { name: `Machine ${server}`, exact: true })).toBeVisible();
    await expect(inventory).toHaveCount(2);

    await test.step("Move Port to the first drill-down level", async () => {
      await expect(page.getByRole("button", { name: "Move Process earlier" })).toBeDisabled();
      const earlier = page.getByRole("button", { name: "Move Port earlier" });
      await earlier.click();
      await earlier.click();
      await expect(earlier).toBeDisabled();
      await expect(portGroup).toBeVisible();
    });

    await test.step("Select one socket pair and clear the selection", async () => {
      const port = portGroup.locator("button[aria-pressed]");
      await port.click();
      await expect(port).toHaveAttribute("aria-pressed", "true");
      const chip = page.getByRole("status").filter({ hasText: "Map selection:" });
      await expect(chip).toContainText(`Map selection: ${client} › UDP 42000 · 1 socket pair`);
      await expect(inventory).toHaveCount(1);
      await expect(inventory).toContainText("192.0.2.1:42000 ↔ 192.0.2.2:43000");
      await chip.getByRole("button", { name: "Clear" }).click();
      await expect(chip).toHaveCount(0);
      await expect(inventory).toHaveCount(2);
      await expect(inventory.filter({ hasText: "192.0.2.1:42001 ↔ 192.0.2.2:43001" })).toBeVisible();
    });

    await test.step("Check accessibility of the process map and socket-pair list", async () => {
      const { violations } = await new AxeBuilder({ page }).include("#process-connections").analyze();
      expect(violations.filter(({ impact }) => impact === "serious" || impact === "critical")).toEqual([]);
      await expectNoSeriousAxeViolations(page, "visualizations");
    });

    await test.step("Traffic profiling pages, Investigate traffic, and case IOCs have no serious accessibility violations", async () => {
      const failures = [];
      // The old "Traffic profiling" tab is now three Visualizations pages.
      for (const [slug, title, chart] of [
        ["packet-sizes", "Packet sizes", "#packet-size-histogram"],
        ["inter-arrival-times", "Inter-arrival times", "#inter-arrival-histogram"],
        ["traffic-heatmap", "Traffic heatmap", ".traffic-heatmap"],
      ]) {
        failures.push(await scanPreparedView(page, "visualizations", `Visualizations · ${title}`, async () => {
          await page.goto(`/visualizations/${slug}`);
          await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
          await expect(page.locator(chart)).toBeVisible();
        }));
      }
      failures.push(await scanPreparedView(page, "investigate", "Investigate · Traffic", async () => {
        await page.goto("/investigate/traffic");
        await expect(page.getByRole("heading", { level: 1, name: "Traffic" })).toBeVisible();
        await expect(page.getByRole("heading", { name: "Communication replay", exact: true })).toBeVisible();
      }));
      const viewport = page.viewportSize();
      try {
        failures.push(await scanPreparedView(page, "cases", "Cases · IOCs", async () => {
          await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("button", { name: "Cases", exact: true }).click();
          await expect(page.getByRole("heading", { level: 1, name: "Cases" })).toBeVisible();
          await page.getByRole("button", { name: /Batch analysis · 2 captures/ }).click();
          await page.getByRole("tablist", { name: "Case detail" }).getByRole("tab", { name: "IOCs", exact: true }).click();
          await expect(page.getByRole("heading", { name: "Case IOCs", exact: true })).toBeVisible();
          await page.setViewportSize({ width: 390, height: viewport.height });
          const table = page.locator(".data-table");
          await expect.poll(() => table.evaluate(el => el.scrollWidth - el.clientWidth)).toBeGreaterThan(0);
          await expect(page.getByRole("region", { name: "Case IOCs" })).toHaveAttribute("tabindex", "0");
        }));
      } finally {
        await page.setViewportSize(viewport);
      }
      try {
        failures.push(await scanPreparedView(page, "settings", "Settings · Runtime logs", async () => {
          // Settings sits in the menu foot inside Primary navigation; its sections are sub-page links.
          const menu = page.getByRole("navigation", { name: "Primary navigation" });
          await menu.getByRole("button", { name: "Settings", exact: true }).click();
          await expect(page).toHaveURL(/\/settings\/[a-z-]+$/);
          await menu.getByRole("link", { name: "Runtime logs" }).click();
          await expect(page).toHaveURL(/\/settings\/runtime-logs$/);
          await expect(page.getByRole("heading", { level: 1, name: "Runtime logs" })).toBeVisible();
          await page.setViewportSize({ width: 390, height: viewport.height });
          const log = page.locator(".logs-card pre");
          await expect.poll(() => log.evaluate(el => el.scrollWidth - el.clientWidth)).toBeGreaterThan(0);
          await expect(page.getByRole("region", { name: "Runtime log entries" })).toHaveAttribute("tabindex", "0");
        }));
      } finally {
        await page.setViewportSize(viewport);
      }
      const messages = failures.filter(Boolean);
      expect(messages, messages.join("\n\n")).toEqual([]);
    });
  });
});

function waitForEvidence(page, analysisId) {
  return page.waitForResponse((response) => {
    const url = new URL(response.url());
    return response.request().method() === "GET"
      && url.pathname === `/api/ui/analyses/${analysisId}/evidence`
      && url.searchParams.get("kind") === "evidence";
  });
}

async function expectSavedEvidence(page, response) {
  const raw = await response.text();
  expect(response.ok(), raw).toBeTruthy();
  const body = JSON.parse(raw);
  // tiny.pcap has parsed traffic and produces saved evidence with or without Zeek.
  expect(body.total_matching, "tiny.pcap must have saved evidence").toBeGreaterThan(0);
  expect(body.items.length, "tiny.pcap must return a nonempty evidence page").toBeGreaterThan(0);
  const label = await page.evaluate(({ total, count }) => {
    return `${total.toLocaleString()} matching records · ${count} on this page`;
  }, { total: body.total_matching, count: body.items.length });
  await expect(page.getByText(label)).toBeVisible();
  const value = String(body.items[0].value);
  await expect(page.getByRole("button", { name: new RegExp(escapeRegExp(value)) }).first()).toBeVisible();
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

async function scanPreparedView(page, screen, label, prepare) {
  try {
    await prepare();
    await expectNoSeriousAxeViolations(page, screen);
    return "";
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return `${label}\n${message}`;
  }
}

async function expectNoSeriousAxeViolations(page, label) {
  const results = await new AxeBuilder({ page }).analyze();
  const blocking = [];
  for (const violation of results.violations) {
    if (violation.impact !== "serious" && violation.impact !== "critical") continue;
    const nodes = [];
    for (const node of violation.nodes) {
      if (!await allowlistedContrastNode(violation, node, label, page)) nodes.push(node);
    }
    if (nodes.length) blocking.push({ ...violation, nodes });
  }
  const detail = blocking.map((violation) => {
    const nodes = violation.nodes.slice(0, 8).map((node) => {
      const fingerprint = contrastFingerprint(node);
      return `${JSON.stringify(node.target)} fg=${fingerprint.fgColor} bg=${fingerprint.bgColor} ratio=${fingerprint.contrastRatio} size=${fingerprint.fontSize} weight=${fingerprint.fontWeight}`;
    }).join("\n");
    return `${violation.id} (${violation.impact}): ${violation.help}\n${nodes}`;
  }).join("\n");
  expect(blocking, `${label}\n${detail}`).toEqual([]);
}
