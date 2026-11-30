import { expect, test as playwrightTest } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { allowlistedContrastNode, contrastFingerprint } from "./axe-allowlist.js";

const tinyPcap = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../tests/fixtures/tiny.pcap");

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
    await expect(page.getByRole("heading", { level: 1, name: "Analyze" })).toBeVisible();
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
    await page.goto("/reports");
    await expect(page.getByText("In process · No container isolation")).toBeVisible();
  });

  test("findings and evidence render on a new page", async ({ page }) => {
    await page.goto("/findings");
    const verdict = page.locator("[aria-live=polite] h2");
    await expect(verdict).toBeVisible();
    await expect(verdict).not.toHaveText(/No analysis yet|Loading analysis|Verdict unavailable/);
    await expect(verdict).toHaveText(/risk/i);

    const evidence = waitForEvidence(page, uploadedAnalysisId);
    await page.getByRole("button", { name: "Investigate" }).click();
    await expectSavedEvidence(page, await evidence);
  });

  test("findings and investigate have no serious accessibility violations", async ({ page }) => {
    await page.goto("/findings");
    const verdict = page.locator("[aria-live=polite] h2");
    await expect(verdict).toBeVisible();
    await expect(verdict).toHaveText(/risk/i);
    await expectNoSeriousAxeViolations(page, "findings");

    const evidence = waitForEvidence(page, uploadedAnalysisId);
    await page.goto("/investigate");
    await expectSavedEvidence(page, await evidence);
    await expectNoSeriousAxeViolations(page, "investigate");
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
