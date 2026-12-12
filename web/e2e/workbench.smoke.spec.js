import { expect, test as playwrightTest } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { allowlistedContrastNode, contrastFingerprint } from "./axe-allowlist.js";
import { SECTIONS } from "../src/routes.js";
import { trafficViewTools } from "../src/trafficViews.js";
import {
  CUSTOM_META_KEY, FREE_TEXT_DISPOSITION, FREE_TEXT_FRAGMENTS, HTTP_ALERT_NAMES, REPRO_META_NUMBERS, REPRO_META_TEXT, RULE_DESCRIPTION,
  identifiersOf, identifiersShown, isPart, joined, numberDifferences, qualifiedName, qualifiedString, qualifiedTag, reassemble, savedEvidence,
  beaconRule, savedIdentifiers, savedIdentifiersR2, savedRepros, savedYaraIds, total,
} from "../tests/helpers/saved-evidence.mjs";

const DESKTOP = { width: 1440, height: 900 };
const PHONE = { width: 390, height: 844 };

// Every page in the route table: each sub-page, plus the single-page sections.
const ALL_PAGES = SECTIONS.flatMap((section) => (section.subPages.length
  ? section.subPages.map((sub) => ({ section, path: `/${section.id}/${sub.id}`, title: sub.label }))
  : [{ section, path: `/${section.id}`, title: section.label }]));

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
  // Recorded from before the first navigation, so a frame scan reads the response the analyst saw.
  page: async ({ page }, use) => {
    recordFrameDocuments(page);
    await use(page);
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
    // Offline policy and no AI report: the run queue marks both stages skipped and says why,
    // and ticks exactly as many stages as the Dashboard's "N/10 stages recorded".
    const stageList = page.getByRole("list", { name: "Pipeline stages for tiny.pcap" });
    await expect(stageList.getByRole("listitem", { name: "OSINT enrichment, skipped: Offline policy" })).toBeVisible();
    await expect(stageList.getByRole("listitem", { name: "LLM report, skipped: off for this run" })).toBeVisible();
    const ticked = await stageList.locator(":scope > .done").count();
    await page.goto("/dashboard");
    await expect(page.getByText(`${ticked}/10 stages recorded`, { exact: true })).toBeVisible();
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

  test("the replay path is readable at 390 px and its endpoint dots stay off their labels", async ({ page }) => {
    const failures = [];
    try {
      for (const [width, viewport] of [["desktop 1440", DESKTOP], ["phone 390", PHONE]]) {
        await page.setViewportSize(viewport);
        await page.goto(`/investigate/traffic?analysis_id=${encodeURIComponent(uploadedAnalysisId)}`);
        await expect(page.getByRole("heading", { name: "Communication replay", exact: true })).toBeVisible();
        const drawing = page.locator(".traffic-replay__flow svg");
        await expect(drawing.locator(".traffic-replay__endpoint-label")).toHaveCount(2);
        // Desktop keeps the 1000-unit drawing; a phone card is drawn one unit per pixel.
        const viewBox = await drawing.getAttribute("viewBox");
        if (viewport === DESKTOP ? viewBox !== "0 0 1000 250" : !/^0 0 \d+ 240$/.test(viewBox)) failures.push(`${width}: viewBox ${viewBox}`);
        const { texts, overlaps, dots } = await drawing.evaluate((svg) => {
          const card = svg.closest(".traffic-replay__flow").getBoundingClientRect();
          const texts = [...svg.querySelectorAll("text")].map((text) => {
            const box = text.getBoundingClientRect();
            // The CSS font size times the drawing's unit-to-pixel scale.
            const fontPx = parseFloat(getComputedStyle(text).fontSize) * text.getScreenCTM().a;
            return { text: text.textContent, height: box.height, fontPx, inside: box.left >= card.left - 0.5 && box.right <= card.right + 0.5 };
          });
          const labels = [...svg.querySelectorAll(".traffic-replay__endpoint-label")].map((label) => label.getBoundingClientRect());
          const circles = [...svg.querySelectorAll(".traffic-replay__endpoint")].map((circle) => circle.getBoundingClientRect());
          const overlaps = circles.flatMap((dot, d) => labels.flatMap((label, l) => {
            const x = Math.min(dot.right, label.right) - Math.max(dot.left, label.left);
            const y = Math.min(dot.bottom, label.bottom) - Math.max(dot.top, label.top);
            return x > 0 && y > 0 ? [`dot ${d} overlaps label ${l} by ${x.toFixed(1)}×${y.toFixed(1)} px`] : [];
          }));
          return { texts, overlaps, dots: circles.length };
        });
        if (dots !== 2) failures.push(`${width}: ${dots} endpoint dots`);
        failures.push(...overlaps.map((overlap) => `${width}: ${overlap}`));
        for (const { text, height, fontPx, inside } of texts) {
          if (height < 11 || fontPx < 11) failures.push(`${width}: "${text}" renders ${height.toFixed(1)} px tall at ${fontPx.toFixed(1)} px`);
          if (!inside) failures.push(`${width}: "${text}" leaves the card`);
        }
      }
    } finally {
      await page.setViewportSize(DESKTOP);
    }
    expect(failures, failures.join("\n")).toEqual([]);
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

  test("the process connections map is readable at phone width", async ({ page }) => {
    // The two-capture case from the previous test is the latest analysis; a new context starts at the default view.
    const client = "map-client.pcapng";
    const server = "map-server.pcapng";
    await page.setViewportSize(PHONE);
    await page.goto("/visualizations/process-connections");
    await expect(page.getByRole("heading", { level: 1, name: "Process connections" })).toBeVisible();
    const map = page.getByRole("region", { name: "Process connection map" });
    await expect(map.getByRole("group", { name: `Machine ${client}`, exact: true })).toBeVisible();
    const toolbarFit = page.getByRole("button", { name: "Fit view", exact: true });
    const controlsFit = map.getByRole("button", { name: "Fit View", exact: true });
    const zoomIn = map.getByRole("button", { name: "Zoom In", exact: true });
    const transform = () => map.locator(".react-flow__viewport").evaluate((el) => el.style.transform);
    const measure = () => map.evaluate((canvas, names) => {
      const box = canvas.getBoundingClientRect();
      const top = box.top + canvas.clientTop;
      const left = box.left + canvas.clientLeft;
      const inner = { top, left, bottom: top + canvas.clientHeight, right: left + canvas.clientWidth };
      // Rendered size: the text's font size times the map's scale (its drawn height over its layout height).
      const rendered = (selector) => [...canvas.querySelectorAll(selector)].map((text) =>
        parseFloat(getComputedStyle(text).fontSize) * text.getBoundingClientRect().height / text.offsetHeight);
      const labels = rendered(".map-node-label");
      const counts = rendered(".map-node-count");
      const tags = rendered(".map-node-tag");
      const nodes = [...canvas.querySelectorAll(".react-flow__node")].map((node) => node.getBoundingClientRect());
      const inside = (rect) => rect.left >= inner.left - 0.5 && rect.right <= inner.right + 0.5
        && rect.top >= inner.top - 0.5 && rect.bottom <= inner.bottom + 0.5;
      const machineInside = (name) =>
        inside(canvas.querySelector(`.react-flow__node[aria-label="Machine ${name}"]`).getBoundingClientRect());
      return {
        labels: labels.length,
        counts: counts.length,
        tags: tags.length,
        smallestTag: Math.min(...tags),
        smallestLabel: Math.min(...labels),
        smallestCount: Math.min(...counts),
        firstInside: machineInside(names[0]),
        secondInside: machineInside(names[1]),
        allInside: nodes.every(inside),
        topBand: Math.min(...nodes.map((rect) => rect.top)) - inner.top,
        bottomBand: inner.bottom - Math.max(...nodes.map((rect) => rect.bottom)),
        height: box.height,
        innerHeight: canvas.clientHeight,
        pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
      };
    }, [client, server]);
    // Check the rendered size and presence of each kind of node text.
    const expectReadable = async () => {
      await expect.poll(async () => (await measure()).smallestLabel).toBeGreaterThanOrEqual(11);
      await expect.poll(async () => (await measure()).smallestCount).toBeGreaterThanOrEqual(11);
      await expect.poll(async () => (await measure()).smallestTag).toBeGreaterThanOrEqual(11);
      const { labels, counts, tags } = await measure();
      expect(tags).toBeGreaterThan(0);
      expect(labels).toBeGreaterThan(0);
      expect(counts).toBeGreaterThan(0);
    };
    // Waits out a pan animation (a keyboard-focused node pans into view over 200 ms).
    const settled = async () => {
      let last = "";
      await expect.poll(async () => {
        const now = await transform();
        const same = now === last;
        last = now;
        return same;
      }, { intervals: [300] }).toBe(true);
    };
    // Reaches a control inside the map from the keyboard, as an analyst would; focus pans its node into view.
    const tabTo = async (target) => {
      await page.getByRole("button", { name: "Reset layout" }).focus();
      for (let i = 0; i < 400 && !(await target.evaluate((el) => el === document.activeElement)); i++) {
        await page.keyboard.press("Tab");
      }
      await expect(target).toBeFocused();
      await settled();
    };

    await test.step("The default view is readable, starts at the first machine and has no empty bands", async () => {
      await expectReadable();
      const phone = await measure();
      expect(phone.firstInside).toBe(true);
      expect(phone.pageOverflow).toBeLessThanOrEqual(0);
      // The fixture graph is two rows: padding plus the canvas's minimum height, centred.
      expect(phone.height).toBeLessThan(560);
      expect(Math.abs(phone.topBand - phone.bottomBand)).toBeLessThanOrEqual(2);
      expect(Math.max(phone.topBand, phone.bottomBand)).toBeLessThanOrEqual(60);
    });

    // Controls and nodes as drawn: nodes are clipped out of the canvas's top and bottom bands, so only the part of a
    // node between them counts. Every control and the attribution must stay clear of that part.
    const overlaps = () => map.evaluate((canvas) => {
      const box = canvas.getBoundingClientRect();
      const top = box.top + canvas.clientTop;
      const left = box.left + canvas.clientLeft;
      const band = parseFloat(/inset\(([\d.]+)px/.exec(getComputedStyle(canvas.querySelector(".react-flow__renderer")).clipPath)?.[1] ?? "0");
      const frame = { top: top + band, bottom: top + canvas.clientHeight - band, left, right: left + canvas.clientWidth };
      const nodes = [...canvas.querySelectorAll(".react-flow__node")].map((node) => node.getBoundingClientRect());
      const betweenBands = nodes.every((rect) => rect.top >= frame.top - 0.5 && rect.bottom <= frame.bottom + 0.5);
      const shown = [...canvas.querySelectorAll(".react-flow__node")].map((node) => {
        const rect = node.getBoundingClientRect();
        return {
          name: node.getAttribute("aria-label"),
          top: Math.max(rect.top, frame.top),
          bottom: Math.min(rect.bottom, frame.bottom),
          left: Math.max(rect.left, frame.left),
          right: Math.min(rect.right, frame.right),
        };
      }).filter((rect) => rect.bottom > rect.top && rect.right > rect.left);
      const controls = [...canvas.querySelectorAll(".react-flow__controls-button, .react-flow__attribution")]
        .map((control) => ({ name: control.getAttribute("aria-label") || control.textContent, rect: control.getBoundingClientRect() }));
      const hits = [];
      for (const { name, rect } of controls)
        for (const node of shown)
          if (rect.left < node.right - 0.5 && rect.right > node.left + 0.5 && rect.top < node.bottom - 0.5 && rect.bottom > node.top + 0.5)
            hits.push(`${name} covers ${node.name}`);
      return { band, controls: controls.length, shown: shown.length, betweenBands, hits };
    });
    const expectClear = async () => {
      const result = await overlaps();
      expect(result.band).toBeGreaterThan(0);
      expect(result.controls).toBeGreaterThanOrEqual(4);
      expect(result.shown).toBeGreaterThan(0);
      expect(result.hits).toEqual([]);
    };
    const machineClear = (name) => map.evaluate((canvas, label) => {
      const box = canvas.getBoundingClientRect();
      const top = box.top + canvas.clientTop;
      const left = box.left + canvas.clientLeft;
      const band = parseFloat(/inset\(([\d.]+)px/.exec(getComputedStyle(canvas.querySelector(".react-flow__renderer")).clipPath)?.[1] ?? "0");
      const rect = canvas.querySelector(`.react-flow__node[aria-label="Machine ${label}"]`).getBoundingClientRect();
      return rect.left >= left - 0.5 && rect.right <= left + canvas.clientWidth + 0.5
        && rect.top >= top + band - 0.5 && rect.bottom <= top + canvas.clientHeight - band + 0.5;
    }, name);

    await test.step("No control covers a node, and a jump button brings each machine into view", async () => {
      await expectClear();
      // The default view's graph is no taller than the room between the bands, so no node is cut by one.
      expect((await overlaps()).betweenBands).toBe(true);
      const jump = page.getByRole("group", { name: "Jump to machine" });
      await expect(jump.getByRole("button")).toHaveText([client, server]);
      for (const button of await jump.getByRole("button").all()) {
        const box = await button.boundingBox();
        expect(box?.height, "jump button touch target height").toBeGreaterThanOrEqual(44);
      }
      expect(await machineClear(server)).toBe(false);
      await jump.getByRole("button", { name: server, exact: true }).click();
      await expect.poll(() => machineClear(server)).toBe(true);
      await expectClear();
      expect((await measure()).pageOverflow).toBeLessThanOrEqual(0);
      await jump.getByRole("button", { name: client, exact: true }).click();
      await expect.poll(() => machineClear(client)).toBe(true);
      await expectClear();
      await toolbarFit.click();
      await expect.poll(async () => (await measure()).firstInside).toBe(true);
    });

    await test.step("Both Fit view buttons return to that view after zooming in", async () => {
      const start = await transform();
      for (const fit of [toolbarFit, controlsFit]) {
        await zoomIn.click();
        await expect.poll(transform).not.toBe(start);
        await fit.click();
        await expect.poll(transform).toBe(start);
      }
    });

    await test.step("Expand all keeps the names and counts readable", async () => {
      const summary = page.getByText(/^Showing \d+ nodes? and \d+ process links?$/);
      const before = await summary.textContent();
      await page.getByRole("button", { name: "Expand all" }).click();
      await expect(summary).not.toHaveText(before);
      await expectReadable();
      expect((await measure()).firstInside).toBe(true);
    });

    await test.step("Expanded, the map still keeps every control off the nodes", async () => {
      await expectClear();
    });

    await test.step("A machine collapsed with its own button stays in view while the map relays out", async () => {
      // Every level is open, so the second machine sits far to the right; collapsing it narrows the layout.
      const collapse = map.getByRole("button", { name: `Collapse ${server}`, exact: true });
      await tabTo(collapse);
      expect((await measure()).secondInside).toBe(true);
      await page.keyboard.press("Enter");
      await expect(map.getByRole("button", { name: `Expand ${server}`, exact: true })).toBeFocused();
      await settled();
      expect((await measure()).secondInside).toBe(true);
    });

    await test.step("A saved node far from the machines still opens and fits on the first machine", async () => {
      // The review's case: one process restored at a valid dragged position up and to the left of everything else.
      const process = await map.locator(`.react-flow__node[aria-label^="Process "][aria-label$=" on ${client}"]`)
        .first().getAttribute("data-id");
      const savedPosition = { x: -360, y: -820 };
      const keys = await page.evaluate(() => Object.keys(sessionStorage).filter((name) => name.startsWith("pcap-hunter.process-map.v1.")));
      expect(keys).toHaveLength(1);
      await page.evaluate(({ key, id, point }) => {
        const positions = { "process>ip>port>pid": { [decodeURIComponent(id)]: point } };
        sessionStorage.setItem(key, JSON.stringify({ order: ["process", "ip", "port", "pid"], hidden: [], expanded: {}, positions }));
      }, { key: keys[0], id: process, point: savedPosition });
      await page.reload();
      const restored = map.locator(`.react-flow__node[data-id="${process}"]`);
      await expect.poll(() => restored.evaluate((node) => {
        const transform = new DOMMatrixReadOnly(getComputedStyle(node).transform);
        return { x: transform.e, y: transform.f };
      })).toEqual(savedPosition);
      await expect(map.getByRole("group", { name: `Machine ${client}`, exact: true })).toBeVisible();
      await expect.poll(async () => (await measure()).firstInside).toBe(true);
      await expectReadable();
      for (const fit of [toolbarFit, controlsFit]) {
        await zoomIn.click();
        await zoomIn.click();
        await expect.poll(async () => (await measure()).firstInside).toBe(false);
        await fit.click();
        await expect.poll(async () => (await measure()).firstInside).toBe(true);
      }
    });

    await test.step("Collapsing the first machine shrinks the canvas and keeps that machine in view", async () => {
      const tall = (await measure()).height;
      expect(tall).toBeGreaterThan(400);
      await tabTo(map.getByRole("button", { name: `Collapse ${client}`, exact: true }));
      await page.keyboard.press("Enter");
      await expect.poll(async () => (await measure()).height).toBeLessThan(tall);
      await settled();
      expect((await measure()).firstInside).toBe(true);
      // Opening it again keeps it in view as the canvas grows back.
      await page.keyboard.press("Enter");
      await expect.poll(async () => (await measure()).height).toBe(tall);
      await settled();
      expect((await measure()).firstInside).toBe(true);
    });

    await test.step("Fit view uses the canvas's measured height after a manual resize", async () => {
      // Drag the canvas's resize handle (its bottom-right corner) up to about 162 px.
      await map.evaluate((el) => el.scrollIntoView({ block: "center" }));
      const box = await map.boundingBox();
      const handle = { x: box.x + box.width - 4, y: box.y + box.height - 4 };
      await page.mouse.move(handle.x, handle.y);
      await page.mouse.down();
      await page.mouse.move(handle.x, handle.y - (box.height - 162), { steps: 10 });
      await page.mouse.up();
      await expect.poll(async () => (await measure()).innerHeight).toBeLessThan(200);
      for (const fit of [toolbarFit, controlsFit]) {
        await zoomIn.click();
        await zoomIn.click();
        await fit.click();
        await expect.poll(async () => (await measure()).firstInside).toBe(true);
      }
    });

    await test.step("Widening past the phone breakpoint refits the whole map in the 560 px canvas", async () => {
      await page.setViewportSize(DESKTOP);
      await expect.poll(async () => (await measure()).height).toBe(560);
      await expect.poll(async () => (await measure()).allInside).toBe(true);
    });

    await test.step("A desktop load keeps the 560 px canvas and fits the whole map", async () => {
      await page.reload();
      await expect(map.getByRole("group", { name: `Machine ${client}`, exact: true })).toBeVisible();
      await expect(map).not.toHaveAttribute("style", /height/);
      await expect.poll(async () => (await measure()).height).toBe(560);
      await expect.poll(async () => (await measure()).allInside).toBe(true);
    });
  });

  test("case IOC hash rows keep their digests readable and the table inside its card", async ({ page }) => {
    // A real run can give each digest Zeek files.log provenance: comma-joined file and connection
    // ids with no break opportunity (app/utils/ioc_export.py file_hash_contexts). The smoke captures
    // carry no files, so such rows are added to the active analysis' evidence as the page loads it.
    const ids = (prefix, count) => Array.from({ length: count }, (_, index) => `${prefix}${String(index).padStart(17, "0")}`).join(",");
    const context = `Zeek files.log fuid=${ids("F", 6)} conn_uids=${ids("C", 30)} tx_hosts=192.0.2.10 rx_hosts=192.0.2.20`;
    const digests = [
      "d41d8cd98f00b204e9800998ecf8427e",
      "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ];
    await page.route(/\/api\/ui\/bootstrap(?:\?|$)/, async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      const evidence = payload.dashboard?.evidence ?? [];
      const source = evidence[0]?.source ?? "map-client.pcapng";
      payload.dashboard = {
        ...payload.dashboard,
        evidence: [
          { type: "IP", value: "198.51.100.7", hostname: null, context: "Contacted public endpoint", status: "Medium", source },
          ...digests.map((value) => ({ type: "Hash", value, hostname: null, context, status: "Medium", source })),
          ...evidence,
        ],
      };
      await route.fulfill({ response, json: payload });
    });

    await page.goto("/cases");
    await expect(page.getByRole("heading", { level: 1, name: "Cases" })).toBeVisible();
    await page.getByRole("button", { name: /Batch analysis · 2 captures/ }).click();
    await page.getByRole("tablist", { name: "Case detail" }).getByRole("tab", { name: "IOCs", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Case IOCs", exact: true })).toBeVisible();
    const card = page.locator(".table-panel").filter({ has: page.getByRole("heading", { name: "Case IOCs", exact: true }) });
    await expect(card.getByText(digests[2], { exact: true })).toBeVisible();

    for (const [name, viewport, minValueWidth, maxValueLines] of [["1440", DESKTOP, 200, 3], ["390", PHONE, 150, 4]]) {
      await test.step(`At ${name} px each digest reads on a few lines and every row keeps the header's columns`, async () => {
        await page.setViewportSize(viewport);
        const layout = await caseIocLayout(card);
        const at = (label) => `${name} px · ${label}`;
        expect(layout.pageOverflow, at("page scrolls sideways")).toBeLessThanOrEqual(0);
        if (viewport === DESKTOP) expect(layout.tableOverflow, at("table wider than its card")).toBeLessThanOrEqual(0);
        const hashes = layout.rows.filter((row) => row.type === "Hash");
        const ips = layout.rows.filter((row) => row.type === "IP");
        expect(hashes.map((row) => row.value).sort(), at("hash rows")).toEqual([...digests].sort());
        expect(ips.length, at("IP rows")).toBeGreaterThan(0);
        for (const row of layout.rows) {
          expect(row.overflow, at(`${row.value} spills past its row`)).toBeLessThanOrEqual(0);
          row.cells.forEach(([left, width], index) => {
            const [headLeft, headWidth] = layout.head[index];
            expect(Math.abs(left - headLeft) + Math.abs(width - headWidth), at(`${row.value} column ${index + 1} off the header`)).toBeLessThanOrEqual(1);
          });
        }
        for (const row of hashes) {
          expect(row.valueWidth, at(`${row.value} value width`)).toBeGreaterThanOrEqual(minValueWidth);
          expect(row.valueLines, at(`${row.value} value lines`)).toBeLessThanOrEqual(maxValueLines);
          expect(row.valueRight, at(`${row.value} value hidden sideways`)).toBeLessThanOrEqual(layout.tableRight);
          expect(row.height, at(`${row.value} row height`)).toBeLessThanOrEqual(140);
        }
        for (const row of ips) expect(row.height, at(`${row.value} row height`)).toBeLessThanOrEqual(60);
        await expectNoSeriousAxeViolations(page, "cases");
      });
    }

    await test.step("Show full context reveals the whole Zeek context inside the card", async () => {
      await page.setViewportSize(DESKTOP);
      const row = card.locator(".table-row").filter({ hasText: digests[2] });
      // The row's one button; its name changes when it opens.
      const toggle = row.getByRole("button");
      await expect(toggle).toHaveAccessibleName("Show full context");
      await expect(toggle).toHaveAttribute("aria-expanded", "false");
      const text = page.locator(`[id="${await toggle.getAttribute("aria-controls")}"]`);
      await expect(text).toHaveText(context);
      const collapsed = (await row.boundingBox()).height;
      await toggle.click();
      await expect(toggle).toHaveAttribute("aria-expanded", "true");
      await expect(toggle).toHaveText("Show less");
      expect(await text.evaluate((element) => element.scrollHeight - element.clientHeight)).toBeLessThanOrEqual(1);
      expect((await row.boundingBox()).height).toBeGreaterThan(collapsed);
      const layout = await caseIocLayout(card);
      expect(layout.tableOverflow).toBeLessThanOrEqual(0);
      await toggle.click();
      await expect(toggle).toHaveAttribute("aria-expanded", "false");
      expect((await row.boundingBox()).height).toBeCloseTo(collapsed, 0);
    });
  });

  test("deep link opens the sub-page directly", async ({ page }) => {
    await page.goto("/investigate/traffic?privacy=1");
    await expectSubPage(page, "Investigate", "Traffic");
    // The query survives: no redirect and no rewrite of a valid sub-page URL.
    await expect(page).toHaveURL(/\/investigate\/traffic\?privacy=1$/);
    await expect(page).toHaveTitle("PCAP Hunter");
    const menu = primaryNav(page);
    await expect(menu.getByRole("button", { name: "Investigate", exact: true })).toHaveAttribute("aria-current", "true");
    await expect(menu.getByRole("link", { name: "Traffic", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(menu.getByRole("link", { name: "Raw data", exact: true })).toHaveAttribute("href", "/investigate/raw-data?privacy=1");

    // A refresh lands on the same view, and so does every later sub-page navigation's query.
    await page.reload();
    await expectSubPage(page, "Investigate", "Traffic");
    await expect(page).toHaveURL(/\/investigate\/traffic\?privacy=1$/);
    // The skip link focuses main in place: no `#main-content` entry that would drop the page's pivots.
    const entries = await page.evaluate(() => window.history.length);
    await page.getByRole("link", { name: "Skip to main content" }).focus();
    await page.keyboard.press("Enter");
    await expect(page.locator("#main-content")).toBeFocused();
    await expect(page).toHaveURL(/\/investigate\/traffic\?privacy=1$/);
    expect(await page.evaluate(() => window.history.length)).toBe(entries);
    await expectSubPage(page, "Investigate", "Traffic");
    await menu.getByRole("link", { name: "MITRE ATT&CK", exact: true }).click();
    await expect(page).toHaveURL(/\/investigate\/mitre-attack\?privacy=1$/);
    await expectSubPage(page, "Investigate", "MITRE ATT&CK");
  });

  test("privacy view's map requests only app assets and the API, and its export holds no coordinates", async ({ page }) => {
    const requests = [];
    const sockets = [];
    page.on("request", (request) => requests.push(request));
    page.on("websocket", (socket) => sockets.push(socket.url()));
    // The server's own bootstrap, with a geolocated capture's map, home and report text laid over it.
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: withGeolocatedCapture(await response.json()) });
    });

    await page.goto("/dashboard?privacy=1");
    const map = page.locator("#world-flow-map");
    const markers = map.locator(".map-marker");
    await expect(markers).toHaveCount(3);
    expect((await map.locator(".map-marker .map-label").allTextContents()).sort()).toEqual(["Asia", "Europe", "Oceania"]);

    // Select every marker by pointer and by keyboard, then zoom in and select again.
    const canvas = map.locator(".world-map-canvas");
    await canvas.evaluate((element) => element.scrollIntoView({ block: "center" }));
    for (const marker of await markers.all()) {
      await marker.locator("circle").click();
      await marker.focus();
      await page.keyboard.press("Enter");
      await expect(marker).toHaveClass(/\bselected\b/);
      // Selecting a marker in privacy view neither zooms nor drills down.
      expect(await mapZoom(map)).toBe(1);
    }
    const box = await canvas.boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.wheel(0, -700);
    await expect.poll(() => mapZoom(map)).toBeGreaterThan(2);
    const zoomed = await mapZoom(map);
    await map.locator(".map-marker", { hasText: "Europe" }).focus();
    await page.keyboard.press("Enter");
    await expect(map.locator(".map-marker.selected")).toHaveAttribute("aria-label", /^Europe,/);
    // Privacy view keeps the analyst's zoom and stays grouped by continent.
    await page.waitForTimeout(300);
    expect(await mapZoom(map)).toBe(zoomed);
    expect((await map.locator(".map-marker .map-label").allTextContents()).sort()).toEqual(["Asia", "Europe", "Oceania"]);
    await page.mouse.wheel(0, 700);
    await map.getByRole("button", { name: "Reset map" }).click();

    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export dashboard" }).click();
    const exported = await (await download).path();
    const text = fs.readFileSync(exported, "utf8");
    for (const coordinate of GEO_COORDINATES) {
      expect(text, `Dashboard JSON contains ${coordinate}`).not.toContain(String(coordinate));
    }
    const { dashboard } = JSON.parse(text);
    expect(dashboard.home).toMatchObject({ lat: 0, lon: 0 });
    expect(dashboard.map_flows.map((flow) => flow.coordinates)).toEqual(GEO_DESTINATIONS.map(() => [0, 0]));
    expect(dashboard.report).toBe(NARRATIVE_REDACTED);
    expect(dashboard.capture_summary.duration_seconds).toBe(2.35);

    // Every request is an app asset or an expected API call, with no coordinate in its URL or body.
    const origin = new URL(page.url()).origin;
    const problems = [];
    for (const request of requests) {
      const url = new URL(request.url());
      const label = `${request.method()} ${request.resourceType()} ${request.url()}`;
      const body = request.postDataBuffer()?.toString("utf8") || "";
      let href = url.href;
      try { href = decodeURIComponent(href); } catch { /* keep the encoded form */ }
      const sent = `${href}\n${body}`;
      if (url.protocol === "blob:" && url.pathname.startsWith(origin)) continue; // The export's own download.
      if (url.origin !== origin) problems.push(`other origin: ${label}`);
      else if (!expectedPrivacyRequest(request, url)) problems.push(`unexpected: ${label}`);
      if (COORDINATE_LIKE.test(sent)) problems.push(`coordinate-like value: ${label}`);
      if (TILE_LIKE.test(url.pathname + url.search)) problems.push(`tile-like request: ${label}`);
      for (const value of GEO_TRUE_VALUES) {
        if (Object.values(request.headers()).some((header) => header.includes(value))) problems.push(`${value} in headers: ${label}`);
      }
    }
    expect(requests.some((request) => new URL(request.url()).pathname === "/api/ui/bootstrap")).toBe(true);
    expect(sockets).toEqual([]);
    expect(problems, problems.join("\n")).toEqual([]);
  });

  test("privacy view withholds a saved narrative, an ATT&CK analyst note and YARA rule metadata from the pages and downloads", async ({ page }) => {
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: withSavedNarrative(await response.json()) });
    });
    const report = page.locator(".report-document");
    const markdownDownload = page.locator("article.export-card", { has: page.getByRole("heading", { name: "Markdown investigation report" }) })
      .getByRole("button", { name: /Download/ });
    const techniqueEvidenceDownload = page.locator("article.export-card", { has: page.getByRole("heading", { name: "Technique evidence JSON" }) })
      .getByRole("button", { name: /Download/ });

    // Privacy view: the page says the narrative is hidden, and neither download carries it.
    await page.goto("/reports/ai-report?privacy=1");
    await expect(report.getByText("The AI narrative is hidden in privacy view.")).toBeVisible();
    await expect(report.getByText("Claim statements and citation details are hidden in privacy view.")).toBeVisible();
    const privatePage = await page.locator("body").innerText();
    for (const fragment of NARRATIVE_FRAGMENTS) expect(privatePage.includes(fragment), `AI report page shows ${fragment}`).toBe(false);

    await page.goto("/dashboard?privacy=1");
    const privateDashboard = await downloadedText(page, page.getByRole("button", { name: "Export dashboard" }));
    for (const fragment of NARRATIVE_FRAGMENTS) expect(privateDashboard.includes(fragment), `Dashboard JSON contains ${fragment}`).toBe(false);
    const { dashboard } = JSON.parse(privateDashboard);
    expect(dashboard.capture_summary.duration_seconds).toBe(25.05);
    expect(dashboard.report).toBe(NARRATIVE_REDACTED);
    expect(dashboard.llm_report).toMatchObject({ outcome: "resolved", summary: NARRATIVE_REDACTED });
    expect(dashboard.llm_report.claims[0]).toMatchObject({ statement: NARRATIVE_REDACTED, severity: "high" });
    // The analyst's note on the hypothesis and the custom rule's metadata are withheld; the rest stays.
    for (const fragment of RULE_TEXT_FRAGMENTS) expect(privateDashboard.includes(fragment), `Dashboard JSON contains ${fragment}`).toBe(false);
    expect(dashboard.attack_mapping.techniques[0]).toMatchObject({ technique_id: "T1071.001", disposition: "confirmed", confidence: 0.7, analyst_note: "[NOTE REDACTED]" });
    const [yaraRow] = dashboard.yara_results.results;
    expect(yaraRow.matches).toHaveLength(1);
    expect(yaraRow.matches[0]).toMatchObject({ rule_name: "Local_Beacon_Config", rule_tags: ["suspicious", "local"], meta: "[RULE METADATA REDACTED]" });
    expect(dashboard.yara_results).toMatchObject({ scanned: 1, matched: 1 });

    await page.goto("/investigate/mitre-attack?privacy=1");
    await page.getByRole("tab", { name: "Exports" }).click();
    const privateTechniques = await downloadedText(page, techniqueEvidenceDownload);
    for (const fragment of RULE_TEXT_FRAGMENTS) expect(privateTechniques.includes(fragment), `Technique evidence JSON contains ${fragment}`).toBe(false);
    expect(JSON.parse(privateTechniques).techniques[0]).toMatchObject({ technique_id: "T1071.001", disposition: "confirmed", analyst_note: "[NOTE REDACTED]" });

    await page.goto("/reports/exports?privacy=1");
    await expect(page.getByText("The saved narrative is hidden in privacy view.")).toBeVisible();
    await expect(markdownDownload).toBeDisabled();

    // Ordinary view: the same narrative appears unchanged on the page and in both downloads.
    await page.goto("/reports/ai-report");
    for (const sentence of NARRATIVE_SENTENCES) await expect(report.getByText(sentence, { exact: true }).first()).toBeVisible();
    await expect(report.getByText(/hidden in privacy view/)).toHaveCount(0);

    await page.goto("/dashboard");
    const ordinaryDashboard = JSON.parse(await downloadedText(page, page.getByRole("button", { name: "Export dashboard" }))).dashboard;
    expect(ordinaryDashboard.report).toBe(SAVED_NARRATIVE);
    expect(ordinaryDashboard.llm_report.claims[0].statement).toBe(NARRATIVE_SENTENCES[1]);
    expect(ordinaryDashboard.attack_mapping.techniques[0].analyst_note).toBe(TECHNIQUE_NOTE);
    expect(ordinaryDashboard.yara_results.results[0].matches[0].meta).toEqual(SAVED_RULE_META);

    await page.goto("/investigate/mitre-attack");
    await page.getByRole("tab", { name: "Exports" }).click();
    expect(JSON.parse(await downloadedText(page, techniqueEvidenceDownload)).techniques[0].analyst_note).toBe(TECHNIQUE_NOTE);

    await page.goto("/reports/exports");
    expect(await downloadedText(page, markdownDownload)).toBe(SAVED_NARRATIVE);
  });

  test("privacy view withholds analyst and rule text from saved evidence downloads, whole or split into parts", async ({ page }) => {
    // Records written by the real EvidenceStore.prepare: the same detector data saved whole, and saved
    // in parts addressed by JSON Pointer (tests/test_privacy_evidence_fixture.py).
    const saved = savedEvidence();
    let form = "whole";
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      const bootstrap = withSavedNarrative(await response.json());
      const { attack_mapping, yara_results } = saved[form];
      await route.fulfill({ response, json: {
        ...bootstrap,
        active_analysis_id: bootstrap.active_analysis_id || "analysis-fixture",
        dashboard: { ...bootstrap.dashboard, attack_mapping, yara_results },
      } });
    });
    await page.route("**/api/ui/analyses/*/evidence?*", async (route) => {
      const url = new URL(route.request().url());
      const items = url.searchParams.get("kind") === "flows" ? [] : saved[form].evidence;
      await route.fulfill({ json: {
        schema_version: "1", analysis_id: decodeURIComponent(url.pathname.split("/").at(-2)), snapshot_id: "snapshot-fixture",
        items, returned_count: items.length, total_matching: items.length, next_cursor: null,
        coverage: {
          saved_evidence: "complete", packet_parse: "complete", packet_count: 1, flow_count: 0, sampled_packets: false,
          pipeline_stages: [], parser_limit: null, provenance: "legacy_saved_analysis",
        },
        warnings: saved[form].warnings, untrusted_data: true,
      } });
    });
    const exportButton = (title) => page.locator("article.export-card", { has: page.getByRole("heading", { name: title }) })
      .getByRole("button", { name: /Download/ });
    const evidenceDownloads = async (search) => {
      await page.goto(`/reports/exports${search}`);
      const json = await downloadedText(page, exportButton("Analysis evidence · JSON"));
      const csv = await downloadedText(page, exportButton("IOC inventory · CSV"));
      return { json, csv };
    };
    // A lone decimal can be a legitimate measurement. The prose and coordinate pairs identify this fixture.
    const freeTextCanaries = [
      ...FREE_TEXT_FRAGMENTS.filter((fragment) => !/^\d+\.\d+$/.test(fragment)),
      "24.75, 120.90", "43.60, 1.44", "25.05, 121.53", "48.8566, 2.3522",
    ];
    const absent = (text, label) => {
      for (const fragment of freeTextCanaries) expect(text.includes(fragment), `${label} contains ${fragment}`).toBe(false);
    };

    const privateValues = {};
    for (form of ["whole", "split"]) {
      // Privacy view: neither evidence download carries the analyst's or the rule author's text.
      const { json, csv } = await evidenceDownloads("?privacy=1");
      absent(json, `Evidence JSON (${form})`);
      absent(csv, `IOC CSV (${form})`);
      const { items } = JSON.parse(json);
      expect(items).toHaveLength(saved[form].evidence.length);
      privateValues[form] = reassemble(items);
      const [first, second] = privateValues[form]["attack_mapping/techniques"];
      expect(first).toMatchObject({ technique_id: "T1071.001", confidence: 0.7, disposition: "[DISPOSITION REDACTED]", analyst_note: "[NOTE REDACTED]" });
      expect(second).toMatchObject({ technique_id: "T1041", disposition: "confirmed" });
      expect(privateValues[form]["yara/results"][0].matches[0]).toMatchObject({ rule_name: "Local_Beacon_Config", meta: "[RULE METADATA REDACTED]" });
      for (const item of items.filter((entry) => isPart(entry.context))) expect(item.context.locator).toMatch(/^(?:\/(?:\d+|[a-z][a-z0-9_]*))*$/);
      expect(csv).toContain("[DISPOSITION REDACTED]");

      await page.goto("/dashboard?privacy=1");
      const privateDashboard = await downloadedText(page, page.getByRole("button", { name: "Export dashboard" }));
      absent(privateDashboard, `Dashboard JSON (${form})`);
      // The sections this server's own pipeline saved all sit at positions the privacy schema knows.
      expect(privateDashboard).not.toContain("[UNRECOGNISED VALUE REDACTED]");
      expect(privateDashboard).not.toMatch(/\[KEY \d+\]/);
      expect(JSON.parse(privateDashboard).dashboard.attack_mapping.techniques.map((item) => item.disposition)).toEqual(["[DISPOSITION REDACTED]", "confirmed"]);

      // Ordinary view: the same records download exactly as saved.
      const ordinary = await evidenceDownloads("");
      expect(JSON.parse(ordinary.json).items).toEqual(saved[form].evidence);
      for (const text of [ordinary.json, ordinary.csv]) {
        expect(text).toContain(FREE_TEXT_DISPOSITION);
        expect(text).toContain(RULE_DESCRIPTION);
        expect(text).toContain(form === "split" ? "handover~1site 43.60, 1.44" : CUSTOM_META_KEY);
      }
    }
    // A split record comes out of privacy view exactly like the whole one.
    expect(privateValues.split).toEqual(privateValues.whole);
    form = "whole";
    await page.goto("/dashboard");
    const ordinaryDashboard = JSON.parse(await downloadedText(page, page.getByRole("button", { name: "Export dashboard" }))).dashboard;
    expect(ordinaryDashboard.attack_mapping).toEqual(saved.whole.attack_mapping);
    expect(ordinaryDashboard.yara_results).toEqual(saved.whole.yara_results);
  });

  test("privacy view keeps every count and redacts identifiers in rule names, on the re-review's records", async ({ page }) => {
    // Records written by the real EvidenceStore.prepare (tests/test_privacy_evidence_fixture.py): rule
    // metadata that looks like a stored text fragment, a rule named for the case and tagged with the
    // sample hash, the HTTP detector's own count names, counts whose names differ only in case, and
    // whole count maps with counts named "locator" and "data".
    const saved = savedRepros();
    const sections = ["attack_mapping", "yara_results", "dns_analysis"];
    let form = "whole";
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      const bootstrap = await response.json();
      await route.fulfill({ response, json: {
        ...bootstrap,
        active_analysis_id: bootstrap.active_analysis_id || "analysis-fixture",
        dashboard: { ...bootstrap.dashboard, ...Object.fromEntries(sections.map((key) => [key, saved[form][key]])) },
      } });
    });
    await page.route("**/api/ui/analyses/*/evidence?*", async (route) => {
      const url = new URL(route.request().url());
      const items = url.searchParams.get("kind") === "flows" ? [] : saved[form].evidence;
      await route.fulfill({ json: {
        schema_version: "1", analysis_id: decodeURIComponent(url.pathname.split("/").at(-2)), snapshot_id: "snapshot-fixture",
        items, returned_count: items.length, total_matching: items.length, next_cursor: null,
        coverage: {
          saved_evidence: "complete", packet_parse: "complete", packet_count: 1, flow_count: 0, sampled_packets: false,
          pipeline_stages: [], parser_limit: null, provenance: "legacy_saved_analysis",
        },
        warnings: saved[form].warnings, untrusted_data: true,
      } });
    });
    const exportButton = (title) => page.locator("article.export-card", { has: page.getByRole("heading", { name: title }) })
      .getByRole("button", { name: /Download/ });
    const evidenceDownloads = async (search) => {
      await page.goto(`/reports/exports${search}`);
      const json = await downloadedText(page, exportButton("Analysis evidence · JSON"));
      const csv = await downloadedText(page, exportButton("IOC inventory · CSV"));
      return { json, csv };
    };
    const dashboardDownload = async (search) => {
      await page.goto(`/dashboard${search}`);
      return downloadedText(page, page.getByRole("button", { name: "Export dashboard" }));
    };
    const whole = (items, type, value) => items.find((item) => item.type === type && item.value === value && !isPart(item.context)).context;

    for (form of ["whole", "split"]) {
      const secrets = [saved[form].case_id, saved[form].sample_sha256, ...REPRO_META_NUMBERS, REPRO_META_TEXT];
      const absent = (text, label) => {
        for (const secret of secrets) expect(text.includes(secret), `${label} (${form}) contains ${secret}`).toBe(false);
      };
      const ordinary = await evidenceDownloads("");
      expect(JSON.parse(ordinary.json).items).toEqual(saved[form].evidence);
      for (const text of [ordinary.json, ordinary.csv]) for (const secret of secrets) expect(text).toContain(secret);

      const { json, csv } = await evidenceDownloads("?privacy=1");
      absent(json, "Evidence JSON");
      absent(csv, "IOC CSV");
      const { items } = JSON.parse(json);
      expect(json).not.toContain("[UNRECOGNISED VALUE REDACTED]");
      // 1. Rule metadata is withheld as a block, whatever its keys are called.
      const [named, plain] = reassemble(items)["yara/results"][0].matches;
      expect(named.meta).toBe("[RULE METADATA REDACTED]");
      // 2. A rule name and a tag with a valid form still get the case-ID and hash redaction.
      expect(named.rule_name).toMatch(/^\[ID \d{2}\]$/);
      expect(named.rule_tags[0]).toMatch(/^\[HASH \d{2}\]$/);
      expect(plain).toMatchObject({ rule_name: "LocalRule", rule_tags: ["suspicious"] });
      // 3. The detector's own count names stay, and counts are never merged.
      expect(whole(items, "http", "alerts")).toEqual(whole(saved[form].evidence, "http", "alerts"));
      for (const name of HTTP_ALERT_NAMES) expect(csv).toContain(name);
      expect(Object.keys(whole(items, "dns", "response_codes"))).toHaveLength(3);
      expect(total(whole(items, "dns", "response_codes"))).toBe(11);
      // 4. A whole count map with counts named "locator" and "data" keeps all of them.
      expect(whole(items, "dns", "query_types")).toEqual({ A: 5, AAAA: 3, locator: 1, data: 2 });
      expect(whole(items, "notice", "alerts")).toEqual({ locator: 1, data: 2 });
      // No number, total or entry count differs from the ordinary download.
      const differences = saved[form].evidence.flatMap((record, index) => {
        const context = items[index].context;
        if (isPart(record.context) !== isPart(context)) return [`${record.type}/${record.value}: whole and split confused`];
        return isPart(context) ? numberDifferences(record.context.data, context.data, record.context.locator.slice(0, 24))
          : numberDifferences(record.context, context, `${record.type}/${record.value}`);
      });
      expect(differences).toEqual([]);
      const locators = (records) => new Set(records.filter((item) => item.value === "tactics_summary" && isPart(item.context)).map((item) => item.context.locator)).size;
      expect(locators(items)).toBe(locators(saved[form].evidence));

      const privateText = await dashboardDownload("?privacy=1");
      absent(privateText, "Dashboard JSON");
      const privateDashboard = JSON.parse(privateText).dashboard;
      const ordinaryDashboard = JSON.parse(await dashboardDownload("")).dashboard;
      for (const key of sections) {
        expect(ordinaryDashboard[key]).toEqual(saved[form][key]);
        expect(numberDifferences(ordinaryDashboard[key], privateDashboard[key], key)).toEqual([]);
      }
      expect(total(privateDashboard.dns_analysis.response_codes)).toBe(11);
      expect(privateDashboard.dns_analysis.query_types).toEqual({ A: 5, AAAA: 3, locator: 1, data: 2 });
      expect(privateDashboard.yara_results.results[0].matches[0].rule_name).toMatch(/^\[ID \d{2}\]$/);
      expect(privateDashboard.yara_results.warnings).toEqual(["job_deadline"]);
    }
  });

  test("privacy view masks the case ID and the sample hash inside a longer rule name and tag in every download", async ({ page }) => {
    // Records written by the real EvidenceStore.prepare (tests/test_privacy_evidence_fixture.py): a rule
    // whose name holds the active case ID and whose tag holds the sample's SHA-256, each between other
    // identifier characters, beside an ordinary rule.
    const saved = savedYaraIds();
    let form = "whole";
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      const bootstrap = await response.json();
      await route.fulfill({ response, json: {
        ...bootstrap,
        active_case_id: saved[form].case_id,
        active_analysis_id: bootstrap.active_analysis_id || "analysis-fixture",
        dashboard: { ...bootstrap.dashboard, yara_results: saved[form].yara_results },
      } });
    });
    await page.route("**/api/ui/analyses/*/evidence?*", async (route) => {
      const url = new URL(route.request().url());
      const items = url.searchParams.get("kind") === "flows" ? [] : saved[form].evidence;
      await route.fulfill({ json: {
        schema_version: "1", analysis_id: decodeURIComponent(url.pathname.split("/").at(-2)), snapshot_id: "snapshot-fixture",
        items, returned_count: items.length, total_matching: items.length, next_cursor: null,
        coverage: {
          saved_evidence: "complete", packet_parse: "complete", packet_count: 1, flow_count: 0, sampled_packets: false,
          pipeline_stages: [], parser_limit: null, provenance: "legacy_saved_analysis",
        },
        warnings: saved[form].warnings, untrusted_data: true,
      } });
    });
    const exportButton = (title) => page.locator("article.export-card", { has: page.getByRole("heading", { name: title }) })
      .getByRole("button", { name: /Download/ });
    const evidenceDownloads = async (search) => {
      await page.goto(`/reports/exports${search}`);
      const json = await downloadedText(page, exportButton("Analysis evidence · JSON"));
      const csv = await downloadedText(page, exportButton("IOC inventory · CSV"));
      return { json, csv };
    };
    const dashboardDownload = async (search) => {
      await page.goto(`/dashboard${search}`);
      return downloadedText(page, page.getByRole("button", { name: "Export dashboard" }));
    };
    const namesOf = ([named, plain]) => [named.rule_name, named.rule_tags, named.strings[0].identifier, plain.rule_name, plain.rule_tags];

    for (form of ["whole", "split"]) {
      const { case_id: caseId, sample_sha256: sha256 } = saved[form];
      const originals = [qualifiedName(caseId), qualifiedTag(sha256), qualifiedString(caseId)];
      const ordinary = await evidenceDownloads("");
      expect(JSON.parse(ordinary.json).items).toEqual(saved[form].evidence);
      for (const text of [ordinary.json, ordinary.csv]) for (const original of originals) expect(text).toContain(original);
      const ordinaryDashboard = JSON.parse(await dashboardDownload(""));
      expect(ordinaryDashboard.case_id).toBe(caseId);
      expect(ordinaryDashboard.dashboard.yara_results).toEqual(saved[form].yara_results);

      // The dashboard's own case-ID and file-hash fields give the tokens.
      const privateText = await dashboardDownload("?privacy=1");
      const { case_id: caseToken, dashboard } = JSON.parse(privateText);
      const [row] = dashboard.yara_results.results;
      expect(caseToken).toMatch(/^\[ID \d{2}\]$/);
      expect(row.file_hash).toMatch(/^\[HASH \d{2}\]$/);
      const expected = [qualifiedName(caseToken), [qualifiedTag(row.file_hash), "local"], qualifiedString(caseToken), "LocalRule", ["suspicious"]];
      expect(namesOf(row.matches)).toEqual(expected);

      const { json, csv } = await evidenceDownloads("?privacy=1");
      for (const [label, text] of [["Dashboard JSON", privateText], ["Evidence JSON", json], ["IOC CSV", csv]]) {
        for (const secret of [caseId, sha256]) expect(text.includes(secret), `${label} (${form}) contains ${secret}`).toBe(false);
      }
      const [stored] = reassemble(JSON.parse(json).items)["yara/results"];
      expect(stored.file_hash).toBe(row.file_hash);
      expect(namesOf(stored.matches)).toEqual(expected);
      for (const text of [qualifiedName(caseToken), qualifiedTag(row.file_hash), "LocalRule"]) expect(csv).toContain(text);
    }
  });

  test("privacy view masks a case ID or file hash joined to other text on the Findings and Evidence pages and in every download", async ({ page }) => {
    // Records and findings written by the real EvidenceStore.prepare and detector adapters
    // (tests/test_privacy_evidence_fixture.py): one rule over two files, a notice message, an IOC context,
    // a queried domain and count names that join the case ID or a file hash to other text. `reversed`
    // lists the scan's second file first.
    const saved = savedIdentifiers();
    let form = "whole";
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      const bootstrap = await response.json();
      const { case_id, yara_results, dns_analysis } = saved[form];
      await route.fulfill({ response, json: {
        ...bootstrap,
        active_case_id: case_id,
        active_analysis_id: bootstrap.active_analysis_id || "analysis-fixture",
        dashboard: { ...bootstrap.dashboard, yara_results, dns_analysis },
      } });
    });
    await page.route("**/api/ui/analyses/*/findings*", async (route) => {
      const analysisId = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2));
      await route.fulfill({ json: { analysis_id: analysisId, findings: saved[form].findings, detector_versions: {}, detection_profile_hash: null } });
    });
    await page.route("**/api/ui/analyses/*/evidence?*", async (route) => {
      const url = new URL(route.request().url());
      const items = url.searchParams.get("kind") === "flows" ? [] : saved[form].evidence;
      await route.fulfill({ json: {
        schema_version: "1", analysis_id: decodeURIComponent(url.pathname.split("/").at(-2)), snapshot_id: "snapshot-fixture",
        items, returned_count: items.length, total_matching: items.length, next_cursor: null,
        coverage: {
          saved_evidence: "complete", packet_parse: "complete", packet_count: 1, flow_count: 0, sampled_packets: false,
          pipeline_stages: [], parser_limit: null, provenance: "legacy_saved_analysis",
        },
        warnings: saved[form].warnings, untrusted_data: true,
      } });
    });
    const exportButton = (title) => page.locator("article.export-card", { has: page.getByRole("heading", { name: title }) })
      .getByRole("button", { name: /Download/ });
    const evidenceDownloads = async (search) => {
      await page.goto(`/reports/exports${search}`);
      const json = await downloadedText(page, exportButton("Analysis evidence · JSON"));
      const csv = await downloadedText(page, exportButton("IOC inventory · CSV"));
      return { json, csv };
    };
    const dashboardDownload = async (search) => {
      await page.goto(`/dashboard${search}`);
      return downloadedText(page, page.getByRole("button", { name: "Export dashboard" }));
    };
    const findingsText = async (search) => {
      await page.goto(`/findings${search}`);
      await expect(page.getByRole("heading", { level: 3, name: /^YARA match/ }).first()).toBeVisible();
      return page.locator("body").innerText();
    };
    const evidenceText = async (search) => {
      await page.goto(`/investigate/evidence${search}`);
      await expect(page.getByText(/^seen_in_/).first()).toBeVisible();
      return page.locator("body").innerText();
    };
    const tagsOf = (rows) => rows.map((row) => [row.file_hash, row.matches[0].rule_name, row.matches[0].rule_tags]);

    for (form of ["whole", "split", "reversed"]) {
      const current = saved[form];
      const { case_id: caseId, sample_sha256: sha256 } = current;
      // Ordinary view: everything exactly as saved.
      const ordinary = await evidenceDownloads("");
      expect(JSON.parse(ordinary.json).items).toEqual(current.evidence);
      for (const text of [ordinary.json, ordinary.csv]) expect(identifiersShown(text, current)).toEqual(identifiersOf(current));
      const ordinaryDashboard = JSON.parse(await dashboardDownload(""));
      expect(ordinaryDashboard.case_id).toBe(caseId);
      expect(ordinaryDashboard.dashboard.yara_results).toEqual(current.yara_results);
      expect(ordinaryDashboard.dashboard.dns_analysis).toEqual(current.dns_analysis);
      const ordinaryFindings = await findingsText("");
      expect(ordinaryFindings).toContain(`YARA match: ${joined.ruleName(caseId)}`);
      expect(ordinaryFindings).toContain(joined.noticeMsg(caseId, sha256));
      expect(await evidenceText("")).toContain(joined.iocContext(caseId, sha256));

      // Privacy view: the dashboard's own case-ID and file-hash fields give the tokens.
      const privateText = await dashboardDownload("?privacy=1");
      const { case_id: caseToken, dashboard } = JSON.parse(privateText);
      const rows = dashboard.yara_results.results;
      const fileToken = (digest) => rows[current.yara_results.results.findIndex((row) => row.file_hash === digest)].file_hash;
      const [first, second] = [fileToken(sha256), fileToken(current.second_sha256)];
      expect(caseToken).toMatch(/^\[ID \d{2}\]$/);
      for (const token of [first, second]) expect(token).toMatch(/^\[HASH \d{2}\]$/);
      expect(first).not.toBe(second);
      for (const row of rows) {
        const [match] = row.matches;
        expect(match.rule_name).toBe(joined.ruleName(caseToken));
        // An MD5 no field holds stays one token; `sha256` + digest gets the second file's token.
        expect(match.rule_tags[0]).toMatch(/^\[HASH \d{2}\]$/);
        expect(match.rule_tags[1]).toBe(`sha256${second}`);
        expect(match.rule_tags[3]).toBe(`ref_${current.meta_case_id}`);
      }
      expect(dashboard.dns_analysis.top_queried[0].domain.startsWith(`x_${caseToken}_[HOST `)).toBe(true);
      expect(Object.values(dashboard.dns_analysis.query_types)).toEqual(Object.values(current.dns_analysis.query_types));
      expect(Object.keys(dashboard.dns_analysis.query_types).filter((name) => /^\[KEY \d{2}\]$/.test(name))).toHaveLength(2);
      expect(numberDifferences({ yara_results: current.yara_results, dns_analysis: current.dns_analysis }, { yara_results: dashboard.yara_results, dns_analysis: dashboard.dns_analysis })).toEqual([]);

      const { json, csv } = await evidenceDownloads("?privacy=1");
      const privateFindings = await findingsText("?privacy=1");
      const privateEvidence = await evidenceText("?privacy=1");
      for (const [label, text] of [["Dashboard JSON", privateText], ["Evidence JSON", json], ["IOC CSV", csv], ["Findings page", privateFindings], ["Evidence page", privateEvidence]]) {
        expect(identifiersShown(text, current), `${label} (${form})`).toEqual([]);
      }
      const { items } = JSON.parse(json);
      const records = reassemble(items);
      expect(tagsOf(records["yara/results"])).toEqual(tagsOf(rows));
      const [file] = records["files/records"];
      expect([file.sha256, file.hash]).toEqual([first, first]);
      expect(records["yara/results"][0].matches[0].rule_tags[2]).toBe(`t_${file.sha1}_u`);
      expect(records["notice/notices"][0].msg).toBe(joined.noticeMsg(caseToken, first));
      expect(items.find((item) => item.type === "domain").context).toBe(joined.iocContext(caseToken, first));
      expect(records["dns/query_types"]).toEqual(dashboard.dns_analysis.query_types);
      for (const text of [joined.ruleName(caseToken), `sha256${second}`, joined.noticeMsg(caseToken, first), joined.iocContext(caseToken, first)]) expect(csv).toContain(text);
      expect(privateFindings).toContain(`YARA match: ${joined.ruleName(caseToken)}`);
      expect(privateFindings).toContain(joined.noticeMsg(caseToken, first));
      expect(privateEvidence).toContain(joined.iocContext(caseToken, first));
    }
  });

  test("privacy view masks short and case-distinct case IDs and a Dashboard hash row, and keeps a software version, in every download", async ({ page }) => {
    // Round-2 records of tests/test_privacy_evidence_fixture.py: a case `c7`, two cases whose IDs differ
    // only in letter case, a user agent that is a software version, and the sample's SHA-256 as the
    // Dashboard builder's own `Hash` row and inside a rule's matched bytes.
    const saved = savedIdentifiersR2();
    const summary = (id) => ({
      id, title: "Case", description: "", status: "open", severity: "medium", tags: [], notes: [], analyses: [],
      analysis_count: 1, ioc_count: 1, note_count: 0, created_at: "2026-12-10T00:00:00Z", updated_at: "2026-12-10T00:00:00Z",
    });
    let form = "short";
    await page.route("**/api/ui/bootstrap*", async (route) => {
      const response = await route.fetch();
      const bootstrap = await response.json();
      const { case_id, yara_results, dashboard_evidence } = saved[form];
      await route.fulfill({ response, json: {
        ...bootstrap,
        active_case_id: case_id,
        active_analysis_id: bootstrap.active_analysis_id || "analysis-fixture",
        // Every saved case, the earlier one first.
        cases: [saved.short, saved.lower, saved.upper].map((item) => summary(item.case_id)),
        dashboard: { ...bootstrap.dashboard, yara_results, evidence: dashboard_evidence, evidence_total: dashboard_evidence.length },
      } });
    });
    await page.route("**/api/ui/analyses/*/evidence?*", async (route) => {
      const url = new URL(route.request().url());
      const items = url.searchParams.get("kind") === "flows" ? [] : saved[form].evidence;
      await route.fulfill({ json: {
        schema_version: "1", analysis_id: decodeURIComponent(url.pathname.split("/").at(-2)), snapshot_id: "snapshot-fixture",
        items, returned_count: items.length, total_matching: items.length, next_cursor: null,
        coverage: {
          saved_evidence: "complete", packet_parse: "complete", packet_count: 1, flow_count: 0, sampled_packets: false,
          pipeline_stages: [], parser_limit: null, provenance: "legacy_saved_analysis",
        },
        warnings: saved[form].warnings, untrusted_data: true,
      } });
    });
    const exportButton = (title) => page.locator("article.export-card", { has: page.getByRole("heading", { name: title }) })
      .getByRole("button", { name: /Download/ });
    const downloads = async (search) => {
      // A fresh page opens the Dashboard first, then the two evidence exports.
      await page.goto(`/dashboard${search}`);
      const dashboard = await downloadedText(page, page.getByRole("button", { name: "Export dashboard" }));
      await page.goto(`/reports/exports${search}`);
      const json = await downloadedText(page, exportButton("Analysis evidence · JSON"));
      const csv = await downloadedText(page, exportButton("IOC inventory · CSV"));
      return { dashboard, json, csv };
    };
    const ruleOf = (rows) => rows[0].matches[0];

    for (form of ["short", "short_split", "lower", "upper"]) {
      const current = saved[form];
      const ordinary = await downloads("");
      expect(JSON.parse(ordinary.json).items).toEqual(current.evidence);
      const ordinaryDashboard = JSON.parse(ordinary.dashboard);
      expect(ordinaryDashboard.case_id).toBe(current.case_id);
      expect(ordinaryDashboard.dashboard.yara_results).toEqual(current.yara_results);
      expect(ordinaryDashboard.dashboard.evidence).toEqual(current.dashboard_evidence);
      for (const text of Object.values(ordinary)) expect(text).toContain(beaconRule(current.case_id));

      const shown = await downloads("?privacy=1");
      const { case_id: caseToken, dashboard } = JSON.parse(shown.dashboard);
      const { items } = JSON.parse(shown.json);
      const records = reassemble(items);
      expect(caseToken, form).toMatch(/^\[ID \d{2}\]$/);
      // The rule carries the active case's own token, whatever its length or letter case.
      expect(ruleOf(dashboard.yara_results.results), form).toMatchObject({ rule_name: beaconRule(caseToken), rule_tags: ["doc7x"] });
      expect(ruleOf(records["yara/results"]), form).toMatchObject({ rule_name: beaconRule(caseToken), rule_tags: ["doc7x"] });
      // The Dashboard's `Hash` row gives the token of the digest in its context and in the matched bytes.
      const [row] = dashboard.evidence;
      expect(row.type).toBe("Hash");
      expect(row.value).toMatch(/^\[HASH \d{2}\]$/);
      expect(row.context).toBe(`sha256${row.value}`);
      const matched = ruleOf(dashboard.yara_results.results).strings[0].data;
      expect(matched).toContain(row.value);
      const indicator = items.find((item) => item.type === "hash");
      expect([indicator.value, indicator.context]).toEqual([row.value, row.context]);
      expect(ruleOf(records["yara/results"]).strings[0].data).toBe(matched);
      // A software version is not an address.
      expect(records["http/suspicious_user_agents"][0].user_agent).toBe(current.user_agent);
      expect(records["http/suspicious_user_agents"][0].src).toMatch(/^\[IP \d{2}\]$/);
      expect(shown.csv).toContain(current.user_agent);
      for (const [label, text] of [["Dashboard JSON", shown.dashboard], ["Evidence JSON", shown.json], ["IOC CSV", shown.csv]]) {
        expect(text.includes(beaconRule(current.case_id)), `${label} (${form})`).toBe(false);
        expect(text.toLowerCase().includes(current.sample_sha256), `${label} (${form})`).toBe(false);
        expect(text, `${label} (${form})`).toContain(beaconRule(caseToken));
        expect(text, `${label} (${form})`).toContain(`sha256${row.value}`);
      }
    }
  });

  test("back and forward move between sub-pages", async ({ page }) => {
    const menu = primaryNav(page);
    await page.goto("/investigate/evidence");
    await expectSubPage(page, "Investigate", "Evidence");
    await menu.getByRole("link", { name: "Traffic", exact: true }).click();
    await expect(page).toHaveURL(/\/investigate\/traffic$/);
    await expectSubPage(page, "Investigate", "Traffic");
    // A sub-page navigation moves keyboard focus to the new page's heading.
    await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
    await menu.getByRole("link", { name: "Threat intel", exact: true }).click();
    await expect(page).toHaveURL(/\/investigate\/threat-intel$/);
    await expectSubPage(page, "Investigate", "Threat intel");
    // Crossing into another section is one more entry.
    await menu.getByRole("button", { name: "Visualizations", exact: true }).click();
    await expect(page).toHaveURL(/\/visualizations\/sankey-flow$/);
    await expectSubPage(page, "Visualizations", "Sankey flow");

    for (const [step, url, section, title] of [
      ["back", /\/investigate\/threat-intel$/, "Investigate", "Threat intel"],
      ["back", /\/investigate\/traffic$/, "Investigate", "Traffic"],
      ["back", /\/investigate\/evidence$/, "Investigate", "Evidence"],
      ["forward", /\/investigate\/traffic$/, "Investigate", "Traffic"],
      ["forward", /\/investigate\/threat-intel$/, "Investigate", "Threat intel"],
      ["forward", /\/visualizations\/sankey-flow$/, "Visualizations", "Sankey flow"],
    ]) {
      await test.step(`${step} to ${title}`, async () => {
        if (step === "back") await page.goBack();
        else await page.goForward();
        await expect(page).toHaveURL(url);
        await expectSubPage(page, section, title);
        await expect(menu.getByRole("link", { name: title, exact: true })).toHaveAttribute("aria-current", "page");
      });
    }
  });

  test("legacy links redirect to their sub-pages without a Back bounce", async ({ page }) => {
    await page.goto("/findings");
    await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
    for (const [legacy, url, section, title] of [
      ["/dashboard#sankey-flow", /\/visualizations\/sankey-flow$/, "Visualizations", "Sankey flow"],
      ["/dashboard?privacy=1#packet-size-histogram", /\/visualizations\/packet-sizes\?privacy=1$/, "Visualizations", "Packet sizes"],
      ["/dashboard#dashboard-deep-dives", /\/visualizations\/sankey-flow$/, "Visualizations", "Sankey flow"],
      ["/?view=runs", /\/analyze\/run-queue$/, "Analyze", "Run queue"],
      ["/analyze?view=runs&privacy=1", /\/analyze\/run-queue\?privacy=1$/, "Analyze", "Run queue"],
      ["/visualizations", /\/visualizations\/sankey-flow$/, "Visualizations", "Sankey flow"],
      ["/settings", /\/settings\/llm$/, "Settings", "LLM & reports"],
      ["/investigate/no-such-page", /\/investigate\/evidence$/, "Investigate", "Evidence"],
      // A valid page under an untidy path, or still carrying the legacy `view` param, is tidied.
      ["/investigate/traffic/", /\/investigate\/traffic$/, "Investigate", "Traffic"],
      ["/investigate//raw-data?privacy=1", /\/investigate\/raw-data\?privacy=1$/, "Investigate", "Raw data"],
      ["/investigate/traffic?view=dashboard&privacy=1", /\/investigate\/traffic\?privacy=1$/, "Investigate", "Traffic"],
    ]) {
      await test.step(`${legacy} redirects`, async () => {
        await page.goto(legacy);
        await expect(page).toHaveURL(url);
        await expectSubPage(page, section, title);
        // The redirect replaced the legacy entry, so Back leaves for the previous page.
        await page.goBack();
        await expect(page).toHaveURL(/\/findings$/);
        await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
      });
    }
    // Dashboard anchors that stay on the Dashboard are kept.
    await page.goto("/dashboard#top-10-analysis");
    await expect(page).toHaveURL(/\/dashboard#top-10-analysis$/);
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
  });

  test("the menu keeps the current section open and opens others with their arrow", async ({ page }) => {
    const menu = primaryNav(page);
    await page.goto("/investigate/evidence");
    await expectSubPage(page, "Investigate", "Evidence");
    await menu.getByRole("link", { name: "Traffic", exact: true }).click();
    await expectSubPage(page, "Investigate", "Traffic");

    const investigatePages = menu.locator("#nav-sub-investigate");
    const reportsPages = menu.locator("#nav-sub-reports");
    await expect(investigatePages).toBeVisible();
    await expect(menu.getByRole("button", { name: "Investigate", exact: true })).toHaveAttribute("aria-current", "true");
    // The current section is always open, so it has no arrow to close it.
    await expect(menu.getByRole("button", { name: /Investigate pages$/ })).toHaveCount(0);

    const reportsArrow = menu.getByRole("button", { name: "Show Reports pages" });
    await expect(reportsArrow).toHaveAttribute("aria-expanded", "false");
    await expect(reportsArrow).toHaveAttribute("aria-controls", "nav-sub-reports");
    await expect(reportsPages).toBeHidden();
    await reportsArrow.click();
    const reportsOpen = menu.getByRole("button", { name: "Hide Reports pages" });
    await expect(reportsOpen).toHaveAttribute("aria-expanded", "true");
    await expect(reportsPages).toBeVisible();
    await expect(reportsPages.getByRole("link")).toHaveText(["Full report", "AI threat report", "Exports"]);
    // The arrow never navigates, and opening another section leaves the current one open.
    await expect(page).toHaveURL(/\/investigate\/traffic$/);
    await expect(investigatePages).toBeVisible();
    // A second arrow click closes it again.
    await reportsOpen.click();
    await expect(reportsPages).toBeHidden();
    await reportsArrow.click();
    await expect(reportsPages).toBeVisible();

    // Moving to another section closes the arrow-opened list and the old current section.
    await menu.getByRole("button", { name: "Findings", exact: true }).click();
    await expect(page).toHaveURL(/\/findings$/);
    await expect(menu.getByRole("button", { name: "Findings", exact: true })).toHaveAttribute("aria-current", "page");
    await expect(reportsPages).toBeHidden();
    await expect(investigatePages).toBeHidden();
    await expect(menu.getByRole("button", { name: "Show Reports pages" })).toHaveAttribute("aria-expanded", "false");
    await expect(menu.getByRole("button", { name: "Show Investigate pages" })).toHaveAttribute("aria-expanded", "false");

    // The section name returns to the sub-page last shown in this tab.
    await menu.getByRole("button", { name: "Investigate", exact: true }).click();
    await expect(page).toHaveURL(/\/investigate\/traffic$/);
    await expectSubPage(page, "Investigate", "Traffic");

    // Expanded Settings keeps the current row in sight on a laptop-height window.
    await page.setViewportSize({ width: 1280, height: 720 });
    try {
      await page.goto("/settings/runtime-logs");
      await expectSubPage(page, "Settings", "Runtime logs");
      const settingsPages = menu.locator("#nav-sub-settings");
      await expect(settingsPages.getByRole("link")).toHaveCount(9);
      await expect(menu.getByRole("link", { name: "Runtime logs", exact: true })).toHaveAttribute("aria-current", "page");
      await expect(menu.getByRole("link", { name: "Runtime logs", exact: true })).toBeInViewport();
      // The header gear reopens the last Settings sub-page.
      await menu.getByRole("button", { name: "Findings", exact: true }).click();
      await expect(page).toHaveURL(/\/findings$/);
      await page.getByRole("button", { name: "Open settings" }).click();
      await expect(page).toHaveURL(/\/settings\/runtime-logs$/);
      await expectSubPage(page, "Settings", "Runtime logs");
    } finally {
      await page.setViewportSize(DESKTOP);
    }
  });

  test("phone width offers a scrolling sub-page picker", async ({ page }) => {
    await page.setViewportSize(PHONE);
    try {
      await page.goto("/investigate/evidence");
      await expectSubPage(page, "Investigate", "Evidence");
      const picker = page.getByRole("navigation", { name: "Investigate pages" });
      await expect(picker).toBeVisible();
      await expect(picker.getByRole("link")).toHaveText(["Evidence", "Traffic", "MITRE ATT&CK", "Threat intel", "Raw data"]);
      await expect(picker.getByRole("link", { name: "Evidence", exact: true })).toHaveAttribute("aria-current", "page");
      // The menu's own sub-lists give way to the picker on a phone.
      await expect(page.locator("#nav-sub-investigate")).toBeHidden();
      for (const link of await picker.getByRole("link").all()) {
        const box = await link.boundingBox();
        expect(box?.height, `${await link.innerText()} touch target height`).toBeGreaterThanOrEqual(44);
        expect(box?.width, `${await link.innerText()} touch target width`).toBeGreaterThanOrEqual(44);
      }
      // The row scrolls on its own; the page itself never scrolls sideways.
      expect(await picker.evaluate((nav) => nav.scrollWidth > nav.clientWidth)).toBe(true);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);

      // A sideways wheel gesture over the row scrolls it and brings the off-screen last link into view.
      const rawData = picker.getByRole("link", { name: "Raw data", exact: true });
      await expect(rawData).not.toBeInViewport({ ratio: 1 });
      const scrollLeft = () => picker.evaluate((nav) => nav.scrollLeft);
      const start = await scrollLeft();
      await picker.getByRole("link", { name: "Evidence", exact: true }).hover();
      await page.mouse.wheel(600, 0);
      await expect.poll(scrollLeft, { message: "the picker scrolls sideways under a wheel gesture" }).toBeGreaterThan(start);
      await expect(rawData).toBeInViewport({ ratio: 1 });
      await rawData.click();
      await expect(page).toHaveURL(/\/investigate\/raw-data$/);
      await expectSubPage(page, "Investigate", "Raw data");
      await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
      await expect(rawData).toHaveAttribute("aria-current", "page");
      await expect(rawData).toBeInViewport();
      await expect(picker.getByRole("link", { name: "Evidence", exact: true })).not.toHaveAttribute("aria-current", "page");

      // Settings is reached by the header gear on a phone and gets its own picker.
      await page.getByRole("button", { name: "Open settings" }).click();
      await expect(page).toHaveURL(/\/settings\/[a-z-]+$/);
      await expect(page.getByRole("navigation", { name: "Settings pages" }).getByRole("link")).toHaveCount(9);

      // A single-page section has no picker.
      await page.goto("/cases");
      await expect(page.getByRole("heading", { level: 1, name: "Cases" })).toBeVisible();
      await expect(page.getByRole("navigation", { name: /pages$/ })).toHaveCount(0);

      // The picker belongs to the ≤ 820 px layout only.
      await page.goto("/reports/exports");
      await expectSubPage(page, "Reports", "Exports");
      await page.setViewportSize({ width: 820, height: PHONE.height });
      await expect(page.getByRole("navigation", { name: "Reports pages" })).toBeVisible();
      await page.setViewportSize({ width: 821, height: PHONE.height });
      await expect(page.getByRole("navigation", { name: "Reports pages" })).toBeHidden();
      await expect(primaryNav(page).locator("#nav-sub-reports")).toBeVisible();
    } finally {
      await page.setViewportSize(DESKTOP);
    }
  });

  test("settings checkboxes and radios sit inline before their labels at desktop and 390 px", async ({ page }) => {
    const failures = [];
    for (const [width, viewport] of [["desktop 1440", DESKTOP], ["phone 390", PHONE]]) {
      await page.setViewportSize(viewport);
      for (const target of INLINE_CHOICE_PAGES) {
        await page.goto(target.path);
        await expect(page.getByRole("heading", { level: 1, name: target.title, exact: true })).toBeVisible();
        await waitForSettledPage(page);
        const main = page.getByRole("main");
        await expect(main.getByRole(target.role).first()).toBeVisible();
        const choices = [];
        // A group may be empty (no saved cases yet); the page's minimum count below still applies.
        for (const name of target.groups) {
          choices.push(...await main.getByRole("group", { name, exact: true }).getByRole(target.role).evaluateAll(choiceGeometry));
        }
        expect(choices.length, `${width} ${target.path}: ${target.role} count`).toBeGreaterThanOrEqual(target.min);
        for (const { text, box, line } of choices) {
          const offset = (box.top + box.height / 2) - (line.top + line.height / 2);
          const where = `${width} ${target.path} "${text}": ${target.role} ${JSON.stringify(box)}, first line ${JSON.stringify(line)}`;
          if (box.right > line.left) failures.push(`${where}: the ${target.role} is not to the left of its label text`);
          if (Math.abs(offset) > 3) failures.push(`${where}: the ${target.role} is ${offset.toFixed(1)} px off the centre of the label's first line`);
        }
        // A plain field on the same page still stacks its label above the input.
        const field = main.locator("label").filter({ hasText: target.stacked }).getByRole(target.stackedRole);
        const stacked = await field.evaluate((input) => {
          const range = document.createRange();
          range.selectNodeContents(input.closest("label").firstChild);
          return { labelBottom: range.getBoundingClientRect().bottom, inputTop: input.getBoundingClientRect().top };
        });
        if (stacked.labelBottom > stacked.inputTop) {
          failures.push(`${width} ${target.path} "${target.stacked}": the field no longer stacks its label above it ${JSON.stringify(stacked)}`);
        }
      }
    }
    await page.setViewportSize(DESKTOP);
    expect(failures, failures.join("\n")).toEqual([]);
  });

  test("phone width keeps short labels whole: the path placeholder and the capture duration", async ({ page }) => {
    await page.setViewportSize(PHONE);
    try {
      await page.goto("/analyze/upload");
      await expect(page.getByRole("heading", { level: 1, name: "Upload & configure" })).toBeVisible();
      const pathInput = page.getByRole("textbox", { name: "Allowed container capture path" });
      await expect(pathInput).toBeVisible();
      // The whole placeholder fits the field's content box; the example lives in the help text.
      const fit = await pathInput.evaluate((input) => {
        const placeholder = getComputedStyle(input, "::placeholder");
        const own = getComputedStyle(input);
        const context = document.createElement("canvas").getContext("2d");
        context.font = `${placeholder.fontStyle} ${placeholder.fontWeight} ${placeholder.fontSize} ${placeholder.fontFamily}`;
        return {
          text: context.measureText(input.placeholder).width,
          room: input.clientWidth - parseFloat(own.paddingLeft) - parseFloat(own.paddingRight),
        };
      });
      expect(fit.text, `placeholder ${fit.text}px within ${fit.room}px`).toBeLessThanOrEqual(fit.room);
      await expect(pathInput).toHaveAccessibleDescription(/e\.g\. \/data\/capture\.pcap$/);
      const help = page.locator("#capture-path-help");
      await help.scrollIntoViewIfNeeded();
      await expect(help).toBeInViewport({ ratio: 1 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);

      // A non-breaking space keeps the duration's unit with its number in the heading.
      await page.goto("/visualizations/sankey-flow");
      await expect(page.getByRole("heading", { level: 1, name: "Sankey flow" })).toBeVisible();
      const description = page.locator(".page-heading h1 + p");
      await expect(description).toHaveText(/ · [\d.,]+\s(s|min|h|days)$/);
      expect(await description.textContent()).toMatch(/ · [\d.,]+\u00a0(s|min|h|days)$/);
    } finally {
      await page.setViewportSize(DESKTOP);
    }
  });

  test("Data & retention fits a phone and keeps its card icon whole", async ({ page }) => {
    try {
      for (const viewport of [PHONE, DESKTOP]) {
        const width = `${viewport.width} px`;
        await page.setViewportSize(viewport);
        await page.goto("/settings/data-retention");
        await expectSubPage(page, "Settings", "Data & retention");
        const main = page.getByRole("main");
        await expect(main.getByRole("heading", { name: "Integrations API hourly cleanup (when Integrations API is running)" })).toBeVisible();

        // The info card's 25 px icon is not squeezed by the text beside it.
        const icon = await main.locator(".retention-card > svg").boundingBox();
        expect(icon?.width, `${width}: icon width`).toBeCloseTo(25, 0);
        expect(icon?.height, `${width}: icon height`).toBeCloseTo(25, 0);

        // The page never scrolls sideways, and every window's value stays inside its card.
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${width}: sideways scroll`).toBe(0);
        const rows = await main.locator(".retention-windows > div").evaluateAll((elements) => elements.map((row) => {
          const card = row.closest(".settings-card").getBoundingClientRect();
          const description = row.firstElementChild.getBoundingClientRect();
          const label = row.querySelector(":scope > span");
          const box = label.getBoundingClientRect();
          return {
            text: label.textContent,
            insideCard: box.left >= card.left && box.right <= card.right,
            besideDescription: box.left >= description.right && box.top === description.top,
            belowDescription: box.top >= description.bottom,
            oneLine: box.height < parseFloat(getComputedStyle(label).fontSize) * 2,
          };
        }));
        expect(rows, `${width}: retention windows`).toHaveLength(6);
        for (const row of rows) {
          expect(row.insideCard, `${width}: "${row.text}" inside its card`).toBe(true);
          if (viewport === PHONE) {
            expect(row.belowDescription, `${width}: "${row.text}" below its description`).toBe(true);
          } else {
            // Desktop keeps each value on one line, level with its description.
            expect(row.besideDescription, `${width}: "${row.text}" beside its description`).toBe(true);
            expect(row.oneLine, `${width}: "${row.text}" on one line`).toBe(true);
          }
        }
      }
    } finally {
      await page.setViewportSize(DESKTOP);
    }
  });

  test("additional traffic views open their pages and move focus there", async ({ page }) => {
    const failures = [];
    for (const tool of trafficViewTools) {
      try {
        await page.goto("/investigate/traffic");
        await expect(page.getByRole("heading", { name: "Additional traffic views", exact: true })).toBeVisible();
        await page.getByRole("button", { name: `Open ${tool.label}`, exact: true }).click();
        if (tool.route === "dashboard") {
          await expect(page).toHaveURL(new RegExp(`/dashboard#${tool.target}$`));
          await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
          await expect.poll(() => page.evaluate((id) => {
            const target = document.getElementById(id);
            return Boolean(target && target.contains(document.activeElement));
          }, tool.target)).toBe(true);
        } else {
          const subPage = tool.route.split("/")[1];
          const label = SECTIONS.find((section) => section.id === "visualizations").subPages.find((sub) => sub.id === subPage).label;
          await expect(page).toHaveURL(new RegExp(`/${tool.route}$`));
          await expectSubPage(page, "Visualizations", label);
          await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
        }
      } catch (error) {
        failures.push(`${tool.label}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    expect(failures, failures.join("\n\n")).toEqual([]);
  });

  test("the traffic heatmap labels every wrapped row with the time span it covers", async ({ page }) => {
    const bootstrap = await page.request.get("/api/ui/bootstrap");
    expect(bootstrap.ok()).toBeTruthy();
    const { heatmap, capture_summary: summary } = (await bootstrap.json()).dashboard;
    expect(heatmap).toHaveLength(48);
    expect(summary.duration_seconds).toEqual(expect.any(Number));
    const busiest = heatmap.indexOf(Math.max(...heatmap));
    const spanOf = (text) => /^(\S+)–(\S+)/.exec(text)?.slice(1) ?? [];
    try {
      for (const [width, viewport, columns] of [["desktop 1440", DESKTOP, 12], ["phone 390", PHONE, 8]]) {
        await test.step(`${width}: ${columns} cells per row, each row labelled with its span`, async () => {
          await page.setViewportSize(viewport);
          await page.goto("/visualizations/traffic-heatmap");
          await expectSubPage(page, "Visualizations", "Traffic heatmap");
          const table = page.getByRole("table", { name: "Traffic timeline heatmap · sampled packet activity" });
          await expect(table).toBeVisible();
          // The old single "Start · 25% · 50% · 75% · End" axis mislabelled every wrapped row.
          await expect(page.locator("#traffic-heatmap").getByText("50%", { exact: true })).toHaveCount(0);
          const rows = table.getByRole("row");
          await expect(rows).toHaveCount(48 / columns);
          await expect(table.getByRole("cell")).toHaveCount(48);
          const layout = await table.evaluate((grid) => {
            const box = (el) => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom }; };
            return {
              grid: box(grid),
              pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
              rows: [...grid.querySelectorAll('[role="row"]')].map((row) => {
                const label = row.querySelector('[role="rowheader"]');
                return {
                  label: { text: label.textContent, ...box(label) },
                  cells: [...row.querySelectorAll('[role="cell"]')].map((cell) => ({ title: cell.title, ...box(cell) })),
                };
              }),
            };
          });
          expect(layout.pageOverflow, "no horizontal page scroll").toBeLessThanOrEqual(0);
          const titles = layout.rows.flatMap((row) => row.cells.map((cell) => cell.title));
          for (let index = 1; index < titles.length; index += 1) {
            expect(spanOf(titles[index])[0], `cell ${index + 1} starts where cell ${index} ends`).toBe(spanOf(titles[index - 1])[1]);
          }
          layout.rows.forEach((row, index) => {
            const where = `${width} row ${index + 1} (${row.label.text})`;
            expect(row.cells, where).toHaveLength(columns);
            // The row label spans exactly its own cells.
            expect(spanOf(row.label.text), where).toEqual([spanOf(row.cells[0].title)[0], spanOf(row.cells.at(-1).title)[1]]);
            for (const [position, cell] of row.cells.entries()) {
              expect(Math.abs(cell.top - row.cells[0].top), `${where}: cell ${position + 1} is on the row's line`).toBeLessThanOrEqual(1);
              if (position) expect(cell.left, `${where}: cell ${position + 1} follows cell ${position}`).toBeGreaterThan(row.cells[position - 1].right - 1);
            }
            expect(row.cells.at(-1).right, `${where}: last cell fits`).toBeLessThanOrEqual(layout.grid.right + 1);
            expect(Math.abs(row.cells[0].left - layout.rows[0].cells[0].left), `${where}: columns align`).toBeLessThanOrEqual(1);
            if (columns === 12) {
              expect(row.label.right, `${where}: label sits left of the cells`).toBeLessThanOrEqual(row.cells[0].left + 1);
              expect(row.label.top, `${where}: label is on the row's line`).toBeLessThan(row.cells[0].bottom);
              expect(row.label.bottom, `${where}: label is on the row's line`).toBeGreaterThan(row.cells[0].top);
            } else {
              expect(row.label.bottom, `${where}: label sits above the cells`).toBeLessThanOrEqual(row.cells[0].top + 1);
            }
            if (index) expect(row.cells[0].top, `${where}: rows stack in time order`).toBeGreaterThan(layout.rows[index - 1].cells[0].bottom - 1);
          });
          // The busiest bucket is named with its own span and sits in the row whose label covers it.
          const busiestRow = layout.rows[Math.floor(busiest / columns)];
          const busiestCell = busiestRow.cells[busiest % columns];
          expect(busiestCell.title).toMatch(new RegExp(`· activity ${heatmap[busiest]} of 5$`));
          await expect(table.getByRole("cell", { name: busiestCell.title, exact: true })).toHaveAttribute("data-level", String(heatmap[busiest]));
          await expect(rows.nth(Math.floor(busiest / columns)).getByRole("rowheader")).toHaveText(busiestRow.label.text);
        });
      }
    } finally {
      await page.setViewportSize(DESKTOP);
    }
  });

  test("top talkers show long IPv6 labels whole or around an ellipsis, never clipped", async ({ page }) => {
    const ipv6 = ["2001:db8:85a3:8d3:1319:8a2e:370:7348", "2001:db8:85a3::8a2e:370:7334"];
    const topTalkers = async () => {
      await page.goto("/investigate/traffic");
      await expect(page.getByRole("heading", { level: 1, name: "Traffic" })).toBeVisible();
      const panel = page.locator(".chart-panel").filter({ has: page.getByText("Top talkers", { exact: true }) });
      await expect(panel.locator(".recharts-yAxis-tick-labels text").first()).toBeVisible();
      // Each label's box against the chart's: the SVG clips anything left of its edge.
      const labels = await panel.evaluate((el) => {
        const chart = el.querySelector("svg.recharts-surface").getBoundingClientRect();
        return [...el.querySelectorAll(".recharts-yAxis-tick-labels text")].map((text) => {
          const box = text.getBoundingClientRect();
          return { text: text.textContent, x: text.getAttribute("x"), inset: box.left - chart.left, title: text.closest("g[role=group]")?.querySelector("title")?.textContent ?? null };
        });
      });
      return { panel, labels };
    };
    const ipv4 = {};
    try {
      for (const viewport of [DESKTOP, PHONE]) {
        await page.setViewportSize(viewport);
        // tiny.pcap's IPv4 talkers: whole, on the 104 px axis (label end at 8 + 104 − 8).
        const { labels } = await topTalkers();
        expect(labels.length, `${viewport.width}px`).toBeGreaterThan(0);
        for (const label of labels) {
          expect(label.text, `${viewport.width}px`).toMatch(/^\d{1,3}(\.\d{1,3}){3}$/);
          expect(label.x).toBe("104");
          expect(label.title).toBeNull();
          expect(label.inset).toBeGreaterThanOrEqual(0);
        }
        ipv4[viewport.width] = labels.map((label) => label.text);
      }
      // tiny.pcap has no IPv6 traffic, so add two IPv6 talkers to the saved analysis's bootstrap.
      await page.route(/\/api\/ui\/bootstrap(\?|$)/, async (route) => {
        const response = await route.fetch();
        const body = await response.json();
        body.dashboard.top_talkers = [{ name: ipv6[0], bytes: 9_000 }, { name: ipv6[1], bytes: 6_000 }, ...body.dashboard.top_talkers];
        await route.fulfill({ response, json: body });
      });
      const shown = {};
      for (const viewport of [DESKTOP, PHONE]) {
        await page.setViewportSize(viewport);
        const { panel, labels } = await topTalkers();
        const width = `${viewport.width}px`;
        expect(labels.map((label) => label.text.includes("…") ? label.title : label.text), width).toEqual([...ipv6, ...ipv4[viewport.width]]);
        for (const label of labels) {
          expect(label.inset, `${width} ${label.text}`).toBeGreaterThanOrEqual(0);
          if (label.text.includes("…")) {
            // Shortened: both ends kept, and the full value is the hover title and the accessible name.
            const [head, tail] = label.text.split("…");
            expect(label.title.startsWith(head) && label.title.endsWith(tail), `${width} ${label.text}`).toBe(true);
            await expect(panel.getByRole("group", { name: label.title, exact: true })).toHaveCount(1);
          } else {
            expect(label.title, `${width} ${label.text}`).toBeNull();
          }
        }
        shown[viewport.width] = labels.slice(0, 2).map((label) => label.text);
        // Keyboard focus on the chart announces the first talker's full address in its tooltip.
        await panel.locator("svg.recharts-surface").focus();
        await expect(panel.getByRole("status")).toContainText(ipv6[0]);
      }
      console.log(`top talkers · 1440px: ${shown[1440].join(" | ")} · 390px: ${shown[390].join(" | ")}`);
      // The 36-character address needs more than half of either chart (about 285 px wide at 1440 in the
      // three-column card, 326 px at 390), so both widths shorten it.
      expect(shown[1440][0]).toContain("…");
      expect(shown[390][0]).toContain("…");
    } finally {
      await page.setViewportSize(DESKTOP);
    }
  });

  test("attack timeline markers clear the axis labels at desktop and 390 px", async ({ page }) => {
    // tiny.pcap has no timeline events, so serve the shape the real-data walk found: a ~92 s capture
    // with a High beacon 4 s in, plus markers in the plot's corners (Info at the start, Critical at the end).
    const bootstrap = /\/api\/ui\/bootstrap(?:\?|$)/;
    await page.route(bootstrap, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      const event = (time, severity, label) => ({
        timestamp: "2026-07-14 08:16:06+00:00", time_observed: true, event_type: "c2_beacon",
        description: "C2 beaconing to 192.0.2.5:443", severity, severity_label: label,
        source_ip: "192.0.2.1", dest_ip: "192.0.2.5", time, size: severity + 1,
      });
      body.dashboard = {
        ...body.dashboard,
        capture_summary: { ...body.dashboard.capture_summary, duration_seconds: 92.4 },
        attack_timeline: [event(0, 0, "info"), event(0.07, 3, "high"), event(1.54, 4, "critical")],
      };
      await route.fulfill({ response, json: body });
    });
    try {
      for (const [width, viewport] of [["desktop 1440", DESKTOP], ["phone 390", PHONE]]) {
        await page.setViewportSize(viewport);
        await page.goto("/visualizations/attack-timeline");
        await expectSubPage(page, "Visualizations", "Attack timeline");
        const chart = page.locator("#attack-timeline");
        const ticks = chart.locator(".recharts-xAxis-tick-labels .recharts-cartesian-axis-tick-value");
        await expect(ticks.first()).toHaveText("0 s");
        for (const text of await ticks.allTextContents()) expect(text, `${width} x tick`).toMatch(/^\d+ s$/);
        // Polled, so the scatter's entry animation has settled before the boxes are compared.
        await expect.poll(() => chart.evaluate((section) => {
          const box = (element) => element.getBoundingClientRect();
          const overlaps = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
          const yLine = box(section.querySelector(".recharts-yAxis .recharts-cartesian-axis-line"));
          const xLine = box(section.querySelector(".recharts-xAxis .recharts-cartesian-axis-line"));
          const labels = [...section.querySelectorAll(".recharts-cartesian-axis-tick-value")]
            .map((label) => ({ text: label.textContent, rect: box(label) }));
          const problems = [];
          const markers = section.querySelectorAll(".recharts-scatter-symbol .recharts-symbols");
          markers.forEach((marker, index) => {
            const rect = box(marker);
            if (rect.left <= yLine.right) problems.push(`marker ${index} reaches the y-axis line`);
            if (rect.bottom >= xLine.top) problems.push(`marker ${index} reaches the x-axis line`);
            for (const label of labels) {
              if (overlaps(rect, label.rect)) problems.push(`marker ${index} covers "${label.text}"`);
            }
          });
          return { measured: markers.length, problems };
        }), { message: `${width}: all three markers clear the axes and their labels` }).toEqual({ measured: 3, problems: [] });
      }
    } finally {
      await page.unroute(bootstrap);
      await page.setViewportSize(DESKTOP);
    }
  });

  test("replay timeline dots and their glow stay clear of the lane titles at desktop and 390 px", async ({ page }) => {
    const failures = [];
    try {
      for (const [width, viewport] of [["desktop 1440", DESKTOP], ["phone 390", PHONE]]) {
        await page.setViewportSize(viewport);
        await page.goto(`/investigate/traffic?analysis_id=${encodeURIComponent(uploadedAnalysisId)}`);
        await expect(page.getByRole("heading", { name: "Communication replay", exact: true })).toBeVisible();
        await expect(page.locator(".traffic-replay__event").first()).toBeVisible();
        const lanes = await page.locator(".traffic-replay__lane").evaluateAll((elements) => elements.map((lane) => {
          const title = lane.querySelector(":scope > strong");
          const track = lane.querySelector(".traffic-replay__track");
          const titleBox = title.getBoundingClientRect();
          const trackBox = track.getBoundingClientRect();
          const line = trackBox.top + parseFloat(getComputedStyle(track).borderTopWidth) / 2;
          const dots = [...track.querySelectorAll(".traffic-replay__event")].map((dot) => {
            const box = dot.getBoundingClientRect();
            // A box-shadow paints blur + spread past the box, moved by its offsets.
            const shadows = getComputedStyle(dot).boxShadow.split(/,(?![^(]*\))/).filter((shadow) => shadow.trim() !== "none");
            const glow = Math.max(0, ...shadows.map((shadow) => {
              const [x = 0, y = 0, blur = 0, spread = 0] = (shadow.replace(/rgba?\([^)]*\)/g, "").match(/-?\d+(?:\.\d+)?px/g) || []).map(parseFloat);
              return blur + spread + Math.max(Math.abs(x), Math.abs(y));
            }));
            const ink = { left: box.left - glow, right: box.right + glow, top: box.top - glow, bottom: box.bottom + glow };
            return {
              label: dot.getAttribute("aria-label"),
              selected: dot.classList.contains("is-selected"),
              glow,
              underTitle: box.left < titleBox.right && box.right > titleBox.left,
              overlapsTitle: ink.left < titleBox.right && ink.right > titleBox.left && ink.top < titleBox.bottom && ink.bottom > titleBox.top,
              centreFromLine: Math.round((box.top + box.height / 2 - line) * 10) / 10,
              onTrack: box.left + box.width / 2 >= trackBox.left - 0.5 && box.left + box.width / 2 <= trackBox.right + 0.5,
            };
          });
          return { title: title.textContent, dots };
        }));
        const dots = lanes.flatMap((lane) => lane.dots);
        // tiny.pcap puts its 20 events in the internal lane; the first, selected one sits under the title.
        if (!dots.some((dot) => dot.underTitle)) failures.push(`${width}: no dot sits under a lane title, so the check proves nothing`);
        if (!dots.some((dot) => dot.selected)) failures.push(`${width}: no selected dot was measured`);
        for (const lane of lanes) {
          for (const dot of lane.dots) {
            if (dot.overlapsTitle) failures.push(`${width}: "${lane.title}" is covered by ${dot.selected ? "the selected dot" : "a dot"} or its ${dot.glow} px glow (${dot.label})`);
            if (Math.abs(dot.centreFromLine) > 3) failures.push(`${width}: a dot in "${lane.title}" is ${dot.centreFromLine} px off its track line (${dot.label})`);
            if (!dot.onTrack) failures.push(`${width}: a dot in "${lane.title}" is outside its track (${dot.label})`);
          }
        }
      }
    } finally {
      await page.setViewportSize(DESKTOP);
    }
    expect(failures, failures.join("\n")).toEqual([]);
  });

  test("every page has no serious accessibility violations at desktop and 390 px", async ({ page }) => {
    // 29 pages × 2 widths, each loaded fresh and scanned.
    test.setTimeout(900_000);
    expect(ALL_PAGES).toHaveLength(29);
    const failures = [];
    for (const [width, viewport] of [["desktop 1440", DESKTOP], ["phone 390", PHONE]]) {
      await page.setViewportSize(viewport);
      for (const target of ALL_PAGES) {
        const label = `${width} ${target.path}`;
        let result;
        try {
          await page.goto(target.path);
          await expect(page).toHaveURL(new RegExp(`${escapeRegExp(target.path)}$`));
          await expect(page.getByRole("heading", { level: 1, name: target.title, exact: true })).toBeVisible();
          await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
          if (viewport === PHONE && target.section.subPages.length) {
            const picker = page.getByRole("navigation", { name: `${target.section.label} pages` });
            await expect(picker.getByRole("link", { name: target.title, exact: true })).toHaveAttribute("aria-current", "page");
          }
          await waitForSettledPage(page);
          await PAGE_READY[target.path]?.(page);
          const counts = await expectNoSeriousAxeViolations(page, target.section.id);
          // Only the Full report frames a document, and it must have been scanned exactly once.
          expect(counts.frames, `${label}: framed documents scanned`).toEqual(
            target.path === "/reports/full-report" ? [expect.stringMatching(REPORT_DOCUMENT)] : [],
          );
          result = `0 serious/critical · ${counts.other.length} moderate/minor${counts.other.length ? ` (${counts.other.join(", ")})` : ""}`;
          if (counts.frames.length) result += ` · frame ${counts.frameSizes.join(", ")}`;
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          failures.push(`${label}\n${message}`);
          result = "FAILED";
        }
        // Printed as it goes, so a stalled scan shows where it stalled.
        console.log(`axe sweep · ${label}: ${result}`);
      }
    }
    await page.setViewportSize(DESKTOP);
    expect(failures, failures.join("\n\n")).toEqual([]);
  });
});

// A geolocated capture for the privacy-view map check: true positions in the structured fields and
// in the report's free text, in the shapes the server sends (GeoJSON [lon, lat] per destination).
const GEO_HOME = { lat: 25.0478, lon: 121.5319, city: "Taipei", country: "Taiwan", continent: "Asia" };
const GEO_DESTINATIONS = [
  ["203.0.113.10", "Paris", "France", "Europe", [2.3522, 48.8566], 40],
  ["203.0.113.11", "Madrid", "Spain", "Europe", [-3.7038, 40.4168], 30],
  ["198.51.100.20", "Tokyo", "Japan", "Asia", [139.6917, 35.6895], 20],
  ["198.51.100.40", "Sydney", "Australia", "Oceania", [151.2093, -33.8688], 16],
  ["192.0.2.80", "Unknown", "Unknown", "Unknown", [12.4964, 41.9028], 5],
];
const GEO_COORDINATES = [GEO_HOME.lat, GEO_HOME.lon, ...GEO_DESTINATIONS.flatMap((row) => row[4])];
// Rounded coordinates are also suspicious in request headers, but can match ordinary durations in the export.
const GEO_TRUE_VALUES = GEO_COORDINATES.flatMap((value) => [String(value), value.toFixed(2)]);
// The map pages send no decimal numbers at all, so any one with two or more places is suspect.
const COORDINATE_LIKE = /[-+]?\d{1,3}\.\d{2,}/;
const TILE_LIKE = /\/\d+\/\d+\/\d+(?:@\dx)?(?:\.\w+)?(?:$|\?)|[?&](?:z|x|y|zoom|bbox|lat|lon|lng|center|ll)=|(?:^|[/.])tiles?(?:[/.]|$)/i;

function withGeolocatedCapture(bootstrap) {
  const [paris, , tokyo] = GEO_DESTINATIONS.map((row) => row[4]);
  return {
    ...bootstrap,
    analysis_complete: true,
    jobs: [],
    config: { ...bootstrap.config, cfg_home_lat: GEO_HOME.lat, cfg_home_lon: GEO_HOME.lon, cfg_home_city: GEO_HOME.city, cfg_home_country: GEO_HOME.country, cfg_home_continent: GEO_HOME.continent },
    dashboard: {
      ...bootstrap.dashboard,
      capture_summary: { ...bootstrap.dashboard.capture_summary, duration_seconds: 2.35 },
      home: GEO_HOME,
      map_flows: GEO_DESTINATIONS.map(([ip, city, country, continent, coordinates, packets]) => ({
        ip, city, country, continent, coordinates, packets, bytes: "1.0 KB", byte_count: 1024, protocols: ["TCP", "TLS"],
        traffic_slices: [{ protocol: "TCP", packets, bytes: 1024, time: "02:00:00", ts: "2026-12-10T02:00:00Z" }],
        status: "Review", assessed: true, assessment: "Review", color: "#ffbd59",
      })),
      map_flows_total: GEO_DESTINATIONS.length,
      report: `## Summary\nThe host beaconed to Paris (${paris[1]}, ${paris[0]}) and Tokyo ${tokyo[1]}°N ${tokyo[0]}°E from ${GEO_HOME.lat.toFixed(2)}, ${GEO_HOME.lon.toFixed(2)}.`,
    },
  };
}

// The privacy sanitizer's placeholder for model- or analyst-written prose (src/privacy.js).
const NARRATIVE_REDACTED = "[NARRATIVE REDACTED]";
// Synthetic positions in a saved narrative: a compass-labelled decimal pair and its degrees-minutes form.
const NARRATIVE_SENTENCES = [
  "From 25.0478°N, 121.5319°E packets reached the collector.",
  "From 25°02.87′N, 121°31.91′E packets reached the collector.",
];
const SAVED_NARRATIVE = `## Summary\n\n${NARRATIVE_SENTENCES.join("\n\n")}\n`;
const NARRATIVE_FRAGMENTS = ["25.0478°N", "121.5319°E", "25°02.87", "121°31.91", "reached the collector"];
// The re-review's synthetic analyst note on an ATT&CK hypothesis and a custom YARA rule's metadata.
const TECHNIQUE_NOTE = "Private technique memo near 25.05, 121.53.";
const SAVED_RULE_META = { description: "Local rule description near 48.8566, 2.3522.", site_contact_note: "Ask the Lyon office before sharing", severity: 3 };
const RULE_TEXT_FRAGMENTS = ["Private technique memo", "25.05, 121.53", "Local rule description", "48.8566, 2.3522", "site_contact_note", "Lyon office"];

function withSavedNarrative(bootstrap) {
  return {
    ...bootstrap,
    analysis_complete: true,
    jobs: [],
    dashboard: {
      ...bootstrap.dashboard,
      capture_summary: { ...bootstrap.dashboard.capture_summary, duration_seconds: 25.05 },
      report: SAVED_NARRATIVE,
      llm_report: {
        schema_version: 1, snapshot_id: "snapshot-1", outcome: "resolved", prompted_evidence_count: 1, dropped_claims: 0,
        summary: NARRATIVE_SENTENCES[0],
        claims: [{ statement: NARRATIVE_SENTENCES[1], severity: "high", confidence: "medium", techniques: ["T1071"], evidence_ids: [], evidence: [] }],
      },
      attack_mapping: {
        attack_version: "16.1", mapping_schema_version: 2, kill_chain_phase: "command-and-control", overall_severity: "high",
        tactics_summary: { "command-and-control": 1 },
        techniques: [{
          technique_id: "T1071.001", technique_name: "Web Protocols", tactic: "command-and-control", confidence: 0.7,
          evidence: ["Beaconing detected with score 0.91"], analytic_id: null, data_components: ["Network Traffic Flow"],
          limitations: ["Network evidence only."], references: [], disposition: "confirmed", analyst_note: TECHNIQUE_NOTE,
        }],
      },
      yara_results: {
        scanned: 1, matched: 1, errors: 0, rule_count: 1, yara_available: true, by_severity: { high: 1 }, warnings: [],
        results: [{
          file_path: "/srv/carved/payload.bin", file_hash: "", file_size: 6, severity: "high", has_matches: true, scan_time: 0.01, error: null,
          matches: [{
            rule_name: "Local_Beacon_Config", rule_tags: ["suspicious", "local"], meta: SAVED_RULE_META,
            strings: [{ offset: 0, identifier: "$cfg", data: "6265616b6f6e" }], file_path: "/srv/carved/payload.bin", file_hash: "",
          }],
        }],
      },
    },
  };
}

/** Click `trigger` and return the text of the file it downloads. */
async function downloadedText(page, trigger) {
  const download = page.waitForEvent("download");
  await trigger.click();
  return fs.readFileSync(await (await download).path(), "utf8");
}

/** App documents, bundled assets (the logo is the only image) and the API calls a Dashboard makes. */
function expectedPrivacyRequest(request, url) {
  const type = request.resourceType();
  if (type === "document") return request.method() === "GET" && url.pathname === "/dashboard";
  if (type === "script" || type === "stylesheet") return request.method() === "GET" && /^\/assets\/[\w.-]+\.(?:js|css)$/.test(url.pathname);
  if (type === "image") return request.method() === "GET" && url.pathname === "/assets/pcap-hunter-logo.svg";
  if (type === "fetch" || type === "xhr") return request.method() === "GET" && ["/api/ui/bootstrap", "/api/ui/jobs"].includes(url.pathname);
  return false;
}

/** The world map's zoom factor, from its zoomable group's transform. */
async function mapZoom(map) {
  const transform = await map.locator(".rsm-zoomable-group").getAttribute("transform");
  return Number(/scale\(([^)]+)\)/.exec(transform || "")?.[1]);
}

function primaryNav(page) {
  return page.getByRole("navigation", { name: "Primary navigation" });
}

/** The single h1 is the sub-page name; the section name sits beside it in the heading group as plain text. */
async function expectSubPage(page, section, title) {
  const heading = page.getByRole("main").getByRole("heading", { level: 1, name: title, exact: true });
  await expect(heading).toBeVisible();
  const headingGroup = heading.locator("xpath=..");
  await expect(headingGroup.getByText(section, { exact: true })).toBeVisible();
  await expect(headingGroup.getByRole("link", { name: section, exact: true })).toHaveCount(0);
}

/** The documented report frame's URL: the active analysis's report, shown as HTML. */
const REPORT_DOCUMENT = /\/api\/ui\/cases\/[^/?#]+\/report\.html\?analysis_id=[^&#]+$/;

/** Pages that show more than their busy markers reveal: wait for their content before a scan. */
const PAGE_READY = {
  // The comparison shows "Matching captured packets…" without aria-busy until it returns, so wait
  // for the seeded two-capture case's map and one of its socket-pair controls.
  "/visualizations/process-connections": async (page) => {
    const main = page.getByRole("main");
    await expect(main.getByRole("region", { name: "Process connection map" })).toBeVisible({ timeout: 30_000 });
    await expect(main.getByLabel("Matching socket pairs").getByRole("button")
      .filter({ hasText: "192.0.2.1:42000 ↔ 192.0.2.2:43000" })).toBeVisible();
  },
  // The seeded case has an active analysis, so the page frames its report, not the "Analyze a capture" prompt.
  "/reports/full-report": async (page) => {
    const main = page.getByRole("main");
    await expect(main.getByText(/Analyze a capture/)).toHaveCount(0);
    await expect(main.locator("iframe")).toHaveCount(1);
    const frame = main.locator('iframe[title="Full analysis report"]');
    await expect(frame).toBeVisible();
    await expect(frame).toHaveAttribute("src", REPORT_DOCUMENT);
  },
};

/** Settings pages whose checkboxes or radios sit inline before their label text, each with a plain field that stacks. */
const INLINE_CHOICE_PAGES = [
  {
    path: "/settings/agent-access",
    title: "Agent access",
    role: "checkbox",
    groups: ["Cases this agent may access", "Allowed actions"],
    min: 6,
    stacked: "Agent name",
    stackedRole: "textbox",
  },
  {
    path: "/settings/threat-intelligence",
    title: "Threat intelligence",
    role: "radio",
    groups: ["Default policy for new runs"],
    min: 3,
    stacked: "Top public IPs to enrich",
    stackedRole: "spinbutton",
  },
];

/**
 * Each control's box beside the first line of its label's own text, in viewport px.
 * Runs in the page, so it must not reference anything outside itself.
 */
function choiceGeometry(inputs) {
  const rect = (r) => ({ left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height });
  return inputs.map((input) => {
    const label = input.closest("label");
    const walker = document.createTreeWalker(label, NodeFilter.SHOW_TEXT, {
      acceptNode: (node) => (node.textContent.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT),
    });
    const text = walker.nextNode();
    const range = document.createRange();
    range.selectNodeContents(text);
    return { text: text.textContent.trim(), box: rect(input.getBoundingClientRect()), line: rect(range.getClientRects()[0]) };
  });
}

/** Wait out lazy chunks and data loads, so axe scans the settled page rather than a placeholder. */
async function waitForSettledPage(page) {
  const main = page.locator("#main-content");
  await expect(main.locator('[aria-busy="true"]')).toHaveCount(0, { timeout: 30_000 });
  await expect(main.getByText(/^Loading\b.*…$/)).toHaveCount(0, { timeout: 30_000 });
}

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
    return `${total.toLocaleString()} matching ${total === 1 ? "record" : "records"} · ${count} on this page`;
  }, { total: body.total_matching, count: body.items.length });
  await expect(page.getByText(label)).toBeVisible();
  const value = String(body.items[0].value);
  await expect(page.getByRole("button", { name: new RegExp(escapeRegExp(value)) }).first()).toBeVisible();
}

/** Geometry of the Case IOCs card: overflow, the header's columns, and each row's cells and Value. */
function caseIocLayout(card) {
  return card.evaluate((panel) => {
    const table = panel.querySelector(".data-table");
    const [head, ...rows] = table.querySelectorAll(".table-row");
    const box = (element) => element.getBoundingClientRect();
    const columns = (row) => [...row.children].map((cell) => [box(cell).left, box(cell).width]);
    const lines = (element) => {
      const style = getComputedStyle(element);
      const lineHeight = parseFloat(style.lineHeight) || parseFloat(style.fontSize) * 1.2;
      return Math.round(box(element).height / lineHeight);
    };
    return {
      pageOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      tableOverflow: table.scrollWidth - table.clientWidth,
      tableRight: box(table).right,
      head: columns(head),
      rows: rows.map((row) => {
        const [value, type] = row.children;
        return {
          type: type.textContent.trim(),
          value: value.textContent.trim(),
          height: box(row).height,
          overflow: row.scrollWidth - row.clientWidth,
          cells: columns(row),
          valueWidth: box(value).width,
          valueLines: lines(value),
          valueRight: box(value).right,
        };
      }),
    };
  });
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

/**
 * A frame that forbids scripts, such as the Full report's sandbox="" frame. Axe runs inside each
 * frame it scans and never returns from one where scripts cannot run, so such a frame is left out
 * of the page's scan and the document it received is scanned on a page of its own.
 */
const SCRIPT_FREE_FRAME = 'iframe[sandbox]:not([sandbox~="allow-scripts"])';

/** The script-free frames the workbench shows, by title, and the document each must hold. */
const SCRIPT_FREE_DOCUMENTS = new Map([
  ["Full analysis report", { url: REPORT_DOCUMENT, heading: /^PCAP Analysis Report\b/ }],
]);

/** Per page: each child frame's latest navigation response, recorded from the page's first request. */
const frameDocuments = new WeakMap();

function recordFrameDocuments(page) {
  const documents = new Map();
  frameDocuments.set(page, documents);
  page.on("response", (response) => {
    const request = response.request();
    if (!request.isNavigationRequest() || request.frame() === page.mainFrame()) return;
    documents.set(request.frame(), {
      url: response.url(),
      status: response.status(),
      contentType: response.headers()["content-type"] || "",
      // Read at once, while the browser still holds the body.
      body: response.body().catch((error) => error),
    });
  });
  page.on("framedetached", (frame) => documents.delete(frame));
}

/** The response a script-free frame is showing, checked, with the frame's rendered content size. */
async function framedDocument(page, frame, label) {
  const title = await frame.getAttribute("title");
  // Left out of the page scan, the frame element still needs the name axe's frame-title rule asks for.
  expect(title?.trim(), `${label}: a script-free frame needs a title`).toBeTruthy();
  const expected = SCRIPT_FREE_DOCUMENTS.get(title);
  if (!expected) throw new Error(`${label}: unexpected script-free frame "${title}"`);
  if (await frame.getAttribute("srcdoc") !== null) {
    throw new Error(`${label}: unsupported frame source: "${title}" uses srcdoc, which has no response to check`);
  }
  const content = await (await frame.elementHandle()).contentFrame();
  const response = content && frameDocuments.get(page)?.get(content);
  if (!response || response.url !== content.url()) {
    throw new Error(`${label}: unsupported frame source: "${title}" shows ${content?.url() || "nothing"} without a recorded navigation response`);
  }
  expect(response.url, `${label}: "${title}" document`).toMatch(expected.url);
  const body = await response.body;
  if (body instanceof Error) throw new Error(`${label}: ${response.url} body unavailable: ${body.message}`);
  const html = body.toString("utf8");
  expect(response.status, `${label}: ${response.url} answered ${response.status}\n${html.slice(0, 500)}`).toBe(200);
  expect(response.contentType, `${label}: ${response.url} content type`).toMatch(/^text\/html\b/);
  expect(html.trim(), `${label}: ${response.url} is empty`).not.toBe("");
  const size = await frame.evaluate((element) => {
    const style = getComputedStyle(element);
    const inset = (start, end) => (parseFloat(style[start]) || 0) + (parseFloat(style[end]) || 0);
    return {
      width: Math.round(element.clientWidth - inset("paddingLeft", "paddingRight")),
      height: Math.round(element.clientHeight - inset("paddingTop", "paddingBottom")),
    };
  });
  expect(size.width > 0 && size.height > 0, `${label}: "${title}" renders at ${size.width}×${size.height}`).toBe(true);
  return { url: response.url, html, size, expected };
}

async function expectNoSeriousAxeViolations(page, label) {
  const results = await new AxeBuilder({ page }).exclude(SCRIPT_FREE_FRAME).analyze();
  const counts = { ...(await expectNoBlockingViolations(page, label, results)), frames: [], frameSizes: [] };
  for (const frame of await page.locator(SCRIPT_FREE_FRAME).all()) {
    const framed = await framedDocument(page, frame, label);
    // The bytes the frame received, at the frame's content size, without its script-free sandbox.
    const framePage = await page.context().newPage();
    try {
      await framePage.setViewportSize(framed.size);
      await framePage.setContent(framed.html);
      await expect(framePage.getByRole("heading", { level: 1 }).first(), `${label}: ${framed.url} heading`).toHaveText(framed.expected.heading);
      const frameResults = await new AxeBuilder({ page: framePage }).analyze();
      const frameCounts = await expectNoBlockingViolations(framePage, `${label} · frame ${framed.url}`, frameResults);
      counts.other.push(...frameCounts.other.map((id) => `frame ${id}`));
      counts.frames.push(framed.url);
      counts.frameSizes.push(`${framed.size.width}×${framed.size.height}`);
    } finally {
      await framePage.close();
    }
  }
  return counts;
}

async function expectNoBlockingViolations(page, label, results) {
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
  // The moderate and minor rules that did not block, by id, for the sweep's summary.
  return { other: results.violations.filter(({ impact }) => impact !== "serious" && impact !== "critical").map(({ id }) => id) };
}
