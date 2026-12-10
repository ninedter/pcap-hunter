import { act, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { getSection } from "../src/routes.js";
import { buildBootstrap } from "./fixtures/bootstrap.js";
import { jsonResponse } from "./fetch.js";
import { renderSettings, renderWorkbench } from "./render.jsx";

const SETTINGS_PAGES = getSection("settings").subPages;
const NEW_ENDPOINT = "http://lm.example:1234/v1";

function isSettingsPut(call) {
  return call.method === "PUT" && new URL(call.url, "http://127.0.0.1").pathname === "/api/ui/settings";
}

function rejectWith(...errors) {
  return jsonResponse({ detail: "Settings were not saved.", errors }, 422);
}

const TOP_IPS_ERROR = { field: "cfg_osint_top_ips", message: "must be between 0 and 1000" };
const PYSHARK_ERROR = { field: "cfg_pyshark_limit", message: "must be a whole number" };

describe("settings sub-pages", () => {
  it("renders each sub-page under its own page heading", async () => {
    const { show } = await renderSettings(buildBootstrap(), undefined, { subPage: SETTINGS_PAGES[0].id });
    for (const page of SETTINGS_PAGES) {
      show(page.id);
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(page.label);
      // One heading per name: the section's own title is not repeated under the page heading.
      expect(screen.getAllByRole("heading", { name: page.label })).toHaveLength(1);
    }
    show("runtime-logs");
    expect(screen.getByText(/recent queue entries/)).toBeVisible();
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent("Runtime logs");
  });

  it("no settings sections aside remains", async () => {
    await renderSettings(buildBootstrap(), undefined, { subPage: "threat-intelligence" });
    expect(screen.queryByRole("complementary", { name: "Settings sections" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /LLM & reports/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Runtime logs/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Settings" })).not.toBeInTheDocument();
  });

  it("unsaved draft survives switching sub-pages", async () => {
    const bodies = [];
    const { user, show } = await renderSettings(buildBootstrap(), async (call) => {
      if (!isSettingsPut(call)) return undefined;
      bodies.push(JSON.parse(call.body));
      return jsonResponse({ saved: true, cleared_keys: [], notice: "" });
    });

    const endpoint = screen.getByRole("textbox", { name: "OpenAI-compatible base URL" });
    await user.clear(endpoint);
    await user.type(endpoint, NEW_ENDPOINT);

    show("threat-intelligence");
    const topIps = screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ });
    await user.clear(topIps);
    await user.type(topIps, "7");

    show("runtime-logs");
    show("llm");
    expect(screen.getByRole("textbox", { name: "OpenAI-compatible base URL" })).toHaveValue(NEW_ENDPOINT);
    show("threat-intelligence");
    expect(screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ })).toHaveValue(7);

    await user.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("Settings saved. Sensitive provider values remain encrypted at rest.")).toBeVisible();
    expect(bodies).toEqual([{ cfg_llm_endpoint: NEW_ENDPOINT, cfg_osint_top_ips: 7 }]);

    // The saved notice belongs to the section screen, so it stays on the next sub-page.
    show("map-location");
    expect(screen.getByText("Settings saved. Sensitive provider values remain encrypted at rest.")).toBeVisible();
  });

  it("save error in another section opens that sub-page", async () => {
    const onNavigate = vi.fn();
    const { user, show } = await renderSettings(buildBootstrap(), async (call) => (
      isSettingsPut(call) ? rejectWith(TOP_IPS_ERROR, PYSHARK_ERROR) : undefined
    ), { onNavigate });

    const endpoint = screen.getByRole("textbox", { name: "OpenAI-compatible base URL" });
    await user.clear(endpoint);
    await user.type(endpoint, NEW_ENDPOINT);
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Settings were not saved. Fix these 2 fields and save again.")).toBeVisible();
    expect(onNavigate).toHaveBeenCalledTimes(1);
    expect(onNavigate).toHaveBeenCalledWith("settings/threat-intelligence");

    // The router answers with the new sub-page; the error stays with its field.
    show("threat-intelligence");
    const topIps = screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ });
    expect(within(topIps.closest("label")).getByText("Must be between 0 and 1000.")).toBeVisible();

    // An error that includes the open sub-page keeps you there.
    onNavigate.mockClear();
    show("analysis-pipeline");
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await vi.waitFor(() => expect(screen.getByRole("button", { name: "Save changes" })).toBeEnabled());
    expect(onNavigate).not.toHaveBeenCalled();
  });

  it("a save that clears a stored key opens LLM & reports", async () => {
    const onNavigate = vi.fn();
    const { user } = await renderSettings(buildBootstrap(), async (call) => (
      isSettingsPut(call) ? jsonResponse({ saved: true, cleared_keys: ["cfg_openai_key"], notice: "Key cleared." }) : undefined
    ), { subPage: "threat-intelligence", onNavigate });

    const topIps = screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ });
    await user.clear(topIps);
    await user.type(topIps, "7");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Stored API key cleared.")).toBeVisible();
    expect(onNavigate).toHaveBeenCalledWith("settings/llm");
  });

  it("a save that fails after leaving settings does not navigate back", async () => {
    const onNavigate = vi.fn();
    /** @type {(response: Response) => void} */
    let respond = () => {};
    const { user, unmount } = await renderSettings(buildBootstrap(), (call) => (
      isSettingsPut(call) ? new Promise((resolve) => { respond = resolve; }) : undefined
    ), { onNavigate });

    await user.click(screen.getByRole("button", { name: "Save changes" }));
    unmount();
    await act(async () => { respond(rejectWith(TOP_IPS_ERROR)); });
    expect(onNavigate).not.toHaveBeenCalled();
  });

  it("flags are reported for the menu and cleared on unmount", async () => {
    const onFlagsChange = vi.fn();
    const { user, unmount } = await renderSettings(buildBootstrap(), async (call) => (
      isSettingsPut(call) ? rejectWith(TOP_IPS_ERROR, PYSHARK_ERROR) : undefined
    ), { subPage: "threat-intelligence", onFlagsChange });

    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await screen.findByText("Settings were not saved. Fix these 2 fields and save again.");

    const reported = onFlagsChange.mock.calls.at(-1)[0];
    expect(reported).toBeInstanceOf(Set);
    expect([...reported].sort()).toEqual(["analysis-pipeline", "threat-intelligence"]);

    const callsBeforeUnmount = onFlagsChange.mock.calls.length;
    unmount();
    expect(onFlagsChange).toHaveBeenCalledTimes(callsBeforeUnmount + 1);
    expect([...onFlagsChange.mock.calls.at(-1)[0]]).toEqual([]);
  });

  it("a cleared stored key flags LLM & reports until a replacement is typed", async () => {
    const onFlagsChange = vi.fn();
    const bootstrap = buildBootstrap();
    bootstrap.config.configured_providers.cfg_openai_key = true;
    const { user } = await renderSettings(bootstrap, async (call) => {
      if (!isSettingsPut(call)) return undefined;
      // The server forgets the stored key when the endpoint host changes.
      bootstrap.config.configured_providers.cfg_openai_key = false;
      return jsonResponse({ saved: true, cleared_keys: ["cfg_openai_key"], notice: "Key cleared." });
    }, { onFlagsChange });

    const endpoint = screen.getByRole("textbox", { name: "OpenAI-compatible base URL" });
    await user.clear(endpoint);
    await user.type(endpoint, NEW_ENDPOINT);
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await screen.findByText("Stored API key cleared.");
    expect([...onFlagsChange.mock.calls.at(-1)[0]]).toEqual(["llm"]);

    await user.type(screen.getByPlaceholderText("Paste API key"), "sk-new");
    expect([...onFlagsChange.mock.calls.at(-1)[0]]).toEqual([]);
  });
});

describe("settings in the app shell", () => {
  const menu = () => screen.getByRole("navigation", { name: "Primary navigation" });

  it("menu links switch sub-pages without losing the draft, and the gear reopens the last one", async () => {
    window.history.replaceState(null, "", "/settings/llm");
    const { user } = await renderWorkbench(buildBootstrap());
    const endpoint = await screen.findByRole("textbox", { name: "OpenAI-compatible base URL" });
    await user.clear(endpoint);
    await user.type(endpoint, NEW_ENDPOINT);

    await user.click(within(menu()).getByRole("link", { name: "Runtime logs" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Runtime logs" })).toBeVisible();
    expect(window.location.pathname).toBe("/settings/runtime-logs");

    await user.click(within(menu()).getByRole("link", { name: "LLM & reports" }));
    expect(await screen.findByRole("textbox", { name: "OpenAI-compatible base URL" })).toHaveValue(NEW_ENDPOINT);

    await user.click(within(menu()).getByRole("link", { name: "Runtime logs" }));
    await user.click(within(menu()).getByRole("button", { name: "Findings", exact: true }));
    await screen.findByRole("heading", { level: 1, name: "Findings" });
    await user.click(screen.getByRole("button", { name: "Open settings" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Runtime logs" })).toBeVisible();
    expect(window.location.pathname).toBe("/settings/runtime-logs");
  });

  it("a save error opens the affected sub-page and flags its menu rows only while settings is open", async () => {
    window.history.replaceState(null, "", "/settings/llm");
    const { user } = await renderWorkbench(buildBootstrap(), async (call) => (
      isSettingsPut(call) ? rejectWith(TOP_IPS_ERROR, PYSHARK_ERROR) : undefined
    ));
    const endpoint = await screen.findByRole("textbox", { name: "OpenAI-compatible base URL" });
    await user.clear(endpoint);
    await user.type(endpoint, NEW_ENDPOINT);
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByRole("heading", { level: 1, name: "Threat intelligence" })).toBeVisible();
    expect(window.location.pathname).toBe("/settings/threat-intelligence");
    const flagged = within(menu()).getAllByRole("img", { name: "Needs attention" }).map((icon) => icon.closest("a").textContent.trim());
    expect(flagged).toEqual(["Threat intelligence", "Analysis pipeline"]);
    expect(within(menu()).getByRole("link", { name: "Threat intelligence Needs attention" })).toHaveAttribute("aria-current", "page");

    // Leaving Settings clears the flags, even when its list is opened again with the arrow.
    await user.click(within(menu()).getByRole("button", { name: "Findings", exact: true }));
    await screen.findByRole("heading", { level: 1, name: "Findings" });
    await user.click(within(menu()).getByRole("button", { name: "Show Settings pages" }));
    expect(within(menu()).getByRole("link", { name: "Analysis pipeline" })).toBeVisible();
    expect(within(menu()).queryByRole("img", { name: "Needs attention" })).toBeNull();
  });

  it("at phone width a save error flags the affected pages in the sub-page picker", async () => {
    // jsdom loads no stylesheet; at ≤ 820 px the CSS hides the menu's sub-lists and shows this
    // picker instead, so the picker must carry the flags on its own.
    const width = window.innerWidth;
    window.innerWidth = 390;
    try {
      window.history.replaceState(null, "", "/settings/llm");
      const { user } = await renderWorkbench(buildBootstrap(), async (call) => (
        isSettingsPut(call) ? rejectWith(TOP_IPS_ERROR, PYSHARK_ERROR) : undefined
      ));
      const picker = () => screen.getByRole("navigation", { name: "Settings pages" });
      const endpoint = await screen.findByRole("textbox", { name: "OpenAI-compatible base URL" });
      await user.clear(endpoint);
      await user.type(endpoint, NEW_ENDPOINT);
      expect(within(picker()).queryByRole("img", { name: "Needs attention" })).toBeNull();
      await user.click(screen.getByRole("button", { name: "Save changes" }));

      expect(await screen.findByRole("heading", { level: 1, name: "Threat intelligence" })).toBeVisible();
      const flagged = within(picker()).getAllByRole("img", { name: "Needs attention" }).map((icon) => icon.closest("a").textContent.trim());
      expect(flagged).toEqual(["Threat intelligence", "Analysis pipeline"]);
      expect(within(picker()).getByRole("link", { name: "Threat intelligence Needs attention" })).toHaveAttribute("aria-current", "page");

      // Leaving Settings clears them, as in the menu.
      await user.click(within(menu()).getByRole("button", { name: "Findings", exact: true }));
      await screen.findByRole("heading", { level: 1, name: "Findings" });
      await user.click(screen.getByRole("button", { name: "Open settings" }));
      await screen.findByRole("heading", { level: 1, name: "Threat intelligence" });
      expect(within(picker()).queryByRole("img", { name: "Needs attention" })).toBeNull();
    } finally {
      window.innerWidth = width;
    }
  });
});
