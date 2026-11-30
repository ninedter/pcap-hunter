import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { buildBootstrap } from "./fixtures/bootstrap.js";
import { jsonResponse } from "./fetch.js";
import { renderWorkbench } from "./render.jsx";

const SAVED_ENDPOINT = "http://localhost:1234/v1";
const NEW_ENDPOINT = "http://lm.example:1234/v1";
const INVALID_TOP_IPS = 5000;
const CORRECTED_TOP_IPS = 40;
const RAW_DETAIL = "Settings were not saved: cfg_osint_top_ips must be between 0 and 1000.";
const CLEARED_NOTICE = "The provider API URL now points at a different host, so its stored API key was cleared. Enter the key for the new host and save again.";
const CLEARED_KEY_MESSAGE = "The stored key was cleared because the API URL now points at a different host. Enter the key for the new host and save again.";

function originOf(value) {
  return new URL(value).origin;
}

describe("settings save", () => {
  it("shows the field error contract, then a cleared stored key", async () => {
    const bootstrap = buildBootstrap();
    bootstrap.config.configured_providers.cfg_openai_key = true;
    const bodies = [];
    const { user } = await renderWorkbench(bootstrap, async (call) => {
      if (call.method !== "PUT" || new URL(call.url, "http://127.0.0.1").pathname !== "/api/ui/settings") return undefined;
      expect(call.init.headers["Content-Type"]).toBe("application/json");
      const body = JSON.parse(call.body);
      bodies.push(body);
      const topIps = body.cfg_osint_top_ips;
      if (!Number.isInteger(topIps) || topIps < 0 || topIps > 1000) {
        return jsonResponse({
          detail: RAW_DETAIL,
          errors: [{ field: "cfg_osint_top_ips", message: "must be between 0 and 1000" }],
        }, 422);
      }
      const { config } = bootstrap;
      const hostChanged = originOf(body.cfg_llm_endpoint) !== originOf(config.cfg_llm_endpoint);
      const keyCleared = hostChanged && config.configured_providers.cfg_openai_key;
      bootstrap.config = {
        ...config,
        cfg_llm_endpoint: body.cfg_llm_endpoint,
        cfg_osint_top_ips: topIps,
        configured_providers: {
          ...config.configured_providers,
          cfg_openai_key: keyCleared ? false : config.configured_providers.cfg_openai_key,
        },
      };
      if (keyCleared) {
        return jsonResponse({ saved: true, cleared_keys: ["cfg_openai_key"], notice: CLEARED_NOTICE });
      }
      return jsonResponse({ saved: true, cleared_keys: [], notice: "" });
    });

    await user.click(screen.getByRole("button", { name: "Open settings" }));
    await screen.findByRole("heading", { name: "Settings" });
    expect(screen.getByRole("heading", { name: "LLM & reports" })).toBeVisible();
    expect(screen.getByPlaceholderText("Configured · enter a new value to replace")).toBeVisible();

    await user.click(screen.getByRole("button", { name: /Threat intelligence/ }));
    const topIps = screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ });
    await user.clear(topIps);
    await user.type(topIps, String(INVALID_TOP_IPS));
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Settings were not saved. Fix this field and save again.")).toBeVisible();
    const summary = screen.getAllByRole("alert").find((region) => region.textContent.includes("Settings were not saved"));
    expect(within(summary).getByRole("listitem")).toHaveTextContent("Top public IPs to enrich: Must be between 0 and 1000.");
    expect(screen.queryByText(RAW_DETAIL)).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Threat intelligence" })).toBeVisible();

    const corrected = screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ });
    await user.clear(corrected);
    await user.type(corrected, String(CORRECTED_TOP_IPS));
    await user.click(screen.getByRole("button", { name: /LLM & reports/ }));
    const endpoint = screen.getByRole("textbox", { name: "OpenAI-compatible base URL" });
    await user.clear(endpoint);
    await user.type(endpoint, NEW_ENDPOINT);
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Settings saved. Sensitive provider values remain encrypted at rest.")).toBeVisible();
    expect(screen.getByText("Stored API key cleared.")).toBeVisible();
    expect(screen.getByText(CLEARED_NOTICE)).toBeVisible();
    expect(screen.getByText(CLEARED_KEY_MESSAGE)).toBeVisible();
    expect(screen.getByRole("heading", { name: "LLM & reports" })).toBeVisible();
    expect(screen.getByPlaceholderText("Paste API key")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Load saved" }));
    expect(screen.getByRole("textbox", { name: "OpenAI-compatible base URL" })).toHaveValue(NEW_ENDPOINT);
    await user.click(screen.getByRole("button", { name: /Threat intelligence/ }));
    expect(screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ })).toHaveValue(CORRECTED_TOP_IPS);

    expect(bodies).toHaveLength(2);
    expect(bodies[0].cfg_osint_top_ips).toBe(INVALID_TOP_IPS);
    expect(bodies[0].cfg_llm_endpoint).toBe(SAVED_ENDPOINT);
    expect(bodies[1].cfg_osint_top_ips).toBe(CORRECTED_TOP_IPS);
    expect(bodies[1].cfg_llm_endpoint).toBe(NEW_ENDPOINT);
    expect(bodies[0]).not.toHaveProperty("cfg_zeek_bin");
    expect(bodies[0]).not.toHaveProperty("cfg_tshark_bin");
  });
});
