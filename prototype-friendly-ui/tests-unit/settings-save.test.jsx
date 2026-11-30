import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { buildBootstrap } from "./fixtures/bootstrap.js";
import { jsonResponse } from "./fetch.js";
import { renderWorkbench } from "./render.jsx";

const RAW_DETAIL = "Settings were not saved: cfg_osint_top_ips must be between 0 and 1000.";
const CLEARED_NOTICE = "The provider API URL now points at a different host, so its stored API key was cleared. Enter the key for the new host and save again.";
const CLEARED_KEY_MESSAGE = "The stored key was cleared because the API URL now points at a different host. Enter the key for the new host and save again.";

describe("settings save", () => {
  it("shows the field error contract, then a cleared stored key", async () => {
    const bootstrap = buildBootstrap();
    bootstrap.config.cfg_zeek_bin = "/opt/zeek/bin/zeek";
    bootstrap.config.cfg_tshark_bin = "/opt/homebrew/bin/tshark";
    const bodies = [];
    let puts = 0;
    const { user } = await renderWorkbench(bootstrap, async (call) => {
      if (call.method !== "PUT" || new URL(call.url, "http://127.0.0.1").pathname !== "/api/ui/settings") return undefined;
      expect(call.init.headers["Content-Type"]).toBe("application/json");
      const body = JSON.parse(call.body);
      bodies.push(body);
      puts += 1;
      if (puts === 1) {
        return jsonResponse({
          detail: RAW_DETAIL,
          errors: [{ field: "cfg_osint_top_ips", message: "must be between 0 and 1000" }],
        }, 422);
      }
      return jsonResponse({ saved: true, cleared_keys: ["cfg_openai_key"], notice: CLEARED_NOTICE });
    });

    await user.click(screen.getByRole("button", { name: "Open settings" }));
    await screen.findByRole("heading", { name: "Settings" });
    expect(screen.getByRole("heading", { name: "LLM & reports" })).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Settings were not saved. Fix this field and save again.")).toBeVisible();
    const summary = screen.getAllByRole("alert").find((region) => region.textContent.includes("Settings were not saved"));
    expect(within(summary).getByRole("listitem")).toHaveTextContent("Top public IPs to enrich: Must be between 0 and 1000.");
    expect(screen.queryByText(RAW_DETAIL)).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Threat intelligence" })).toBeVisible();
    expect(screen.getByRole("spinbutton", { name: /Top public IPs to enrich/ })).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Settings saved. Sensitive provider values remain encrypted at rest.")).toBeVisible();
    expect(screen.getByText("Stored API key cleared.")).toBeVisible();
    expect(screen.getByText(CLEARED_NOTICE)).toBeVisible();
    expect(screen.getByText(CLEARED_KEY_MESSAGE)).toBeVisible();
    expect(screen.getByRole("heading", { name: "LLM & reports" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Threat intelligence" })).not.toBeInTheDocument();

    expect(bodies).toHaveLength(2);
    for (const body of bodies) {
      expect(body).not.toHaveProperty("cfg_zeek_bin");
      expect(body).not.toHaveProperty("cfg_tshark_bin");
      expect(body.cfg_llm_provider).toBe("lmstudio");
      expect(body.cfg_osint_top_ips).toBe(50);
    }
  });
});
