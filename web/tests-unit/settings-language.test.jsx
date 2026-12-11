import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { buildBootstrap } from "./fixtures/bootstrap.js";
import { renderWorkbench } from "./render.jsx";

describe("report language setting", () => {
  it("shows the misspelling older releases saved as Traditional Chinese", async () => {
    const bootstrap = buildBootstrap();
    bootstrap.config.cfg_llm_language = "Tradition Chinese (zh-tw)";
    const { user } = await renderWorkbench(bootstrap);

    await user.click(screen.getByRole("button", { name: "Open settings" }));
    await screen.findByRole("heading", { level: 1, name: "LLM & reports" });

    expect(screen.getByRole("combobox", { name: "Report language" })).toHaveValue("Traditional Chinese (zh-tw)");
  });

  it("shows a current saved language unchanged", async () => {
    const bootstrap = buildBootstrap();
    bootstrap.config.cfg_llm_language = "Japanese";
    const { user } = await renderWorkbench(bootstrap);

    await user.click(screen.getByRole("button", { name: "Open settings" }));
    await screen.findByRole("heading", { level: 1, name: "LLM & reports" });

    expect(screen.getByRole("combobox", { name: "Report language" })).toHaveValue("Japanese");
  });
});
