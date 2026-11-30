import assert from "node:assert/strict";
import test from "node:test";
import React, { lazy, Suspense, useState } from "react";
import { createRoot } from "react-dom/client";

import { closeUiLoader, createDomEnvironment, loadUiModule } from "./helpers/render-react.mjs";

test.after(async () => {
  await closeUiLoader();
});

test("rejected lazy import degrades to a visible, recoverable error without blanking navigation or sibling panels", async () => {
  const env = createDomEnvironment();
  const originalConsoleError = console.error;
  console.error = () => {};

  try {
    const { ChunkErrorBoundary } = await loadUiModule("/src/components/ChunkErrorBoundary.jsx");

    let mapShouldFail = true;
    const loadMap = () => {
      if (mapShouldFail) return Promise.reject(new Error("Failed to fetch dynamically imported module: WorldFlowMap-old.js"));
      return Promise.resolve({ default: () => React.createElement("section", { id: "world-flow-map" }, "Recovered world map") });
    };
    const BrokenScreen = lazy(() => Promise.reject(new Error("Failed to fetch dynamically imported module: ReportsScreen-old.js")));

    function TestWorkbench() {
      const [screen, setScreen] = useState("dashboard");
      const [MapComponent, setMapComponent] = useState(() => lazy(loadMap));

      return React.createElement(
        "div",
        { className: "app-shell" },
        React.createElement(
          "nav",
          { "aria-label": "Main navigation" },
          React.createElement("button", { type: "button", id: "nav-dashboard", onClick: () => setScreen("dashboard") }, "Dashboard"),
          React.createElement("button", { type: "button", id: "nav-reports", onClick: () => setScreen("reports") }, "Reports"),
          React.createElement("button", { type: "button", id: "nav-analyze", onClick: () => setScreen("analyze") }, "Analyze"),
        ),
        React.createElement(
          "main",
          null,
          React.createElement(
            ChunkErrorBoundary,
            {
              resetKey: screen,
              title: "This workspace could not be loaded",
              description: "Navigation and other screens remain usable.",
            },
            React.createElement(
              Suspense,
              { fallback: React.createElement("div", { role: "status" }, "Loading workspace…") },
              screen === "dashboard"
                ? React.createElement(
                    "div",
                    { id: "dashboard-content" },
                    React.createElement("section", { id: "dashboard-kpis" }, "Dashboard KPIs remain usable"),
                    React.createElement(
                      ChunkErrorBoundary,
                      {
                        resetKey: "world-flow-map",
                        title: "Global flow map could not be loaded",
                        description: "All other Dashboard metrics remain available.",
                        onRetry: () => setMapComponent(() => lazy(loadMap)),
                      },
                      React.createElement(
                        Suspense,
                        { fallback: React.createElement("div", { role: "status" }, "Loading global flow map…") },
                        React.createElement(MapComponent),
                      ),
                    ),
                  )
                : screen === "reports"
                  ? React.createElement(BrokenScreen)
                  : React.createElement("section", { id: "analyze-screen" }, "Analyze workspace ready"),
            ),
          ),
        ),
      );
    }

    const container = env.document.createElement("div");
    env.document.body.appendChild(container);
    const root = createRoot(container);

    // 1. Dashboard mounts; nested WorldFlowMap chunk rejects, but Dashboard KPIs and nav stay usable.
    await React.act(async () => {
      root.render(React.createElement(TestWorkbench));
      await Promise.resolve();
      await Promise.resolve();
    });

    assert.ok(container.querySelector("#dashboard-kpis"), "sibling Dashboard KPIs must stay rendered");
    assert.ok(container.querySelector("#nav-analyze"), "navigation shell must stay rendered");
    const mapAlert = container.querySelector('[role="alert"]');
    assert.ok(mapAlert, "rejected map import must show a visible alert");
    assert.match(mapAlert.textContent, /Global flow map could not be loaded/);
    assert.match(mapAlert.textContent, /WorldFlowMap-old\.js/);

    // 2. Clicking "Try again" retries the lazy import and recovers once the chunk resolves.
    mapShouldFail = false;
    const retryButton = mapAlert.querySelectorAll("button").find((btn) => btn.textContent === "Try again");
    assert.ok(retryButton, "error fallback must offer Try again action");
    await React.act(async () => {
      retryButton.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    assert.equal(container.querySelector('[role="alert"]'), null, "map error alert must clear after retry succeeds");
    assert.match(container.querySelector("#world-flow-map").textContent, /Recovered world map/);

    // 3. Navigate to a broken lazy screen (Reports); screen boundary catches it while nav stays intact.
    await React.act(async () => {
      container.querySelector("#nav-reports").click();
      await Promise.resolve();
      await Promise.resolve();
    });

    const screenAlert = container.querySelector('[role="alert"]');
    assert.ok(screenAlert, "rejected screen import must show a screen-level alert");
    assert.match(screenAlert.textContent, /This workspace could not be loaded/);
    assert.match(screenAlert.textContent, /ReportsScreen-old\.js/);
    assert.ok(container.querySelector("#nav-analyze"), "navigation must remain clickable after screen chunk failure");

    // 3. Navigating away resets the screen boundary automatically and renders Analyze cleanly.
    await React.act(async () => {
      container.querySelector("#nav-analyze").click();
    });

    assert.equal(container.querySelector('[role="alert"]'), null, "navigating to another screen must clear the boundary");
    assert.match(container.querySelector("#analyze-screen").textContent, /Analyze workspace ready/);

    // 4. Reload button invokes window.location.reload() on a failure.
    await React.act(async () => {
      container.querySelector("#nav-reports").click();
      await Promise.resolve();
      await Promise.resolve();
    });
    const reloadButton = container.querySelectorAll("button").find((btn) => btn.textContent === "Reload workbench");
    assert.ok(reloadButton, "error fallback must offer Reload workbench action");
    await React.act(async () => {
      reloadButton.click();
    });
    assert.equal(env.getReloadCount(), 1, "Reload workbench button must trigger window.location.reload()");

    await React.act(async () => {
      root.unmount();
    });
  } finally {
    console.error = originalConsoleError;
    env.cleanup();
  }
});
