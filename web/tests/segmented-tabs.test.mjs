import assert from "node:assert/strict";
import test from "node:test";
import React, { useId, useState } from "react";
import { createRoot } from "react-dom/client";

import { closeUiLoader, createDomEnvironment, loadUiModule } from "./helpers/render-react.mjs";

test.after(async () => {
  await closeUiLoader();
});

test("SegmentedTabs and TabPanel wire unique ARIA IDs, roving tabindex, keyboard navigation, and focus movement", async () => {
  const env = createDomEnvironment();

  try {
    const { SegmentedTabs, TabPanel } = await loadUiModule("/src/components/SegmentedTabs.jsx");

    const items = [
      { id: "evidence", label: "Evidence" },
      { id: "traffic", label: "Traffic" },
      { id: "mitre", label: "MITRE ATT&CK" },
    ];

    function TabHarness() {
      const tabsId = useId();
      const [active, setActive] = useState("evidence");
      return React.createElement(
        "div",
        null,
        React.createElement(SegmentedTabs, {
          items,
          active,
          onChange: setActive,
          label: "Investigation workspace",
          idPrefix: tabsId,
        }),
        React.createElement(
          TabPanel,
          { idPrefix: tabsId, id: active },
          React.createElement("p", { id: "panel-body" }, `Active workspace: ${active}`),
        ),
      );
    }

    const container = env.document.createElement("div");
    env.document.body.appendChild(container);
    const root = createRoot(container);

    await React.act(async () => {
      root.render(React.createElement(TabHarness));
    });

    const tablist = container.querySelector('[role="tablist"]');
    assert.ok(tablist, "tablist must be rendered");
    assert.equal(tablist.getAttribute("aria-label"), "Investigation workspace");

    const tabs = container.querySelectorAll('[role="tab"]');
    assert.equal(tabs.length, 3);

    // Every tab has a unique id and non-empty aria-controls; only active tab is in tab order.
    const tabIds = new Set(tabs.map((tab) => tab.id));
    assert.equal(tabIds.size, 3, "every tab must have a unique id");
    for (const tab of tabs) {
      assert.ok(tab.id.length > 0, "tab id must be non-empty");
      assert.ok(tab.getAttribute("aria-controls"), "tab must declare aria-controls");
    }

    assert.equal(tabs[0].getAttribute("aria-selected"), "true");
    assert.equal(tabs[0].tabIndex, 0);
    assert.equal(tabs[1].getAttribute("aria-selected"), "false");
    assert.equal(tabs[1].tabIndex, -1);
    assert.equal(tabs[2].getAttribute("aria-selected"), "false");
    assert.equal(tabs[2].tabIndex, -1);

    // Active tabpanel matches active tab's aria-controls and points back via aria-labelledby.
    let panel = container.querySelector('[role="tabpanel"]');
    assert.ok(panel, "active tabpanel must be rendered");
    assert.equal(panel.id, tabs[0].getAttribute("aria-controls"));
    assert.equal(panel.getAttribute("aria-labelledby"), tabs[0].id);
    assert.equal(panel.querySelector("#panel-body").textContent, "Active workspace: evidence");

    // ArrowRight on Evidence moves selection AND DOM focus to Traffic, and updates tabpanel linkage.
    tabs[0].focus();
    assert.equal(env.document.activeElement, tabs[0]);

    await React.act(async () => {
      const event = new env.MiniEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true });
      tabs[0].dispatchEvent(event);
      assert.equal(event.defaultPrevented, true, "ArrowRight must prevent default scroll/navigation");
    });

    assert.equal(env.document.activeElement, tabs[1], "focus must move to the Traffic tab button");
    assert.equal(tabs[0].getAttribute("aria-selected"), "false");
    assert.equal(tabs[0].tabIndex, -1);
    assert.equal(tabs[1].getAttribute("aria-selected"), "true");
    assert.equal(tabs[1].tabIndex, 0);

    panel = container.querySelector('[role="tabpanel"]');
    assert.equal(panel.id, tabs[1].getAttribute("aria-controls"));
    assert.equal(panel.getAttribute("aria-labelledby"), tabs[1].id);
    assert.equal(panel.querySelector("#panel-body").textContent, "Active workspace: traffic");

    // End jumps selection and focus to MITRE ATT&CK.
    await React.act(async () => {
      tabs[1].dispatchEvent(new env.MiniEvent("keydown", { key: "End", bubbles: true, cancelable: true }));
    });
    assert.equal(env.document.activeElement, tabs[2], "End must focus the last tab");
    assert.equal(tabs[2].getAttribute("aria-selected"), "true");
    panel = container.querySelector('[role="tabpanel"]');
    assert.equal(panel.id, tabs[2].getAttribute("aria-controls"));
    assert.equal(panel.getAttribute("aria-labelledby"), tabs[2].id);

    // ArrowRight wraps from last tab back to first tab and moves focus.
    await React.act(async () => {
      tabs[2].dispatchEvent(new env.MiniEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
    });
    assert.equal(env.document.activeElement, tabs[0], "ArrowRight on last tab must wrap focus to first tab");
    assert.equal(tabs[0].getAttribute("aria-selected"), "true");

    // ArrowLeft wraps from first tab to last tab and moves focus.
    await React.act(async () => {
      tabs[0].dispatchEvent(new env.MiniEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
    });
    assert.equal(env.document.activeElement, tabs[2], "ArrowLeft on first tab must wrap focus to last tab");
    assert.equal(tabs[2].getAttribute("aria-selected"), "true");

    // Home jumps back to first tab.
    await React.act(async () => {
      tabs[2].dispatchEvent(new env.MiniEvent("keydown", { key: "Home", bubbles: true, cancelable: true }));
    });
    assert.equal(env.document.activeElement, tabs[0], "Home must focus the first tab");
    assert.equal(tabs[0].getAttribute("aria-selected"), "true");

    // Click also selects and updates tabpanel.
    await React.act(async () => {
      tabs[1].click();
    });
    assert.equal(tabs[1].getAttribute("aria-selected"), "true");
    assert.equal(container.querySelector('[role="tabpanel"]').getAttribute("aria-labelledby"), tabs[1].id);

    await React.act(async () => {
      root.unmount();
    });
  } finally {
    env.cleanup();
  }
});

test("SegmentedTabs generates unique fallback IDs when idPrefix is omitted", async () => {
  const env = createDomEnvironment();

  try {
    const { SegmentedTabs } = await loadUiModule("/src/components/SegmentedTabs.jsx");

    function TwoTablists() {
      return React.createElement(
        "div",
        null,
        React.createElement(SegmentedTabs, {
          items: [{ id: "a", label: "Tab A" }, { id: "b", label: "Tab B" }],
          active: "a",
          onChange: () => {},
          label: "First group",
        }),
        React.createElement(SegmentedTabs, {
          items: [{ id: "a", label: "Tab A" }, { id: "b", label: "Tab B" }],
          active: "a",
          onChange: () => {},
          label: "Second group",
        }),
      );
    }

    const container = env.document.createElement("div");
    env.document.body.appendChild(container);
    const root = createRoot(container);

    await React.act(async () => {
      root.render(React.createElement(TwoTablists));
    });

    const tabs = container.querySelectorAll('[role="tab"]');
    assert.equal(tabs.length, 4);
    const ids = new Set(tabs.map((tab) => tab.id));
    assert.equal(ids.size, 4, "two separate tablists must not collide on tab IDs");
    const controls = new Set(tabs.map((tab) => tab.getAttribute("aria-controls")));
    assert.equal(controls.size, 4, "two separate tablists must not collide on aria-controls IDs");

    await React.act(async () => {
      root.unmount();
    });
  } finally {
    env.cleanup();
  }
});
