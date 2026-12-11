import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { App } from "../src/App.jsx";
import { SettingsScreen } from "../src/features/settings/SettingsScreen.jsx";
import { useWorkbench } from "../src/workbench.js";
import { installWorkbenchFetch } from "./fetch.js";

export async function renderWorkbench(bootstrap, extra) {
  const client = installWorkbenchFetch(bootstrap, extra);
  const user = userEvent.setup();
  render(<App />);
  await screen.findByText(bootstrap.analysis_complete ? "Analysis complete" : "Ready to analyze");
  return { user, ...client };
}

/**
 * Render one section screen with the real workbench hook, as the router would: `props` carries
 * `subPage` and optionally `onNavigate` (a spy by default) and other screen props.
 * `rerender({ subPage })`, or `show(subPage)`, switches sub-pages without remounting the screen.
 */
export async function renderScreen(Screen, props, bootstrap, extra) {
  const client = installWorkbenchFetch(bootstrap, extra);
  const user = userEvent.setup();
  const onNavigate = props.onNavigate ?? vi.fn();
  function Routed(routeProps) {
    const workbench = useWorkbench();
    return workbench.loaded ? <Screen workbench={workbench} {...routeProps} onNavigate={onNavigate} /> : null;
  }
  const view = render(<Routed {...props} />);
  await screen.findByRole("heading", { level: 1 });
  const rerender = (next) => view.rerender(<Routed {...props} {...next} />);
  return { user, onNavigate, rerender, show: (subPage) => rerender({ subPage }), unmount: view.unmount, ...client };
}

/** Settings through `renderScreen`, on LLM & reports unless `subPage` names another sub-page. */
export function renderSettings(bootstrap, extra, { subPage = "llm", ...props } = {}) {
  return renderScreen(SettingsScreen, { subPage, ...props }, bootstrap, extra);
}

export function fileOf(name, bytes) {
  return new File([new Uint8Array(bytes)], name);
}
