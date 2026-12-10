import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { SettingsScreen } from "../src/features/settings/SettingsScreen.jsx";
import { useWorkbench } from "../src/workbench.js";
import { installWorkbenchFetch } from "./fetch.js";

function SettingsHarness({ subPage, onNavigate, onFlagsChange }) {
  const workbench = useWorkbench();
  if (!workbench.loaded) return <p role="status">Loading settings…</p>;
  return <SettingsScreen workbench={workbench} subPage={subPage} onNavigate={onNavigate} onFlagsChange={onFlagsChange} />;
}

/**
 * Render Settings on one sub-page with the real workbench hook and a mocked
 * network. `show(subPage)` re-renders the same instance on another sub-page,
 * as the app router does when only the sub-page changes.
 */
export async function renderSettings(bootstrap, extra, { subPage = "llm", onNavigate = () => {}, onFlagsChange = undefined } = {}) {
  const client = installWorkbenchFetch(bootstrap, extra);
  const user = userEvent.setup();
  const props = { onNavigate, onFlagsChange };
  const view = render(<SettingsHarness subPage={subPage} {...props} />);
  await screen.findByRole("button", { name: "Save changes" });
  const show = (next) => view.rerender(<SettingsHarness subPage={next} {...props} />);
  return { user, show, ...view, ...client };
}
