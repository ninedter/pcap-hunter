import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { App } from "../src/App.jsx";
import { installWorkbenchFetch } from "./fetch.js";

export async function renderWorkbench(bootstrap, extra) {
  const client = installWorkbenchFetch(bootstrap, extra);
  const user = userEvent.setup();
  render(<App />);
  await screen.findByText(bootstrap.analysis_complete ? "Analysis complete" : "Ready to analyze");
  return { user, ...client };
}

export function fileOf(name, bytes) {
  return new File([new Uint8Array(bytes)], name);
}
