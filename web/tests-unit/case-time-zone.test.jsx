import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterAll, expect, it, vi } from "vitest";

import { CasesScreen } from "../src/features/cases/CasesScreen.jsx";
import { LogsSettings } from "../src/features/settings/LogsSettings.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";

// tests/test_case_time_zone.py writes this row with the real repository and state builder: a case
// updated at 19:21:52 UTC whose analysis was saved at 19:21:54 UTC, as on the docs stack.
const ROW = JSON.parse(readFileSync(resolve(__dirname, "../../tests/fixtures/case_time_zone.json"), "utf8"));
// A job row from the real jobs endpoint (tests/test_run_queue_states.py).
const STATES = JSON.parse(readFileSync(resolve(__dirname, "../../tests/fixtures/run_queue_states.json"), "utf8"));
const ZONE = "Asia/Taipei";
const originalZone = process.env.TZ;
process.env.TZ = ZONE;
afterAll(() => {
  if (originalZone === undefined) delete process.env.TZ;
  else process.env.TZ = originalZone;
});

// The same instants as the Python test, shown in Taipei: what the analyst's clock said.
const taipei = (iso, options = {}) => new Date(iso).toLocaleString(undefined, { timeZone: ZONE, ...options });
const UPDATED = "2026-12-10T19:21:52.123Z";
const ANALYZED = "2026-12-10T19:21:54.456Z";
const NOTED = "2026-12-10T19:22:30Z";

it("shows the case header, note and list times in the browser's zone, like the analysis row", async () => {
  expect(Intl.DateTimeFormat().resolvedOptions().timeZone).toBe(ZONE);
  const user = userEvent.setup();
  const workbench = completedAnalysis({ cases: [ROW], active_case_id: ROW.id });
  render(<CasesScreen workbench={workbench} onNavigate={vi.fn()} />);

  const listed = screen.getByRole("button", { name: /Sample case/ });
  expect(within(listed).getByText(taipei(UPDATED, { year: "numeric", month: "numeric", day: "numeric" }))).toBeVisible();

  await user.click(listed);
  const heading = screen.getByRole("heading", { level: 1, name: "Sample case" });
  expect(heading.parentElement).toHaveTextContent(`updated ${taipei(UPDATED)}`);
  expect(screen.getByText("sample.pcap").closest(".analysis-row")).toHaveTextContent(`analyzed ${taipei(ANALYZED)}`);

  await user.click(screen.getByRole("tab", { name: /Notes/ }));
  expect(screen.getByText(taipei(NOTED))).toBeVisible();
});

it("shows a job's submission time in the runtime log in the browser's zone, like the case header", () => {
  const [state] = Object.values(STATES);
  const job = state.job;
  expect(job.submitted_at).toBe("2026-12-10T09:00:00+00:00");
  render(<LogsSettings jobs={[job]} />);
  const log = screen.getByText(new RegExp(job.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  expect(log.textContent).toContain(`${taipei("2026-12-10T09:00:00Z")}  ${job.status.toUpperCase()}`);
  expect(log.textContent).not.toContain(job.submitted_at);
});
