import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { CaseDetail } from "../src/features/cases/CaseDetail.jsx";
import { completedAnalysis } from "./fixtures/bootstrap.js";

const ids = (prefix, count) => Array.from({ length: count }, (_, index) => `${prefix}${String(index).padStart(17, "0")}`).join(",");
// Shaped like app/utils/ioc_export.py file_hash_contexts: comma-joined id lists with no break opportunity.
const zeekContext = `Zeek files.log fuid=${ids("F", 8)} conn_uids=${ids("C", 20)} tx_hosts=192.0.2.10 rx_hosts=10.0.0.5`;
const sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const hashRow = { type: "Hash", value: sha256, hostname: null, context: zeekContext, status: "Medium", source: "sample.pcap" };
const ipRow = { type: "IP", value: "192.0.2.10", hostname: null, context: "Contacted public endpoint", status: "Medium", source: "sample.pcap" };

async function openCaseIocs(evidence) {
  const user = userEvent.setup();
  const workbench = completedAnalysis({ dashboard: { evidence } });
  const updated = "2026-12-09T00:00:00Z";
  const item = {
    id: workbench.active_case_id, title: "Sample case", status: "open", severity: "low", description: "",
    tags: [], notes: [], analysis_count: 1, ioc_count: evidence.length, note_count: 0, created_at: updated, updated_at: updated,
    analyses: [{ id: workbench.active_analysis_id, name: "sample.pcap", analyzed_at: updated, flow_count: 2, packet_count: 2, ioc_count: evidence.length }],
  };
  render(<CaseDetail item={item} workbench={workbench} onBack={vi.fn()} />);
  await user.click(screen.getByRole("tab", { name: "IOCs" }));
  return user;
}

it("shortens a long IOC context behind a button that reveals the full text", async () => {
  expect(zeekContext.length).toBeGreaterThan(400);
  const user = await openCaseIocs([ipRow, hashRow]);
  const panel = screen.getByRole("tabpanel");

  expect(within(panel).getByText(sha256)).toBeVisible();
  const toggle = within(panel).getByRole("button", { name: "Show full context" });
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  // The whole context stays in the document (and the accessibility tree) while shortened.
  const context = document.getElementById(toggle.getAttribute("aria-controls"));
  expect(context).toHaveTextContent(zeekContext);

  await user.click(toggle);
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  expect(toggle).toHaveAccessibleName("Show less");
  expect(context).toHaveTextContent(zeekContext);

  await user.click(toggle);
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  expect(toggle).toHaveAccessibleName("Show full context");
});

it("shows a short IOC context as plain text with no toggle", async () => {
  await openCaseIocs([ipRow]);
  const panel = screen.getByRole("tabpanel");
  expect(within(panel).getByText(ipRow.context)).toBeVisible();
  expect(within(panel).queryByRole("button")).toBeNull();
});
