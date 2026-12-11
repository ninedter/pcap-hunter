import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { jsonResponse } from "./fetch.js";
import { ProcessConnections, readSocketLog } from "../src/features/dashboard/ProcessConnections.jsx";

const sample = (pid, name) => ({ pid, socket: [[name, String(pid), "TCP", "192.0.2.1:33->192.0.2.2:44"]] });

it("binds supplemental socket logs to a proven process on the selected capture", () => {
  const row = pairRow(
    "TCP",
    [{ ip: "192.0.2.1", port: 33 }, { ip: "192.0.2.2", port: 44 }],
    0,
    [example(owner(12, "client"), owner(19, "server"), 1)],
  );
  expect(readSocketLog({ clients: [sample(12, "client")] }, [row], "left", "digest").size).toBe(1);
  expect(() => readSocketLog({ clients: [sample(12, "client")] }, [row], "right", "digest")).toThrow(/No socket/);
  expect(() => readSocketLog({ capture_sha256: "wrong", clients: [] }, [row], "left", "digest")).toThrow(
    /different capture/,
  );
  expect(() =>
    readSocketLog({ clients: [sample(12, "client"), sample(42, "other")] }, [row], "left", "digest"),
  ).toThrow(/No socket/);
});

it("keeps case captures and comparison requests out of privacy view", () => {
  const fetch = vi.spyOn(globalThis, "fetch");
  try {
    render(<ProcessConnections privateView item={{ id: "secret", analyses: [{ id: "one", name: "private-file" }] }} />);
    expect(screen.queryByText("private-file")).toBeNull();
    expect(screen.getByText(/hidden in privacy view/)).toBeTruthy();
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});

// Production-shape UiCapturePairs rows (app/web/process_pair_routes.py), endpoints in backend-sorted order.
const owner = (pid, name) => ({
  pid,
  name,
  start_time: "2026-12-09T00:00:01.500Z",
  section: 1,
  interface: 0,
});
const example = (left, right, n) => ({
  left,
  right,
  left_frame: n,
  right_frame: n + 100,
  left_uncertain: false,
  right_uncertain: false,
});
const pairRow = (transport, endpoints, leftLocal, examples) => ({
  transport,
  endpoints,
  left_local: leftLocal,
  local_basis: leftLocal === null ? null : "direction",
  matched: 4,
  paired: leftLocal === null ? 0 : 4,
  examples,
  examples_total: examples.length,
});
const rows = [
  pairRow(
    "TCP",
    [
      { ip: "100.118.168.99", port: 22 },
      { ip: "100.76.22.44", port: 64066 },
    ],
    1,
    [example(owner(501, "ssh"), owner(77, "sshd-session"), 1)],
  ),
  pairRow(
    "UDP",
    [
      { ip: "100.118.168.99", port: 5353 },
      { ip: "100.76.22.44", port: 5353 },
    ],
    1,
    [example(owner(900, "Python"), owner(901, "Python"), 7)],
  ),
  pairRow(
    "TCP",
    [
      { ip: "100.118.168.99", port: 3000 },
      { ip: "100.76.22.44", port: 50000 },
    ],
    null,
    [example(null, owner(33, "ruby"), 9)],
  ),
];
const item = {
  id: "case-1",
  analyses: [
    { id: "mac", name: "macbook.pcapng" },
    { id: "mini", name: "henrys-mac-mini.pcapng" },
  ],
};

async function renderResults(data = rows) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      jsonResponse({
        left_sha256: "a".repeat(64),
        right_sha256: "b".repeat(64),
        clock_window_seconds: 2,
        total: data.length,
        paired_total: data.filter((r) => r.paired > 0).length,
        matched: data.reduce((sum, r) => sum + r.matched, 0),
        partial: false,
        rows: data,
      }),
    ),
  );
  const user = userEvent.setup();
  render(<ProcessConnections item={item} />);
  const map = await screen.findByRole("region", { name: "Process connection map" });
  const list = screen.getByLabelText("Matching socket pairs");
  return { user, map, list };
}

it("filters socket pairs from a map selection", async () => {
  const { user, map, list } = await renderResults();
  expect(within(list).getAllByRole("button")).toHaveLength(3);
  await user.click(await within(map).findByRole("button", { name: /^ssh\s*Process/ }, { timeout: 8000 }));
  expect(screen.getByText("Map selection: macbook.pcapng › ssh · 1 socket pair")).toBeInTheDocument();
  await waitFor(() => expect(within(list).getAllByRole("button")).toHaveLength(1));
  expect(within(list).getByText("ssh ↔ sshd-session")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Clear" }));
  expect(screen.queryByText(/Map selection:/)).toBeNull();
  expect(within(list).getAllByRole("button")).toHaveLength(3);
});

it("names both ends of a selected map link", async () => {
  const { user, map, list } = await renderResults();
  await user.click(await within(map).findByRole("button", { name: "ssh ↔ sshd-session, 1 socket pair" }));
  const chip = "Map selection: macbook.pcapng › ssh ↔ henrys-mac-mini.pcapng › sshd-session · 1 socket pair";
  expect(screen.getByText(chip)).toBeInTheDocument();
  await waitFor(() => expect(within(list).getAllByRole("button")).toHaveLength(1));
});

it("keeps a selected map link through expanding its ends", async () => {
  // A second ssh session from another local port joins the same two processes.
  const second = pairRow(
    "TCP",
    [
      { ip: "100.118.168.99", port: 22 },
      { ip: "100.76.22.44", port: 64067 },
    ],
    1,
    [example(owner(502, "ssh"), owner(78, "sshd-session"), 3)],
  );
  const { user, map, list } = await renderResults([rows[0], second, rows[1], rows[2]]);
  await user.click(await within(map).findByRole("button", { name: "ssh ↔ sshd-session, 2 socket pairs" }));
  const chip = "Map selection: macbook.pcapng › ssh ↔ henrys-mac-mini.pcapng › sshd-session · 2 socket pairs";
  expect(screen.getByText(chip)).toBeInTheDocument();
  await waitFor(() => expect(within(list).getAllByRole("button")).toHaveLength(2));

  // Drill into the mac end down to its local ports: the link splits in two and both halves stay selected.
  await user.click(within(map).getByRole("button", { name: "Expand ssh" }));
  expect(within(map).getByRole("button", { name: "100.76.22.44 ↔ sshd-session, 2 socket pairs" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  // The chip names the deepest ends the selected socket pairs share.
  const deeper = chip.replace("› ssh ↔", "› ssh › 100.76.22.44 ↔");
  expect(screen.getByText(deeper)).toBeInTheDocument();
  await user.click(within(map).getByRole("button", { name: "Expand 100.76.22.44" }));
  for (const port of [64066, 64067])
    expect(
      within(map).getByRole("button", { name: `TCP ${port} ↔ sshd-session, 1 socket pair` }),
    ).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByText(deeper)).toBeInTheDocument();
  expect(within(list).getAllByRole("button")).toHaveLength(2);

  // Collapsing folds the halves back into the original, still selected, link.
  await user.click(within(map).getByRole("button", { name: "Collapse ssh" }));
  expect(within(map).getByRole("button", { name: "ssh ↔ sshd-session, 2 socket pairs" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  expect(screen.getByText(chip)).toBeInTheDocument();
  expect(within(list).getAllByRole("button")).toHaveLength(2);
});

it("gives the first endpoint to the first capture when left_local is 0", async () => {
  const first = pairRow(
    "TCP",
    [
      { ip: "192.0.2.10", port: 51000 },
      { ip: "192.0.2.20", port: 443 },
    ],
    0,
    [example(owner(12, "curl"), owner(19, "nginx"), 5)],
  );
  await renderResults([first]);
  const detail = screen.getByRole("region", { name: "Selected process connection" });
  const [left, right] = within(detail).getAllByText(/^Local socket /);
  expect(left).toHaveTextContent(/^Local socket 192\.0\.2\.10:51000 \(from packet direction\)$/);
  expect(within(left.closest(".pair-owner")).getByText("macbook.pcapng")).toBeInTheDocument();
  expect(right).toHaveTextContent(/^Local socket 192\.0\.2\.20:443 \(from packet direction\)$/);
  expect(within(right.closest(".pair-owner")).getByText("henrys-mac-mini.pcapng")).toBeInTheDocument();
});

it("shows each host's local socket", async () => {
  const { user, list } = await renderResults();
  const detail = screen.getByRole("region", { name: "Selected process connection" });
  expect(within(detail).getByText("Local socket 100.76.22.44:64066 (from packet direction)")).toBeInTheDocument();
  expect(within(detail).getByText("Local socket 100.118.168.99:22 (from packet direction)")).toBeInTheDocument();
  await user.click(within(list).getByText("Owner unavailable ↔ ruby"));
  expect(within(detail).getAllByText("Local socket not attributed")).toHaveLength(2);
});

it("marks a local socket inferred from capture traffic", async () => {
  const inferred = { ...rows[1], local_basis: "prominence" };
  await renderResults([inferred]);
  const detail = screen.getByRole("region", { name: "Selected process connection" });
  const note = "(inferred from capture traffic)";
  expect(within(detail).getByText(`Local socket 100.76.22.44:5353 ${note}`)).toBeInTheDocument();
  expect(within(detail).getByText(`Local socket 100.118.168.99:5353 ${note}`)).toBeInTheDocument();
});

function stubPairs(overrides) {
  vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({
    left_sha256: "a".repeat(64), right_sha256: "b".repeat(64), clock_window_seconds: 2,
    total: 0, paired_total: 0, matched: 0, partial: false, rows: [], ...overrides,
  })));
}

it("counts one socket pair, one matching packet and the one busiest pair in the singular", async () => {
  const one = { ...rows[0], matched: 1, paired: 1 };
  stubPairs({ total: 2, paired_total: 1, matched: 1, rows: [one] });
  render(<ProcessConnections item={item} />);
  await screen.findByLabelText("Matching socket pairs");
  const metrics = document.querySelector(".pair-metrics");
  expect(within(metrics).getByText(/unique matching/)).toHaveTextContent(/^1 unique matching packet$/);
  expect(screen.getByText("Showing the 1 busiest socket pair.")).toBeVisible();
  expect(screen.getByText("1 of 1 matching packet carries a PID in both captures.")).toBeVisible();
});

it("reads a single socket pair total in the singular", async () => {
  stubPairs({ total: 1, paired_total: 1, matched: 4, rows: [rows[0]] });
  render(<ProcessConnections item={item} />);
  await screen.findByLabelText("Matching socket pairs");
  expect(within(document.querySelector(".pair-metrics")).getByText(/socket pair/)).toHaveTextContent(/^1 socket pair$/);
});

it("names a one-second clock window when nothing matches", async () => {
  stubPairs({ clock_window_seconds: 1 });
  render(<ProcessConnections item={item} />);
  expect(await screen.findByText(/No unique matching TCP or UDP packets within 1 second\. Check/)).toBeVisible();
});
