import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import * as Flow from "@xyflow/react";
import { expect, it, vi } from "vitest";
import { ProcessGraphMap } from "../src/features/dashboard/processGraph/ProcessGraphMap.jsx";
import { layoutGraph } from "../src/features/dashboard/processGraph/layout.js";
import { LEVELS, buildHierarchy, capturePairLinks } from "../src/features/dashboard/processGraph/model.js";

// Keep the real map and replace only its viewport API during focus tests.
vi.mock("@xyflow/react", async (importOriginal) => ({ ...await importOriginal() }));

// Count layout runs: dragging must move nodes without recomputing the layout.
vi.mock("../src/features/dashboard/processGraph/layout.js", async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, layoutGraph: vi.fn(actual.layoutGraph) };
});

// Production-shape UiCapturePairs rows (fields from app/web/process_pair_routes.py), endpoints in backend order.
const machines = [
  { id: "mac", name: "macbook.pcapng" },
  { id: "mini", name: "henrys-mac-mini.pcapng" },
];
const storageKey = "pcap-hunter.process-map.v1.mac:mini";

const owner = (pid, name) => ({ pid, name, start_time: "2026-12-09T00:00:01.500Z", section: 1, interface: 0 });
const example = (left, right, n = 1) => ({
  left,
  right,
  left_frame: n,
  right_frame: n + 100,
  left_uncertain: false,
  right_uncertain: false,
});
const row = (transport, endpoints, leftLocal, examples, basis = "direction") => ({
  transport,
  endpoints,
  left_local: leftLocal,
  local_basis: leftLocal === null ? null : basis,
  matched: 4,
  paired: leftLocal === null ? 0 : 4,
  examples,
  examples_total: examples.length,
});
const sshRow = (name = "ssh") =>
  row(
    "TCP",
    [
      { ip: "100.118.168.99", port: 22 },
      { ip: "100.76.22.44", port: 64066 },
    ],
    1,
    [example(owner(501, name), owner(77, "sshd-session"))],
  );
const pythonRow = row(
  "UDP",
  [
    { ip: "100.118.168.99", port: 5353 },
    { ip: "100.76.22.44", port: 5353 },
  ],
  1,
  [example(owner(900, "Python"), owner(901, "Python"), 7)],
  "prominence",
);
const rubyRow = row(
  "TCP",
  [
    { ip: "100.118.168.99", port: 3000 },
    { ip: "100.76.22.44", port: 50000 },
  ],
  null,
  [example(null, owner(33, "ruby"), 9)],
);
const pairs = (rows) => ({
  left_sha256: "a".repeat(64),
  right_sha256: "b".repeat(64),
  clock_window_seconds: 2,
  total: rows.length,
  paired_total: rows.filter((r) => r.paired).length,
  matched: rows.reduce((sum, r) => sum + r.matched, 0),
  partial: false,
  rows,
});

const address = (e) => (e.ip.includes(":") ? `[${e.ip}]:${e.port}` : `${e.ip}:${e.port}`);
const keyFor = (r) => JSON.stringify([r.transport, ...r.endpoints.map(address).sort()]);
const ownerFor = (r, ex, side) => {
  const o = ex[side];
  return o
    ? { name: o.name, pid: o.pid, basis: "Capture" }
    : { name: "Owner unavailable", pid: "", basis: "No exclusive process observation" };
};
const linksOf = (rows) => capturePairLinks(pairs(rows), machines, ownerFor, keyFor);
const links = linksOf([sshRow(), pythonRow, rubyRow]);
const sshId = JSON.stringify(["mac", ["process", "ssh"]]);

function renderMap(props = {}) {
  const user = userEvent.setup();
  const onSelect = props.onSelect ?? vi.fn();
  const view = render(
    <ProcessGraphMap machines={machines} links={links} selection={null} onSelect={onSelect} {...props} />,
  );
  return { user, onSelect, ...view };
}

const map = () => screen.getByRole("region", { name: "Process connection map" });

it("starts with machines and their processes", () => {
  renderMap();
  const canvas = within(map());
  expect(canvas.getByText("macbook.pcapng")).toBeInTheDocument();
  expect(canvas.getByText("henrys-mac-mini.pcapng")).toBeInTheDocument();
  expect(canvas.getByText("ssh")).toBeInTheDocument();
  expect(canvas.getByText("sshd-session")).toBeInTheDocument();
  expect(canvas.getAllByText("Python")).toHaveLength(2);
  expect(screen.queryByText("100.76.22.44")).toBeNull();
  expect(screen.getByText("Showing 8 nodes and 3 process links")).toHaveAttribute("aria-live", "polite");
  // One level under Process connections' h2 title.
  expect(screen.getByRole("heading", { level: 3, name: "Drill-down order" })).toBeInTheDocument();
});

it("leaves the plain wheel to the page and zooms with Ctrl/⌘ + wheel or a pinch", async () => {
  const { user } = renderMap();
  expect(screen.getByText("Drag to pan · ⌘/Ctrl + scroll or pinch to zoom")).toBeInTheDocument();
  const pane = map().querySelector(".react-flow__pane");
  const viewport = map().querySelector(".react-flow__viewport");
  // fireEvent returns false when a handler called preventDefault, i.e. the map took the wheel from the page.
  const mapTakesWheel = (init = {}) => !fireEvent.wheel(pane, { deltaY: 10, ...init });

  const start = viewport.style.transform;
  expect(mapTakesWheel()).toBe(false);
  expect(viewport.style.transform).toBe(start);

  // A trackpad pinch arrives as a Ctrl wheel.
  expect(mapTakesWheel({ ctrlKey: true })).toBe(true);
  const pinched = viewport.style.transform;
  expect(pinched).not.toBe(start);

  await user.keyboard("{Meta>}");
  expect(mapTakesWheel({ metaKey: true })).toBe(true);
  expect(viewport.style.transform).not.toBe(pinched);
  await user.keyboard("{/Meta}");
  expect(mapTakesWheel()).toBe(false);
});

it("describes nodes and links with the controls that actually work", () => {
  renderMap();
  const describe =
    "Use the buttons inside to select this item or, where offered, expand or collapse its next level.";
  const canvas = within(map());
  expect(canvas.getByRole("group", { name: "Machine macbook.pcapng" })).toHaveAccessibleDescription(describe);
  expect(canvas.getByRole("group", { name: "Process ssh on macbook.pcapng" })).toHaveAccessibleDescription(describe);
  expect(canvas.getByRole("button", { name: "ssh ↔ sshd-session, 1 socket pair" })).toHaveAccessibleDescription(
    "Press Enter or Space to show only the socket pairs behind this link.",
  );
  expect(map().textContent).not.toMatch(/arrow keys|Press delete/i);
});

it("drills into a process", async () => {
  const { user } = renderMap();
  const toggle = screen.getByRole("button", { name: "Expand ssh" });
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  expect(toggle).toHaveClass("nodrag");
  await user.click(toggle);
  expect(screen.getByText("100.76.22.44")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Collapse ssh" })).toHaveAttribute("aria-expanded", "true");
  await user.click(screen.getByRole("button", { name: "Collapse ssh" }));
  expect(screen.queryByText("100.76.22.44")).toBeNull();
});

it("reorders levels from the toolbar", async () => {
  const onHierarchy = vi.fn();
  const { user } = renderMap({ onHierarchy });
  expect(screen.getByRole("button", { name: "Move Process earlier" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Move PID later" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Move IP earlier" }));
  expect(screen.getByText("100.76.22.44")).toBeInTheDocument();
  expect(screen.queryByText("ssh")).toBeNull();
  expect(screen.getByRole("button", { name: "Move IP earlier" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Move Process earlier" })).toBeEnabled();
  const [hierarchy, graph] = onHierarchy.mock.calls.at(-1);
  const macRoot = hierarchy.nodes.get(JSON.stringify(["mac"]));
  expect(macRoot.children.map((id) => hierarchy.nodes.get(id).level)).toEqual(["ip", "ip"]);
  expect(graph.nodes.map((node) => node.label)).toContain("100.76.22.44");
});

it("reorders levels by dragging a chip", () => {
  renderMap();
  const chip = (name) => screen.getByRole("checkbox", { name: `Show ${name} level` }).closest("li");
  const dataTransfer = {
    data: {},
    effectAllowed: "",
    dropEffect: "",
    setData(type, value) {
      this.data[type] = value;
    },
    getData(type) {
      return this.data[type];
    },
  };
  expect(chip("Port")).toHaveAttribute("draggable", "true");
  fireEvent.dragStart(chip("Port"), { dataTransfer });
  fireEvent.dragOver(chip("Process"), { dataTransfer });
  const target = chip("Process");
  const leave = (to) => fireEvent(target, new MouseEvent("dragleave", { bubbles: true, relatedTarget: to }));
  leave(within(target).getByRole("checkbox"));
  expect(target).toHaveClass("is-drop-target");
  leave(chip("IP"));
  expect(target).not.toHaveClass("is-drop-target");
  fireEvent.dragOver(target, { dataTransfer });
  fireEvent.drop(chip("Process"), { dataTransfer });
  fireEvent.dragEnd(chip("Port"), { dataTransfer });
  expect(JSON.parse(sessionStorage.getItem(storageKey)).order).toEqual(["port", "process", "ip", "pid"]);
  expect(screen.getByText("TCP 64066")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Move Port earlier" })).toBeDisabled();
});

it("hides a level", async () => {
  const { user } = renderMap();
  const show = screen.getByRole("checkbox", { name: "Show Process level" });
  expect(show).toBeChecked();
  await user.click(show);
  expect(show).not.toBeChecked();
  expect(screen.queryByText("ssh")).toBeNull();
  expect(screen.getByText("100.76.22.44")).toBeInTheDocument();
  expect(screen.getByText("100.118.168.99")).toBeInTheDocument();
});

it("selects nodes and clears on second click", async () => {
  const { user, onSelect, rerender } = renderMap();
  await user.click(within(map()).getByText("ssh"));
  expect(onSelect).toHaveBeenLastCalledWith({ kind: "node", id: sshId });
  rerender(
    <ProcessGraphMap machines={machines} links={links} selection={{ kind: "node", id: sshId }} onSelect={onSelect} />,
  );
  const body = within(map()).getByText("ssh").closest("button");
  expect(body).toHaveAttribute("aria-pressed", "true");
  await user.click(within(map()).getByText("ssh"));
  expect(onSelect).toHaveBeenLastCalledWith(null);
});

it("selects a node from the keyboard", async () => {
  const { user, onSelect } = renderMap();
  const body = within(map()).getByText("sshd-session").closest("button");
  body.focus();
  await user.keyboard("{Enter}");
  expect(onSelect).toHaveBeenLastCalledWith({ kind: "node", id: JSON.stringify(["mini", ["process", "sshd-session"]]) });
  onSelect.mockClear();
  await user.keyboard(" ");
  expect(onSelect).toHaveBeenLastCalledWith({ kind: "node", id: JSON.stringify(["mini", ["process", "sshd-session"]]) });
});

it.each([
  { scenario: "keyboard focus beyond the right edge", x: 40, y: 0, keyboard: true, pan: true },
  { scenario: "keyboard focus on a clipped bottom edge", x: -240, y: 180, keyboard: true, pan: true },
  { scenario: "keyboard focus fully inside", x: -240, y: 0, keyboard: true, pan: false },
  { scenario: "pointer focus outside", x: 40, y: 0, keyboard: false, pan: false },
])("uses flow coordinates for $scenario", ({ x, y, keyboard, pan }) => {
  const setCenter = vi.fn();
  vi.spyOn(Flow, "useReactFlow").mockReturnValue({
    getViewport: () => ({ x, y, zoom: 1.25 }), getZoom: () => 1.25, setCenter,
  });
  savePerspective({ positions: { "process>ip>port>pid": { [JSON.stringify(["mac"])]: { x: 640, y: 320 } } } });
  renderMap();
  const button = within(map()).getByText(machines[0].name).closest("button");
  const frame = button.closest(".react-flow");
  // Chromium can scroll the focused button inside the frame before React Flow resets the scroll.
  vi.spyOn(frame, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 800, 600));
  vi.spyOn(button, "getBoundingClientRect").mockReturnValue(new DOMRect(480, 320, 160, 38));
  vi.spyOn(button, "matches").mockImplementation((selector) => selector === ":focus-visible" && keyboard);
  fireEvent.focus(button);
  if (pan) expect(setCenter).toHaveBeenCalledExactlyOnceWith(732, 340, { zoom: 1.25, duration: 200 });
  else expect(setCenter).not.toHaveBeenCalled();
});

it("selects a process link by click and keyboard", async () => {
  const { user, onSelect } = renderMap();
  const edge = await screen.findByRole("button", { name: "ssh ↔ sshd-session, 1 socket pair" });
  // A link is selected by the socket links it carries.
  const selection = { kind: "edge", linkIds: [links[0].id] };
  await user.click(edge);
  expect(onSelect).toHaveBeenLastCalledWith(selection);
  onSelect.mockClear();
  edge.focus();
  await user.keyboard("{Enter}");
  expect(onSelect).toHaveBeenLastCalledWith(selection);
  expect(screen.getByRole("button", { name: /Owner unavailable ↔ ruby, 1 socket pair/ })).toBeInTheDocument();
});

it("keeps the saved perspective and resets it", async () => {
  const first = renderMap();
  await first.user.click(screen.getByRole("button", { name: "Move IP earlier" }));
  expect(JSON.parse(sessionStorage.getItem(storageKey)).order).toEqual(["ip", "process", "port", "pid"]);
  first.unmount();

  const { user } = renderMap();
  expect(screen.getByRole("button", { name: "Move IP earlier" })).toBeDisabled();
  expect(screen.getByText("100.76.22.44")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Reset layout" }));
  expect(screen.getByRole("button", { name: "Move Process earlier" })).toBeDisabled();
  expect(within(map()).getByText("ssh")).toBeInTheDocument();
  expect(sessionStorage.getItem(storageKey)).toBeNull();
});

it("remembers expansion per drill-down order", async () => {
  const { user, unmount } = renderMap();
  await user.click(screen.getByRole("button", { name: "Expand ssh" }));
  const saved = JSON.parse(sessionStorage.getItem(storageKey));
  expect(saved.expanded["process>ip>port>pid"]).toContain(sshId);
  await user.click(screen.getByRole("checkbox", { name: "Show Port level" }));
  expect(screen.queryByText("100.76.22.44")).toBeNull();
  await user.click(screen.getByRole("checkbox", { name: "Show Port level" }));
  expect(screen.getByText("100.76.22.44")).toBeInTheDocument();
  unmount();
  renderMap();
  expect(screen.getByText("100.76.22.44")).toBeInTheDocument();
});

it("saves a dragged node position for the current order", async () => {
  renderMap();
  const node = within(map()).getByText("ssh").closest(".react-flow__node");
  const before = node.style.transform;
  const layoutRuns = layoutGraph.mock.calls.length;
  expect(layoutRuns).toBeGreaterThan(0);
  // d3-drag needs a real Window as the event view; Vitest exposes jsdom's.
  const view = globalThis.jsdom.window;
  fireEvent.mouseDown(node, { button: 0, clientX: 100, clientY: 100, view });
  fireEvent.mouseMove(document, { clientX: 160, clientY: 140, view });
  fireEvent.mouseMove(document, { clientX: 220, clientY: 180, view });
  expect(node.style.transform).not.toBe(before);
  expect(layoutGraph.mock.calls.length).toBe(layoutRuns);
  fireEvent.mouseUp(document, { clientX: 220, clientY: 180, view });
  await waitFor(() => {
    const saved = JSON.parse(sessionStorage.getItem(storageKey));
    expect(saved.positions["process>ip>port>pid"][sshId]).toEqual({
      x: expect.any(Number),
      y: expect.any(Number),
    });
  });
  expect(layoutGraph.mock.calls.length).toBe(layoutRuns);
});

it("expands within the visible-node cap and says when it stops", async () => {
  const rows = Array.from({ length: 100 }, (_, i) =>
    row(
      "TCP",
      [
        { ip: "100.118.168.99", port: 20000 + i },
        { ip: "100.76.22.44", port: 40000 + i },
      ],
      1,
      [example(owner(1000 + i, `client-${i}`), owner(5000 + i, `server-${i}`), i + 1)],
    ),
  );
  const user = userEvent.setup();
  render(<ProcessGraphMap machines={machines} links={linksOf(rows)} selection={null} onSelect={vi.fn()} />);
  // The live region is mounted, empty, before the notice so screen readers announce the text when it appears.
  const notice = screen.getByRole("status");
  expect(notice).toBeEmptyDOMElement();
  await user.click(screen.getByRole("button", { name: "Expand all" }));
  expect(screen.getByRole("status")).toBe(notice);
  expect(notice).toHaveTextContent(
    /^Stopped expanding at the 600-node limit\. Collapse a branch or hide a level to see more\.$/,
  );
  expect(screen.getByText("Showing 402 nodes and 100 process links")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Collapse all" }));
  expect(screen.getByRole("status")).toBe(notice);
  expect(notice).toBeEmptyDOMElement();
  expect(screen.getByText("Showing 2 nodes and 1 process link")).toBeInTheDocument();
});

// One socket pair per process on each machine, so the PID level has one node per row on each side.
const pidRows = (count) =>
  Array.from({ length: count }, (_, i) =>
    row(
      "TCP",
      [
        { ip: "100.118.168.99", port: 20000 + i },
        { ip: "100.76.22.44", port: 40000 + i },
      ],
      1,
      [example(owner(1000 + i, `client-${i}`), owner(5000 + i, `server-${i}`), i + 1)],
    ),
  );
const savePerspective = (perspective) =>
  sessionStorage.setItem(storageKey, JSON.stringify({ order: ["process", "ip", "port", "pid"], hidden: [], ...perspective }));

it("fits the height of a capped two-machine layout", async () => {
  // With two roots and one leaf on the other machine, a single column can have 597 rows.
  const span = (597 - 1) * 52;
  savePerspective({ positions: { "process>ip>port>pid": { [sshId]: { x: 240, y: span } } } });
  const { user } = renderMap();
  await user.click(screen.getByRole("button", { name: "Fit view", exact: true }));
  const viewport = map().querySelector(".react-flow__viewport");
  await waitFor(() => {
    const zoom = Number(/scale\(([^)]+)\)/.exec(viewport.style.transform)?.[1]);
    expect(zoom).toBeGreaterThan(0);
    expect((span + 40) * zoom).toBeLessThanOrEqual(map().clientHeight);
  });
});

it("keeps the node buttons in the tab order after the map pans off screen", () => {
  renderMap();
  const body = within(map()).getByText("ssh").closest("button");
  const pane = map().querySelector(".react-flow__pane");
  const viewport = map().querySelector(".react-flow__viewport");
  const before = viewport.style.transform;
  const view = globalThis.jsdom.window;
  fireEvent.mouseDown(pane, { button: 0, clientX: 200, clientY: 200, view });
  fireEvent.mouseMove(document, { clientX: 3000, clientY: 200, view });
  fireEvent.mouseUp(document, { clientX: 3000, clientY: 200, view });
  expect(viewport.style.transform).not.toBe(before);
  expect(body).toBeInTheDocument();
  expect(body.tabIndex).toBe(0);
});

it.each([599, 600])("counts both machine roots in the notice for %i ports", (ports) => {
  const rows = pidRows(300);
  if (ports === 599) rows[299].endpoints[1].port = rows[0].endpoints[1].port;
  savePerspective({ order: ["port", "pid", "process", "ip"] });
  renderMap({ links: linksOf(rows) });
  expect(screen.getByRole("status")).toHaveTextContent(
    `Opening every machine at the Port level would show ${ports + 2} nodes, over the 600-node limit. Move or hide that level, or expand one machine.`,
  );
});

it("starts with the machines collapsed when the first level is over the cap", async () => {
  savePerspective({ order: ["pid", "process", "ip", "port"] });
  const user = userEvent.setup();
  render(<ProcessGraphMap machines={machines} links={linksOf(pidRows(400))} selection={null} onSelect={vi.fn()} />);
  const notice = screen.getByRole("status");
  const levelNotice =
    "Opening every machine at the PID level would show 802 nodes, over the 600-node limit. Move or hide that level, or expand one machine.";
  expect(notice).toHaveTextContent(levelNotice);
  expect(screen.getByText("Showing 2 nodes and 1 process link")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Expand macbook.pcapng" })).toHaveAttribute("aria-expanded", "false");

  // Expand all cannot open a level that is over the cap, so it keeps the view and says why.
  await user.click(screen.getByRole("button", { name: "Expand all" }));
  expect(screen.getByRole("status")).toBe(notice);
  expect(notice).toHaveTextContent(levelNotice);
  expect(screen.getByText("Showing 2 nodes and 1 process link")).toBeInTheDocument();

  // One machine fits on its own.
  await user.click(screen.getByRole("button", { name: "Expand macbook.pcapng" }));
  expect(notice).toBeEmptyDOMElement();
  expect(screen.getByText("Showing 402 nodes and 400 process links")).toBeInTheDocument();
});

it("refuses a single expand that would pass the cap", async () => {
  savePerspective({ order: ["pid", "process", "ip", "port"], expanded: { "pid>process>ip>port": [JSON.stringify(["mac"])] } });
  const user = userEvent.setup();
  render(<ProcessGraphMap machines={machines} links={linksOf(pidRows(400))} selection={null} onSelect={vi.fn()} />);
  const notice = screen.getByRole("status");
  expect(notice).toBeEmptyDOMElement();
  expect(screen.getByText("Showing 402 nodes and 400 process links")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Expand henrys-mac-mini.pcapng" }));
  expect(screen.getByRole("status")).toBe(notice);
  expect(notice).toHaveTextContent(
    /^Expanding henrys-mac-mini\.pcapng would show 802 nodes, over the 600-node limit\. Collapse another branch or hide a level first\.$/,
  );
  expect(screen.getByRole("button", { name: "Expand henrys-mac-mini.pcapng" })).toHaveAttribute("aria-expanded", "false");
  expect(screen.getByText("Showing 402 nodes and 400 process links")).toBeInTheDocument();
  expect(JSON.parse(sessionStorage.getItem(storageKey)).expanded["pid>process>ip>port"]).toEqual([JSON.stringify(["mac"])]);
  // Collapsing makes room again and clears the notice.
  await user.click(screen.getByRole("button", { name: "Collapse macbook.pcapng" }));
  expect(notice).toBeEmptyDOMElement();
  await user.click(screen.getByRole("button", { name: "Expand henrys-mac-mini.pcapng" }));
  expect(screen.getByText("Showing 402 nodes and 400 process links")).toBeInTheDocument();
});

it("trims a saved expansion that is over the cap", () => {
  const rows = pidRows(100);
  const tree = buildHierarchy(machines, linksOf(rows), LEVELS);
  const everything = [...tree.nodes.values()].filter((node) => node.children.length).map((node) => node.id);
  savePerspective({ expanded: { "process>ip>port>pid": everything } });
  render(<ProcessGraphMap machines={machines} links={linksOf(rows)} selection={null} onSelect={vi.fn()} />);
  // All 802 nodes were saved open; the busiest branches are kept, shallowest first, up to the cap.
  expect(screen.getByText(/^Showing 600 nodes and \d+ process links$/)).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent(
    /^Stopped expanding at the 600-node limit\. Collapse a branch or hide a level to see more\.$/,
  );
});

it("keeps a press that moves less than the drag threshold from pinning the node", async () => {
  // jsdom reports a zero-size map, which would auto-pan any drag; give the map a browser-like box.
  const box = { x: 0, y: 0, left: 0, top: 0, right: 800, bottom: 600, width: 800, height: 600 };
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue({ ...box, toJSON: () => box });
  renderMap();
  const node = within(map()).getByText("ssh").closest(".react-flow__node");
  const before = node.style.transform;
  const view = globalThis.jsdom.window;
  // Up to 3 px of movement is still a click: the node does not move.
  fireEvent.mouseDown(node, { button: 0, clientX: 100, clientY: 100, view });
  for (const x of [101, 102, 103]) fireEvent.mouseMove(document, { clientX: x, clientY: 100, view });
  expect(node.style.transform).toBe(before);
  fireEvent.mouseUp(document, { clientX: 103, clientY: 100, view });
  // A drag that ends within the threshold of where the node started does not pin it either. React Flow
  // starts the drag at the first move past the threshold, so the node follows the pointer from there.
  fireEvent.mouseDown(node, { button: 0, clientX: 100, clientY: 100, view });
  fireEvent.mouseMove(document, { clientX: 160, clientY: 140, view });
  fireEvent.mouseMove(document, { clientX: 200, clientY: 140, view });
  expect(node.style.transform).not.toBe(before);
  fireEvent.mouseMove(document, { clientX: 161, clientY: 140, view });
  fireEvent.mouseUp(document, { clientX: 161, clientY: 140, view });
  await new Promise((resolve) => setTimeout(resolve, 50));
  expect(sessionStorage.getItem(storageKey)).toBeNull();
});

it("shows the full value of long labels", () => {
  const long = "p".repeat(300);
  render(
    <ProcessGraphMap
      machines={machines}
      links={linksOf([sshRow(long), pythonRow])}
      selection={null}
      onSelect={vi.fn()}
    />,
  );
  const labelled = screen.getByTitle(long);
  const text = within(labelled).getByText((content) => content.startsWith("ppp"));
  expect(text.textContent).toHaveLength(28);
  expect(text.textContent.endsWith("…")).toBe(true);
  expect(screen.getByRole("button", { name: `Expand ${long}` })).toBeInTheDocument();
});

// Phone width: the app's 560 px breakpoint, with the map canvas as wide as on a 390 px phone.
const PHONE_QUERY = "(max-width: 560px)";
const PHONE_CANVAS = 290;
function phoneWidth(canvasWidth = PHONE_CANVAS) {
  vi.spyOn(window, "matchMedia").mockImplementation((query) => ({
    matches: query === PHONE_QUERY,
    media: query,
    onchange: null,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
    dispatchEvent: () => false,
  }));
  // React Flow measures its pane (.react-flow__renderer); every other element keeps the jsdom sizes from setup.js.
  const offsetWidth = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetWidth").get;
  vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockImplementation(function () {
    return this.classList.contains("react-flow__renderer") ? canvasWidth : offsetWidth.call(this);
  });
  // The canvas's inner height is its inline height, as in a browser (content-box, set by the map or the resize handle).
  const clientHeight = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "clientHeight").get;
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockImplementation(function () {
    return this.classList.contains("process-graph-canvas") ? parseFloat(this.style.height) || 0 : clientHeight.call(this);
  });
}
const NUMBER = "(-?[\\d.]+(?:e-?\\d+)?)";
const viewportOf = () => {
  const transform = map().querySelector(".react-flow__viewport").style.transform;
  const match = new RegExp(`translate\\(${NUMBER}px,\\s*${NUMBER}px\\)\\s*scale\\(${NUMBER}\\)`).exec(transform);
  return { transform, x: Number(match?.[1]), y: Number(match?.[2]), zoom: Number(match?.[3]) };
};
const nodeAt = (node) => {
  const match = new RegExp(`translate\\(${NUMBER}px,\\s*${NUMBER}px\\)`).exec(node.style.transform);
  return { x: Number(match?.[1]), y: Number(match?.[2]) };
};
// Node names are 13 px and socket-pair counts 10.5 px; on a phone both must render at 11 px or more.
const readable = (zoom) => 13 * zoom >= 11 && 10.5 * zoom >= 11;
/** True when the node's whole 184 × 40 box is inside the phone canvas. */
const shown = (node) => {
  const view = viewportOf();
  const at = nodeAt(node);
  const left = view.x + at.x * view.zoom;
  const top = view.y + at.y * view.zoom;
  return left >= 0 && top >= 0 && left + 184 * view.zoom <= PHONE_CANVAS && top + 40 * view.zoom <= map().clientHeight;
};

it("responds to phone width changes with legacy media query listeners", () => {
  const media = { matches: false, addListener: vi.fn(), removeListener: vi.fn() };
  const original = window.matchMedia.bind(window);
  vi.spyOn(window, "matchMedia").mockImplementation((query) => query === PHONE_QUERY ? media : original(query));
  const { unmount } = renderMap();
  expect(map()).not.toHaveClass("is-compact");
  expect(media.addListener).toHaveBeenCalledTimes(1);
  const [onChange] = media.addListener.mock.calls[0];
  act(() => {
    media.matches = true;
    onChange();
  });
  expect(map()).toHaveClass("is-compact");
  unmount();
  expect(media.removeListener).toHaveBeenCalledWith(onChange);
});

it("fits a readable map on a phone-width canvas and refits to the same view", async () => {
  phoneWidth();
  const { user } = renderMap();
  const canvas = map();
  await waitFor(() => expect(readable(viewportOf().zoom)).toBe(true));
  const view = viewportOf();

  // The first machine starts at the left edge, whole, so the analyst pans from there.
  const first = nodeAt(within(canvas).getByRole("group", { name: "Machine macbook.pcapng" }));
  const left = view.x + first.x * view.zoom;
  expect(left).toBeGreaterThanOrEqual(0);
  expect(left + 184 * view.zoom).toBeLessThanOrEqual(290);

  // The canvas is as tall as the graph plus padding, with the graph in the middle: no empty bands.
  const ys = [...canvas.querySelectorAll(".react-flow__node")].map((node) => nodeAt(node).y);
  const top = view.y + Math.min(...ys) * view.zoom;
  const bottom = view.y + (Math.max(...ys) + 40) * view.zoom;
  const height = parseFloat(canvas.style.height);
  expect(height).toBeLessThan(560);
  // Above and below the graph: a 36 px band for the attribution or the zoom controls, then the padding.
  expect(top).toBeGreaterThanOrEqual(36);
  expect(top).toBeLessThanOrEqual(36 + 24);
  expect(Math.abs(top - (height - bottom))).toBeLessThan(1);
  // Its controls move to the right, away from the first machine.
  expect(canvas.querySelector(".react-flow__controls")).toHaveClass("bottom", "right");

  // Zooming in and then either Fit view button brings back the same readable view.
  const zoomIn = within(canvas).getByRole("button", { name: "Zoom In" });
  await user.click(zoomIn);
  expect(viewportOf().transform).not.toBe(view.transform);
  await user.click(screen.getByRole("button", { name: "Fit view", exact: true }));
  await waitFor(() => expect(viewportOf().transform).toBe(view.transform));
  await user.click(zoomIn);
  expect(viewportOf().transform).not.toBe(view.transform);
  await user.click(within(canvas).getByRole("button", { name: "Fit View", exact: true }));
  await waitFor(() => expect(viewportOf().transform).toBe(view.transform));

  // Expand all refits at the same readable size.
  await user.click(screen.getByRole("button", { name: "Expand all" }));
  expect(screen.getByText(/^Showing (\d+) nodes/).textContent).not.toBe("Showing 8 nodes and 3 process links");
  await waitFor(() => expect(viewportOf().zoom).toBe(view.zoom));
});

it("keeps the desktop canvas and React Flow's own fit above phone width", () => {
  renderMap();
  const canvas = map();
  expect(canvas.style.height).toBe("");
  expect(canvas.querySelector(".react-flow__controls")).toHaveClass("bottom", "left");
  expect(canvas.querySelector(".react-flow__controls-fitview")).toHaveAccessibleName("Fit View");
});

it("opens and fits a phone-width map on its first machine when a saved node lies far from it", async () => {
  // The review's case: a valid saved position up and to the left of every machine.
  savePerspective({ positions: { "process>ip>port>pid": { [sshId]: { x: -360, y: -820 } } } });
  phoneWidth();
  const { user } = renderMap();
  const canvas = map();
  const machine = within(canvas).getByRole("group", { name: "Machine macbook.pcapng" });
  await waitFor(() => expect(shown(machine)).toBe(true));
  expect(readable(viewportOf().zoom)).toBe(true);
  const zoomIn = within(canvas).getByRole("button", { name: "Zoom In" });
  for (const fit of [
    screen.getByRole("button", { name: "Fit view", exact: true }),
    within(canvas).getByRole("button", { name: "Fit View", exact: true }),
  ]) {
    await user.click(zoomIn);
    await user.click(zoomIn);
    await waitFor(() => expect(shown(machine)).toBe(false));
    await user.click(fit);
    await waitFor(() => expect(shown(machine)).toBe(true));
  }
});

it("keeps a phone-width machine in view when its own button collapses it", async () => {
  // The review's case: 40 processes per machine, then each machine collapsed with its own button.
  phoneWidth();
  const { user } = renderMap({ links: linksOf(pidRows(40)) });
  const canvas = map();
  await waitFor(() => expect(canvas.style.height).toBe("560px"));
  const first = within(canvas).getByRole("group", { name: "Machine macbook.pcapng" });
  const second = within(canvas).getByRole("group", { name: "Machine henrys-mac-mini.pcapng" });
  await waitFor(() => expect(shown(first)).toBe(true));
  await user.click(within(first).getByRole("button", { name: "Collapse macbook.pcapng" }));
  await waitFor(() => expect(shown(first)).toBe(true));
  await user.click(within(second).getByRole("button", { name: "Collapse henrys-mac-mini.pcapng" }));
  await waitFor(() => expect(canvas.style.height).toBe("160px"));
  await waitFor(() => expect(shown(second)).toBe(true));
  // Opening it again keeps it in view as the canvas grows back.
  await user.click(within(second).getByRole("button", { name: "Expand henrys-mac-mini.pcapng" }));
  await waitFor(() => expect(canvas.style.height).toBe("560px"));
  await waitFor(() => expect(shown(second)).toBe(true));
});

it("fits a manually resized phone-width canvas to its measured height", async () => {
  phoneWidth();
  const { user } = renderMap({ links: linksOf(pidRows(40)) });
  const canvas = map();
  await waitFor(() => expect(canvas.style.height).toBe("560px"));
  const first = within(canvas).getByRole("group", { name: "Machine macbook.pcapng" });
  await waitFor(() => expect(shown(first)).toBe(true));
  // The review's case: the resize handle sets the canvas to 162 px, then the analyst presses Fit view.
  canvas.style.height = "162px";
  expect(shown(first)).toBe(false);
  await user.click(screen.getByRole("button", { name: "Fit view", exact: true }));
  await waitFor(() => expect(shown(first)).toBe(true));
  expect(canvas.style.height).toBe("162px");
});

it("leaves the desktop viewport alone when a machine collapses", async () => {
  const { user } = renderMap({ links: linksOf(pidRows(40)) });
  const canvas = map();
  const before = await waitFor(() => {
    const view = viewportOf();
    expect(view.zoom).toBeGreaterThan(0);
    return view.transform;
  });
  await user.click(within(canvas).getByRole("button", { name: "Collapse macbook.pcapng" }));
  expect(screen.getByText(/^Showing \d+ nodes/).textContent).toMatch(/^Showing 42 nodes/);
  expect(viewportOf().transform).toBe(before);
});

it("marks a selection inside a collapsed branch on its nearest shown ancestor", async () => {
  const pid = JSON.stringify(["mac", ["process", "ssh"], ["ip", "100.76.22.44"], ["port", "TCP/64066"], ["pid", "501"]]);
  const { user } = renderMap({ selection: { kind: "node", id: pid } });
  const canvas = within(map());
  // The machines and processes show; the PID sits inside ssh's collapsed branch, so ssh is marked.
  const holder = canvas.getByRole("group", { name: "Process ssh on macbook.pcapng, contains the map selection" });
  expect(holder.querySelector(".map-node")).toHaveClass("holds-selection");
  expect(within(holder).getByTitle("ssh · contains the map selection")).toBeInTheDocument();
  expect(map().querySelectorAll(".holds-selection")).toHaveLength(1);
  // Opening ssh moves the marker down to the IP that now holds the PID.
  await user.click(canvas.getByRole("button", { name: "Expand ssh" }));
  expect(canvas.getByRole("group", { name: "Process ssh on macbook.pcapng" }).querySelector(".map-node")).not.toHaveClass(
    "holds-selection",
  );
  expect(canvas.getByRole("group", { name: "IP 100.76.22.44 on macbook.pcapng, contains the map selection" })).toBeInTheDocument();
  expect(map().querySelectorAll(".holds-selection")).toHaveLength(1);
  // Collapsing the machine moves it up to the machine.
  await user.click(canvas.getByRole("button", { name: "Collapse macbook.pcapng" }));
  expect(canvas.getByRole("group", { name: "Machine macbook.pcapng, contains the map selection" })).toBeInTheDocument();
});

it("marks nothing extra when the selected node is shown", () => {
  renderMap({ selection: { kind: "node", id: sshId } });
  expect(within(map()).getByText("ssh").closest("button")).toHaveAttribute("aria-pressed", "true");
  expect(map().querySelectorAll(".holds-selection")).toHaveLength(0);
});

/** The map with its selection held in state, as Process connections holds it. */
function ControlledMap({ onSelect, ...props }) {
  const [selection, setSelection] = useState(null);
  return (
    <ProcessGraphMap
      machines={machines}
      selection={selection}
      onSelect={(next) => {
        onSelect(next);
        setSelection(next);
      }}
      {...props}
    />
  );
}

it("narrows a split link selection to the clicked link, and clears it on a second click", async () => {
  // Two socket pairs between the same two processes, from two local ports on the first machine.
  const second = row(
    "TCP",
    [
      { ip: "100.118.168.99", port: 22 },
      { ip: "100.76.22.44", port: 64067 },
    ],
    1,
    [example(owner(501, "ssh"), owner(77, "sshd-session"), 3)],
  );
  const twoPairs = linksOf([sshRow(), second]);
  // Hide the IP level so opening ssh shows its ports directly.
  savePerspective({ hidden: ["ip"] });
  const onSelect = vi.fn();
  const user = userEvent.setup();
  render(<ControlledMap links={twoPairs} onSelect={onSelect} />);
  await user.click(await screen.findByRole("button", { name: "ssh ↔ sshd-session, 2 socket pairs" }));
  const both = { kind: "edge", linkIds: twoPairs.map((link) => link.id) };
  expect(onSelect).toHaveBeenLastCalledWith(both);
  // Opening ssh splits the selected link in two; both halves stay selected.
  await user.click(screen.getByRole("button", { name: "Expand ssh" }));
  const first = screen.getByRole("button", { name: "TCP 64066 ↔ sshd-session, 1 socket pair" });
  const other = screen.getByRole("button", { name: "TCP 64067 ↔ sshd-session, 1 socket pair" });
  expect(first).toHaveAttribute("aria-pressed", "true");
  expect(other).toHaveAttribute("aria-pressed", "true");
  // Clicking one half narrows the selection to it.
  await user.click(first);
  expect(onSelect).toHaveBeenLastCalledWith({ kind: "edge", linkIds: [twoPairs[0].id] });
  expect(screen.getByRole("button", { name: "TCP 64066 ↔ sshd-session, 1 socket pair" })).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByRole("button", { name: "TCP 64067 ↔ sshd-session, 1 socket pair" })).toHaveAttribute("aria-pressed", "false");
  // A second click on the same link clears the selection.
  await user.click(screen.getByRole("button", { name: "TCP 64066 ↔ sshd-session, 1 socket pair" }));
  expect(onSelect).toHaveBeenLastCalledWith(null);
  expect(screen.getByRole("button", { name: "TCP 64066 ↔ sshd-session, 1 socket pair" })).toHaveAttribute("aria-pressed", "false");
});

it("works a level notice out again when the hierarchy changes", async () => {
  savePerspective({ order: ["pid", "process", "ip", "port"], expanded: { "pid>process>ip>port": [] } });
  const user = userEvent.setup();
  const view = render(<ProcessGraphMap machines={machines} links={linksOf(pidRows(400))} selection={null} onSelect={vi.fn()} />);
  const notice = screen.getByRole("status");
  expect(notice).toBeEmptyDOMElement();
  await user.click(screen.getByRole("button", { name: "Expand all" }));
  expect(notice).toHaveTextContent("Opening every machine at the PID level would show 802 nodes");
  // New data: fewer PIDs. The notice states the new count instead of the old one.
  view.rerender(<ProcessGraphMap machines={machines} links={linksOf(pidRows(350))} selection={null} onSelect={vi.fn()} />);
  expect(notice).toHaveTextContent(
    /^Opening every machine at the PID level would show 702 nodes, over the 600-node limit\. Move or hide that level, or expand one machine\.$/,
  );
  // New data that fits: the notice clears.
  view.rerender(<ProcessGraphMap machines={machines} links={linksOf(pidRows(200))} selection={null} onSelect={vi.fn()} />);
  expect(notice).toBeEmptyDOMElement();
});

it("works a refused expand notice out again when the hierarchy changes", async () => {
  savePerspective({ order: ["pid", "process", "ip", "port"], expanded: { "pid>process>ip>port": [JSON.stringify(["mac"])] } });
  const user = userEvent.setup();
  const props = { machines, selection: null, onSelect: vi.fn() };
  const view = render(<ProcessGraphMap {...props} links={linksOf(pidRows(400))} />);
  const notice = screen.getByRole("status");
  await user.click(screen.getByRole("button", { name: "Expand henrys-mac-mini.pcapng" }));
  expect(notice).toHaveTextContent("Expanding henrys-mac-mini.pcapng would show 802 nodes");
  view.rerender(<ProcessGraphMap {...props} links={linksOf(pidRows(350))} />);
  expect(notice).toHaveTextContent(
    /^Expanding henrys-mac-mini\.pcapng would show 702 nodes, over the 600-node limit\. Collapse another branch or hide a level first\.$/,
  );
  // Now it would fit: the notice clears, and the machine stays as the analyst left it.
  view.rerender(<ProcessGraphMap {...props} links={linksOf(pidRows(250))} />);
  expect(notice).toBeEmptyDOMElement();
  expect(screen.getByRole("button", { name: "Expand henrys-mac-mini.pcapng" })).toHaveAttribute("aria-expanded", "false");
});

it("opens one level when restoring remembered sub-branches would pass the cap, and says so", async () => {
  // One process on the first machine, with a socket on each of `count` local IPs.
  const fanOut = (count) =>
    linksOf(
      Array.from({ length: count }, (_, i) =>
        row(
          "TCP",
          [
            { ip: "100.118.168.99", port: 443 },
            { ip: `10.0.${Math.floor(i / 250)}.${i % 250}`, port: 50000 },
          ],
          1,
          [example(owner(1000, "client"), owner(2000, "server"), i + 1)],
        ),
      ),
    );
  const mac = JSON.stringify(["mac"]);
  const client = JSON.stringify(["mac", ["process", "client"]]);
  // The process was open before the machine collapsed: restoring it would show 2 + 1 + 600 nodes.
  savePerspective({ expanded: { "process>ip>port>pid": [client] } });
  const user = userEvent.setup();
  const props = { machines, selection: null, onSelect: vi.fn() };
  const view = render(<ProcessGraphMap {...props} links={fanOut(600)} />);
  const notice = screen.getByRole("status");
  expect(screen.getByText("Showing 2 nodes and 1 process link")).toBeInTheDocument();
  // The machine's own level fits, so it opens alone.
  await user.click(screen.getByRole("button", { name: "Expand macbook.pcapng" }));
  expect(screen.getByText("Showing 3 nodes and 1 process link")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Expand client" })).toHaveAttribute("aria-expanded", "false");
  expect(notice).toHaveTextContent(
    /^Opened macbook\.pcapng one level only\. 1 sub-branch that was open before it collapsed stayed closed: reopening it too would show 603 nodes, over the 600-node limit\.$/,
  );
  // The remembered sub-branch is forgotten: collapsing and reopening the machine needs no notice.
  expect(JSON.parse(sessionStorage.getItem(storageKey)).expanded["process>ip>port>pid"]).toEqual([mac]);
  await user.click(screen.getByRole("button", { name: "Collapse macbook.pcapng" }));
  expect(notice).toBeEmptyDOMElement();
  await user.click(screen.getByRole("button", { name: "Expand macbook.pcapng" }));
  expect(notice).toBeEmptyDOMElement();
  // Opening the process itself is refused with its honest count.
  await user.click(screen.getByRole("button", { name: "Expand client" }));
  expect(notice).toHaveTextContent(/^Expanding client would show 603 nodes, over the 600-node limit\./);
  // A notice that reported an action clears when new data arrives rather than going stale.
  await user.click(screen.getByRole("button", { name: "Collapse macbook.pcapng" }));
  savePerspective({ expanded: { "process>ip>port>pid": [client] } });
  view.unmount();
  const again = render(<ProcessGraphMap {...props} links={fanOut(600)} />);
  await user.click(screen.getByRole("button", { name: "Expand macbook.pcapng" }));
  expect(screen.getByRole("status")).toHaveTextContent(/^Opened macbook\.pcapng one level only\./);
  again.rerender(<ProcessGraphMap {...props} links={fanOut(599)} />);
  expect(screen.getByRole("status")).toBeEmptyDOMElement();
});

it("offers a jump to every machine at phone width, with the controls in a band below the nodes", async () => {
  phoneWidth();
  const { user } = renderMap({ links: linksOf(pidRows(40)) });
  const canvas = map();
  await waitFor(() => expect(canvas.style.height).toBe("560px"));
  const first = within(canvas).getByRole("group", { name: "Machine macbook.pcapng" });
  const second = within(canvas).getByRole("group", { name: "Machine henrys-mac-mini.pcapng" });
  await waitFor(() => expect(shown(first)).toBe(true));
  expect(shown(second)).toBe(false);
  // The zoom controls run along the bottom band, clear of the nodes.
  expect(canvas.querySelector(".react-flow__controls")).toHaveClass("horizontal", "bottom", "right");
  const jump = screen.getByRole("group", { name: "Jump to machine" });
  expect(within(jump).getAllByRole("button").map((button) => button.textContent)).toEqual([
    "macbook.pcapng",
    "henrys-mac-mini.pcapng",
  ]);
  /** The node's box sits between the 36 px bands. */
  const clearOfBands = (node) => {
    const view = viewportOf();
    const top = view.y + nodeAt(node).y * view.zoom;
    return top >= 36 && top + 40 * view.zoom <= canvas.clientHeight - 36;
  };
  await user.click(within(jump).getByRole("button", { name: "henrys-mac-mini.pcapng" }));
  await waitFor(() => expect(shown(second)).toBe(true));
  expect(clearOfBands(second)).toBe(true);
  // The second tree grows left, so its root ends at the right padding with its processes to its left.
  const view = viewportOf();
  expect(view.x + (nodeAt(second).x + 184) * view.zoom).toBeCloseTo(290 - 20);
  await user.click(within(jump).getByRole("button", { name: "macbook.pcapng" }));
  await waitFor(() => expect(shown(first)).toBe(true));
  expect(clearOfBands(first)).toBe(true);
  expect(shown(second)).toBe(false);
});

it("keeps the jump buttons to phone width", () => {
  renderMap();
  expect(screen.queryByRole("group", { name: "Jump to machine" })).toBeNull();
  expect(map().querySelector(".react-flow__controls")).toHaveClass("vertical", "bottom", "left");
});
