// @ts-check
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowCounterClockwise, ArrowsInSimple, ArrowsOutSimple, CornersOut } from "@phosphor-icons/react";
import {
  Background,
  ControlButton,
  Controls,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  applyNodeChanges,
  useKeyPress,
  useReactFlow,
  useStore,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMediaQuery } from "../../../lib/useMediaQuery.js";
import { LevelOrderControl } from "./LevelOrderControl.jsx";
import { MapNode, socketPairs } from "./MapNode.jsx";
import { NODE_HEIGHT, NODE_WIDTH, layoutGraph, mergePositions } from "./layout.js";
import {
  LEVEL_LABELS,
  MACHINE_COLORS,
  MAX_VISIBLE_NODES,
  buildHierarchy,
  defaultExpanded,
  expandAllWithinCap,
  expandNode,
  fitExpanded,
  overCapLevel,
  selectedLinks,
  visibleAncestor,
  visibleGraph,
} from "./model.js";
import {
  clearPerspective,
  defaultPerspective,
  loadPerspective,
  orderKey,
  perspectiveKey,
  savePerspective,
  touchView,
} from "./perspective.js";
import { COMPACT_QUERY, compactHeight, compactViewport, follow, machineViewport, nodeBounds } from "./viewport.js";
import "./processGraph.css";

/** @typedef {import("./model.js").Machine} Machine */
/** @typedef {import("./model.js").GraphLink} GraphLink */
/** @typedef {import("./model.js").Hierarchy} Hierarchy */
/** @typedef {import("./model.js").Selection} Selection */
/** @typedef {import("./perspective.js").Perspective} Perspective */
/** @typedef {ReturnType<typeof visibleGraph>} VisibleGraph */
/** @typedef {{ key: string, perspective: Perspective, persist: boolean }} SavedView */
/**
 * A notice from an action, with the hierarchy it was written for: a notice about a level count or a refused
 * expand is worked out again when the hierarchy changes (new data or an attached socket log).
 * @typedef {{ kind: "cap" | "level" | "refused" | "one-level", id?: string, text: string, hierarchy: Hierarchy }} Notice
 */
/**
 * A node expanded or collapsed at phone width: its flow position, the viewport and the canvas height before.
 * @typedef {{ id: string, before: { x: number, y: number }, viewport: import("@xyflow/react").Viewport, height: number }} Toggled
 */

const NODE_TYPES = { mapNode: MapNode };
// includeHiddenNodes makes the fit use each node's declared size, so a fit that runs while new nodes
// are still being measured covers all of them (no node is ever hidden here).
const FIT = { padding: 0.15, includeHiddenNodes: true };
// Conservatively allow 15% of the column height at each end. For 600 rows at a 52px gap
// in a 560px canvas, the fit bound is 560 / (600 * 52 * 1.30) ≈ 0.0138.
const MIN_ZOOM = 0.01;
const TREE_STROKE = "#b8c4cf";
const LINK_STROKE = "#5f8fa6";
const LINK_SELECTED = "#176696";
const CAP_NOTICE = `Stopped expanding at the ${MAX_VISIBLE_NODES}-node limit. Collapse a branch or hide a level to see more.`;
// A press may move this many pixels and still select; past it, the node drags and keeps its new place.
const DRAG_THRESHOLD = 4;
const OPPOSITE = {
  [Position.Left]: Position.Right,
  [Position.Right]: Position.Left,
  [Position.Top]: Position.Bottom,
  [Position.Bottom]: Position.Top,
};
// The map sits inside a long scrolling page, so a plain wheel scrolls the page. Zoom needs Ctrl/⌘ + wheel,
// a trackpad pinch (a Ctrl wheel), or the zoom buttons.
const ZOOM_KEYS = ["Meta", "Control"];
const ZOOM_HINT = "Drag to pan · ⌘/Ctrl + scroll or pinch to zoom";
// React Flow describes every node wrapper (aria-describedby) even when nodes are not focusable. Its default text
// offers selection, arrow-key moves and deletion, none of which this map supports, so both variants say what does.
const NODE_DESCRIPTION = "Use the buttons inside to select this item or, where offered, expand or collapse its next level.";
const ARIA_LABELS = {
  "node.a11yDescription.default": NODE_DESCRIPTION,
  "node.a11yDescription.keyboardDisabled": NODE_DESCRIPTION,
  "edge.a11yDescription.default": "Press Enter or Space to show only the socket pairs behind this link.",
  "minimap.ariaLabel": "Process map overview",
};
const NO_STORAGE = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
// React Flow's name for its own fit button, which the phone layout replaces.
const FIT_VIEW_LABEL = "Fit View";

/**
 * React Flow puts node ids into CSS attribute selectors without escaping, and model ids are JSON with quotes.
 * Percent-encoding keeps them selector-safe and reversible.
 * @param {string} id
 */
const flowId = (id) => encodeURIComponent(id);
/** @param {string} id */
const modelId = (id) => decodeURIComponent(id);

/** Tab-scoped storage, or a no-op store when the browser refuses access. */
function browserStorage() {
  try {
    return window.sessionStorage ?? NO_STORAGE;
  } catch {
    return NO_STORAGE;
  }
}

/** @param {string} key @returns {SavedView} */
function savedView(key) {
  return { key, perspective: loadPerspective(browserStorage(), key), persist: false };
}

/**
 * Put the latest order key first so the saved view keeps the most recently used orders.
 * @template T
 * @param {Record<string, T>} record
 * @param {string} key
 * @param {T} value
 * @returns {Record<string, T>}
 */
function touch(record, key, value) {
  /** @type {Record<string, T>} */
  const out = { [key]: value };
  for (const [name, item] of Object.entries(record)) if (name !== key) out[name] = item;
  return out;
}

/** @param {number} n */
const count = (n) => n.toLocaleString("en-US");

/** @param {import("./model.js").OverCapLevel} over */
function levelNotice(over) {
  const advice = over.oneFits ? "Move or hide that level, or expand one machine." : "Move or hide that level.";
  const name = LEVEL_LABELS[over.level] ?? over.level;
  return `Opening every machine at the ${name} level would show ${count(over.totalNodes)} nodes, over the ${MAX_VISIBLE_NODES}-node limit. ${advice}`;
}

/** @param {string} label @param {number} total */
function refusedNotice(label, total) {
  return `Expanding ${label} would show ${count(total)} nodes, over the ${MAX_VISIBLE_NODES}-node limit. Collapse another branch or hide a level first.`;
}

/**
 * @param {string} label @param {number} dropped sub-branches left closed @param {number} full the whole restore's count
 */
function oneLevelNotice(label, dropped, full) {
  const branches = dropped === 1 ? "1 sub-branch that was" : `${count(dropped)} sub-branches that were`;
  const them = dropped === 1 ? "it" : "them";
  return `Opened ${label} one level only. ${branches} open before it collapsed stayed closed: reopening ${them} too would show ${count(full)} nodes, over the ${MAX_VISIBLE_NODES}-node limit.`;
}

/**
 * The notice to show for the current hierarchy. A notice written for another hierarchy is worked out again when it
 * states a fact about it (a level that is over the cap, an expand that is refused) and cleared when it reported an
 * action that has since been overtaken.
 * @param {Notice | null} notice
 * @param {Hierarchy} hierarchy
 * @param {Set<string>} expanded
 * @returns {string | null}
 */
function currentNotice(notice, hierarchy, expanded) {
  if (!notice) return null;
  if (notice.hierarchy === hierarchy) return notice.text;
  if (notice.kind === "level") {
    const over = overCapLevel(hierarchy);
    return over ? levelNotice(over) : null;
  }
  if (notice.kind === "refused" && notice.id) {
    const node = hierarchy.nodes.get(notice.id);
    if (!node?.children.length || expanded.has(notice.id)) return null;
    const result = expandNode(hierarchy, expanded, notice.id);
    return result.outcome === "refused" ? refusedNotice(node.label, result.total) : null;
  }
  return null;
}

/** @param {Machine[]} a @param {Machine[]} b */
function sameMachines(a, b) {
  return a.length === b.length && a.every((machine, i) => machine.id === b[i].id && machine.name === b[i].name);
}

/** @param {GraphLink[]} a @param {GraphLink[]} b */
function sameLinks(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i],
      y = b[i];
    if (x.id !== y.id || x.rowKey !== y.rowKey || x.transport !== y.transport || x.log !== y.log) return false;
    for (let side = 0; side < 2; side++) {
      const p = x.ends[side],
        q = y.ends[side];
      if (
        p.machine !== q.machine ||
        p.process !== q.process ||
        p.pid !== q.pid ||
        p.ip !== q.ip ||
        p.port !== q.port ||
        p.basis !== q.basis
      )
        return false;
    }
  }
  return true;
}

/**
 * Keep the previous reference while the value is structurally unchanged, so a parent that rebuilds
 * its arrays on every render does not rebuild the hierarchy and layout.
 * @template T
 * @param {T} value
 * @param {(a: T, b: T) => boolean} same
 * @returns {T}
 */
function useStructural(value, same) {
  const [kept, setKept] = useState(value);
  if (kept !== value && !same(kept, value)) {
    setKept(value);
    return value;
  }
  return kept;
}

/**
 * Hidden handles face the middle: machine 0 right, machine 1 left, radial layouts toward the centre.
 * @param {number} machineIndex
 * @param {{ x: number, y: number }} position
 * @param {number} machineCount
 */
function handleSides(machineIndex, position, machineCount) {
  let center;
  if (machineCount <= 2) center = machineIndex === 1 ? Position.Left : Position.Right;
  else {
    const dx = -(position.x + NODE_WIDTH / 2);
    const dy = -(position.y + NODE_HEIGHT / 2);
    if (Math.abs(dx) >= Math.abs(dy)) center = dx > 0 ? Position.Right : Position.Left;
    else center = dy > 0 ? Position.Bottom : Position.Top;
  }
  return { center, outer: OPPOSITE[center] };
}

/**
 * Interactive drill-down map of process connections between machines.
 * @param {{
 *   machines: Machine[],
 *   links: GraphLink[],
 *   selection: Selection | null,
 *   onSelect: (selection: Selection | null) => void,
 *   onHierarchy?: (hierarchy: Hierarchy, graph: VisibleGraph) => void,
 * }} props
 */
export function ProcessGraphMap(props) {
  return (
    <ReactFlowProvider>
      <GraphMap {...props} />
    </ReactFlowProvider>
  );
}

/** @param {Parameters<typeof ProcessGraphMap>[0]} props */
function GraphMap({ machines, links, selection, onSelect, onHierarchy }) {
  const stableMachines = useStructural(machines, sameMachines);
  const stableLinks = useStructural(links, sameLinks);
  const storageKey = useMemo(() => perspectiveKey(stableMachines.map((machine) => machine.id)), [stableMachines]);
  const [view, setView] = useState(() => savedView(storageKey));
  let current = view;
  if (view.key !== storageKey) {
    current = savedView(storageKey);
    setView(current);
  }
  const { perspective } = current;
  // The latest cap notice from an action; the starting expansion has its own (startNotice below).
  const [notice, setNotice] = useState(/** @type {Notice | null} */ (null));
  const [fitRequest, setFitRequest] = useState(0);
  const { fitView, getViewport, getZoom, setViewport } = useReactFlow();
  const compact = useMediaQuery(COMPACT_QUERY);
  const flowWidth = useStore((state) => state.width);
  const flowHeight = useStore((state) => state.height);
  const panZoomReady = useStore((state) => Boolean(state.panZoom));
  // React Flow ignores every non-Ctrl wheel while preventScrolling is false, ⌘ + wheel included, so the
  // map only claims the wheel while a zoom key is held.
  const zoomKeyHeld = useKeyPress(ZOOM_KEYS);

  // Derived graph: hierarchy per level order, visible nodes per expansion, layout per visible graph.
  const { order, hidden } = perspective;
  const levels = useMemo(() => order.filter((level) => !hidden.includes(level)), [order, hidden]);
  const okey = orderKey(order, hidden);
  const hierarchy = useMemo(
    () => buildHierarchy(stableMachines, stableLinks, levels),
    [stableMachines, stableLinks, levels],
  );
  const savedExpanded = perspective.expanded[okey];
  // Both the default and a saved expansion stay within the node cap; a trimmed start says why.
  const start = useMemo(
    () =>
      savedExpanded
        ? fitExpanded(hierarchy, new Set(savedExpanded))
        : { expanded: defaultExpanded(hierarchy), trimmed: Boolean(overCapLevel(hierarchy)) },
    [savedExpanded, hierarchy],
  );
  const expanded = start.expanded;
  const startNotice = useMemo(() => {
    if (!start.trimmed) return null;
    const over = overCapLevel(hierarchy);
    return over && !hierarchy.roots.some((id) => expanded.has(id)) ? levelNotice(over) : CAP_NOTICE;
  }, [start, hierarchy, expanded]);
  const noticeText = useMemo(() => currentNotice(notice, hierarchy, expanded), [notice, hierarchy, expanded]);
  const graph = useMemo(() => visibleGraph(hierarchy, stableLinks, expanded), [hierarchy, stableLinks, expanded]);
  const layout = useMemo(() => layoutGraph(graph, stableMachines.length), [graph, stableMachines.length]);
  const savedPositions = perspective.positions[okey];
  const positions = useMemo(() => mergePositions(layout, savedPositions ?? {}), [layout, savedPositions]);
  // At phone width the canvas takes the graph's height at a readable zoom, and fitting anchors on the first machine.
  const bounds = useMemo(() => nodeBounds(positions.values()), [positions]);
  const canvasHeight = compact ? compactHeight(bounds) : null;
  const anchor = positions.get(hierarchy.roots[0]);

  // Handlers read the latest render through a ref so node data (and React Flow's node state) stays stable.
  const now = { selection, onSelect, onHierarchy, okey, expanded, hierarchy, graph, positions };
  const phone = { compact, bounds, anchor, canvasHeight, flowWidth };
  const latest = useRef({ ...now, ...phone });
  useLayoutEffect(() => {
    latest.current = { ...now, ...phone };
  });
  const canvasRef = useRef(/** @type {HTMLElement | null} */ (null));
  // The phone canvas as drawn: React Flow's measured width, and the inner height now. A manual resize changes that
  // height, and right after the map sets a new one it is ahead of React Flow's measurement.
  const canvasSize = useCallback(() => {
    const { flowWidth: width, canvasHeight: proposed } = latest.current;
    return { width, height: canvasRef.current?.clientHeight || proposed || 0 };
  }, []);
  // A node toggled at phone width, with where it was, so it keeps its place on screen through the relayout.
  const toggled = useRef(/** @type {Toggled | null} */ (null));

  const update = useCallback(
    (/** @type {(p: Perspective) => Perspective} */ change) =>
      setView((old) => ({ ...old, perspective: change(old.perspective), persist: true })),
    [],
  );
  const requestFit = useCallback(() => setFitRequest((n) => n + 1), []);
  const fit = useCallback(() => {
    const { compact: phone, bounds: box, anchor: root } = latest.current;
    if (!phone) {
      fitView(FIT);
      return;
    }
    const { width, height } = canvasSize();
    setViewport(compactViewport(box, root, width, height));
  }, [fitView, setViewport, canvasSize]);
  // At phone width the map shows one machine at a readable zoom; this brings another machine's root into view.
  const jumpTo = useCallback(
    (/** @type {string} */ id) => {
      const { positions: at, hierarchy: tree } = latest.current;
      const root = at.get(id);
      if (!root) return;
      const index = tree.nodes.get(id)?.machineIndex ?? 0;
      // Two machines mirror toward the middle (layout.js): the first tree grows right, the second left.
      const grows = tree.roots.length > 2 ? "center" : index === 1 ? "left" : "right";
      const { width, height } = canvasSize();
      setViewport(machineViewport(root, grows, width, height));
    },
    [setViewport, canvasSize],
  );
  const jumpLabel = useId();
  /** @param {Set<string>} next */
  const setExpanded = useCallback(
    (next) => {
      const key = latest.current.okey;
      update((p) => ({ ...p, expanded: touch(p.expanded, key, [...next]) }));
    },
    [update],
  );
  const selectNode = useCallback((/** @type {string} */ id) => {
    const { selection: active, onSelect: report } = latest.current;
    report?.(active?.kind === "node" && active.id === id ? null : { kind: "node", id });
  }, []);
  // A link is selected by the socket links it carries, so the selection follows them through expand and collapse.
  // An expand can split a selected link into several; clicking one of them narrows the selection to it, and
  // clicking the only selected link clears the selection.
  const selectEdge = useCallback((/** @type {string} */ id) => {
    const { selection: active, onSelect: report, graph: shown } = latest.current;
    const link = shown.links.find((item) => item.id === id);
    if (!link) return;
    const chosen = selectedLinks(shown, active);
    if (!chosen.some((item) => item.id === id)) {
      report?.({ kind: "edge", linkIds: [...link.linkIds] });
      return;
    }
    if (chosen.length === 1 || active?.kind !== "edge") {
      report?.(null);
      return;
    }
    const ids = new Set(active.linkIds);
    report?.({ kind: "edge", linkIds: link.linkIds.filter((item) => ids.has(item)) });
  }, []);
  const toggleNode = useCallback(
    (/** @type {string} */ id) => {
      const { expanded: current, hierarchy: tree } = latest.current;
      const label = tree.nodes.get(id)?.label ?? id;
      let next = new Set(current);
      /** @type {Notice | null} */
      let message = null;
      if (next.has(id)) next.delete(id);
      else {
        // Reopening restores the sub-branches that were open before; when that is over the cap but the node's own
        // level fits, only that level opens.
        const result = expandNode(tree, current, id);
        if (result.outcome === "refused") {
          setNotice({ kind: "refused", id, text: refusedNotice(label, result.total), hierarchy: tree });
          return;
        }
        next = result.expanded;
        if (result.outcome === "one-level")
          message = { kind: "one-level", id, text: oneLevelNotice(label, result.dropped, result.full), hierarchy: tree };
      }
      setNotice(message);
      const before = latest.current.compact && latest.current.positions.get(id);
      if (before) toggled.current = { id, before, viewport: getViewport(), height: canvasSize().height };
      setExpanded(next);
    },
    [setExpanded, getViewport, canvasSize],
  );

  useEffect(() => {
    if (view.persist) savePerspective(browserStorage(), view.key, view.perspective);
  }, [view]);
  // Opening a capture pair's saved view makes it the most recently used, so the oldest views are evicted first.
  useEffect(() => touchView(browserStorage(), storageKey), [storageKey]);
  useEffect(() => {
    if (fitRequest) fit();
  }, [fitRequest, fit]);
  // React Flow's own first fit is off at phone width; fit once the canvas has a width and can pan.
  const firstCompactFit = useRef(compact);
  useLayoutEffect(() => {
    if (!compact || !firstCompactFit.current || !flowWidth || !panZoomReady) return;
    firstCompactFit.current = false;
    fit();
  }, [compact, flowWidth, panZoomReady, fit]);
  // The node an analyst expanded or collapsed stays where it was: the relayout can move it and the canvas height
  // follows the graph, which would otherwise leave it, or every machine, off screen.
  useLayoutEffect(() => {
    const pending = toggled.current;
    if (!pending) return;
    toggled.current = null;
    const after = positions.get(pending.id);
    if (!after || !latest.current.compact) return;
    const { width, height } = canvasSize();
    setViewport(follow(pending.viewport, pending.before, after, width, pending.height, height));
  }, [positions, canvasSize, setViewport]);
  // Crossing the phone breakpoint (a phone turning sideways) changes the canvas: fit again once React Flow
  // has measured its new size, so the desktop fit does not use the phone canvas height.
  const lastCompact = useRef(compact);
  const crossed = useRef(false);
  useEffect(() => {
    if (lastCompact.current === compact) return;
    lastCompact.current = compact;
    crossed.current = true;
  }, [compact]);
  useEffect(() => {
    if (!crossed.current) return;
    crossed.current = false;
    requestFit();
  }, [flowWidth, flowHeight, requestFit]);
  useEffect(() => {
    latest.current.onHierarchy?.(hierarchy, graph);
  }, [hierarchy, graph]);
  // A selection whose node no longer exists, or none of whose links is still shown, would filter to nothing.
  useEffect(() => {
    if (!selection) return;
    const exists =
      selection.kind === "node" ? hierarchy.nodes.has(selection.id) : selectedLinks(graph, selection).length > 0;
    if (!exists) latest.current.onSelect?.(null);
  }, [selection, hierarchy, graph]);

  const selectedNode = selection?.kind === "node" ? selection.id : null;
  // A selected node inside a collapsed branch is marked on its nearest shown ancestor.
  const holder = useMemo(
    () => (selectedNode ? visibleAncestor(hierarchy, new Set(graph.nodes.map((node) => node.id)), selectedNode) : null),
    [hierarchy, graph, selectedNode],
  );
  const chosenLinks = useMemo(() => selectedLinks(graph, selection), [graph, selection]);
  const selectedEdges = useMemo(() => new Set(chosenLinks.map((link) => link.id)), [chosenLinks]);
  const edgeEnds = useMemo(() => new Set(chosenLinks.flatMap((link) => [link.source, link.target])), [chosenLinks]);
  // Links that pass through the selected node, even when it sits inside a collapsed branch.
  const throughNode = useMemo(() => {
    const ids = new Set();
    if (!selectedNode) return ids;
    for (const link of graph.links)
      if (link.linkIds.some((id) => hierarchy.endPaths.get(id)?.some((path) => path.includes(selectedNode))))
        ids.add(link.id);
    return ids;
  }, [graph, hierarchy, selectedNode]);

  const flowNodes = useMemo(() => {
    const names = new Map(stableMachines.map((machine) => [machine.id, machine.name]));
    return graph.nodes.map((node) => {
      const position = positions.get(node.id) ?? { x: 0, y: 0 };
      const { center, outer } = handleSides(node.machineIndex, position, stableMachines.length);
      const selected = node.id === selectedNode;
      const holds = node.id === holder;
      const name =
        node.level === "machine"
          ? `Machine ${node.label}`
          : `${LEVEL_LABELS[node.level] ?? node.level} ${node.label} on ${names.get(node.machine) ?? node.machine}`;
      return {
        id: flowId(node.id),
        type: "mapNode",
        position,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        selected,
        connectable: false,
        ariaRole: /** @type {const} */ ("group"),
        ariaLabel: holds ? `${name}, contains the map selection` : name,
        data: {
          node,
          color: MACHINE_COLORS[node.machineIndex % MACHINE_COLORS.length],
          selected,
          linked: edgeEnds.has(node.id),
          holds,
          center,
          outer,
          onSelect: selectNode,
          onToggle: toggleNode,
        },
      };
    });
  }, [graph, positions, stableMachines, selectedNode, holder, edgeEnds, selectNode, toggleNode]);

  // React Flow owns live positions while dragging; a new derived node list replaces them.
  const [nodes, setNodes] = useState(flowNodes);
  const [nodesFrom, setNodesFrom] = useState(flowNodes);
  if (nodesFrom !== flowNodes) {
    setNodesFrom(flowNodes);
    setNodes(flowNodes);
  }
  const onNodesChange = useCallback(
    (/** @type {import("@xyflow/react").NodeChange<any>[]} */ changes) =>
      setNodes((old) => applyNodeChanges(changes, old)),
    [],
  );
  const onNodeDragStop = useCallback(
    (
      /** @type {unknown} */ _event,
      /** @type {import("@xyflow/react").Node} */ node,
      /** @type {import("@xyflow/react").Node[]} */ dragged,
    ) => {
      const { positions: before, okey: key } = latest.current;
      const zoom = getZoom();
      const moved = (dragged?.length ? dragged : [node]).filter((item) => {
        if (!Number.isFinite(item.position.x) || !Number.isFinite(item.position.y)) return false;
        // A drag that ends within the click threshold of where it started does not pin the node.
        const from = before.get(modelId(item.id));
        return !from || Math.hypot(item.position.x - from.x, item.position.y - from.y) * zoom > DRAG_THRESHOLD;
      });
      if (!moved.length) return;
      update((p) => {
        const kept = { ...(p.positions[key] ?? {}) };
        for (const item of moved)
          kept[modelId(item.id)] = { x: Math.round(item.position.x), y: Math.round(item.position.y) };
        return { ...p, positions: touch(p.positions, key, kept) };
      });
    },
    [update, getZoom],
  );

  const edges = useMemo(() => {
    const labels = new Map(graph.nodes.map((node) => [node.id, node.label]));
    const tree = graph.treeEdges.map((edge) => ({
      id: flowId(`tree:${edge.id}`),
      source: flowId(edge.source),
      target: flowId(edge.target),
      sourceHandle: "center-source",
      targetHandle: "outer",
      selectable: false,
      focusable: false,
      className: "map-tree-edge",
      ariaLabel: null,
      domAttributes: { "aria-hidden": true },
      style: { stroke: TREE_STROKE, strokeWidth: 1.25 },
    }));
    const cross = graph.links.map((link) => {
      const selected = selectedEdges.has(link.id);
      const dimmed = Boolean(selection) && !selected && (selection.kind === "edge" || !throughNode.has(link.id));
      const opacity = dimmed ? 0.25 : 1;
      let name = `${labels.get(link.source)} ↔ ${labels.get(link.target)}, ${socketPairs(link.sockets)}`;
      if (link.log) name += ", includes socket-log evidence";
      if (link.unattributed) name += ", includes unattributed sockets";
      return {
        id: flowId(link.id),
        source: flowId(link.source),
        target: flowId(link.target),
        sourceHandle: "center-source",
        targetHandle: "center-target",
        type: "default",
        selected,
        focusable: true,
        className: "map-link-edge",
        ariaRole: /** @type {const} */ ("button"),
        ariaLabel: name,
        interactionWidth: 16,
        zIndex: selected ? 2 : 1,
        label: link.sockets > 1 ? String(link.sockets) : undefined,
        labelStyle: { fontSize: 12, fontWeight: 700, fill: "#243d51", opacity },
        labelBgStyle: { fill: "#ffffff", stroke: "#cbd8e3", opacity },
        labelBgPadding: /** @type {[number, number]} */ ([5, 2]),
        labelBgBorderRadius: 4,
        style: {
          stroke: selected ? LINK_SELECTED : LINK_STROKE,
          strokeWidth: 1.5 + 2 * Math.log2(1 + link.sockets),
          strokeDasharray: link.log || link.unattributed ? "6 4" : undefined,
          opacity,
        },
        domAttributes: {
          "aria-pressed": selected,
          onKeyDown: (/** @type {import("react").KeyboardEvent} */ event) => {
            if (event.key !== "Enter" && event.key !== " ") return;
            event.preventDefault();
            selectEdge(link.id);
          },
        },
      };
    });
    return [...tree, ...cross];
  }, [graph, selection, selectedEdges, throughNode, selectEdge]);

  const onEdgeClick = useCallback(
    (/** @type {unknown} */ _event, /** @type {{ id: string }} */ edge) => {
      const id = modelId(edge.id);
      if (!id.startsWith("tree:")) selectEdge(id);
    },
    [selectEdge],
  );

  function changeOrder(/** @type {{ order: string[], hidden: string[] }} */ next) {
    update((p) => ({ ...p, order: next.order, hidden: next.hidden }));
    setNotice(null);
    requestFit();
  }
  function expandAll() {
    // When even the first level is over the cap, keep the current expansion and say which level is too large.
    const over = overCapLevel(hierarchy);
    if (over) {
      setNotice({ kind: "level", text: levelNotice(over), hierarchy });
      return;
    }
    const result = expandAllWithinCap(hierarchy, MAX_VISIBLE_NODES);
    setExpanded(result.expanded);
    setNotice(result.capped ? { kind: "cap", text: CAP_NOTICE, hierarchy } : null);
    requestFit();
  }
  function collapseAll() {
    setExpanded(new Set());
    setNotice(null);
    requestFit();
  }
  function resetLayout() {
    clearPerspective(browserStorage(), storageKey);
    setView({ key: storageKey, perspective: defaultPerspective(), persist: false });
    setNotice(null);
    requestFit();
  }

  const nodeCount = graph.nodes.length;
  const linkCount = graph.links.length;
  return (
    <div className="process-graph">
      <div className="process-graph-toolbar">
        <LevelOrderControl order={order} hidden={hidden} onChange={changeOrder} />
        <div className="process-graph-actions">
          <button type="button" className="process-graph-button" onClick={expandAll}>
            <ArrowsOutSimple size={15} aria-hidden /> Expand all
          </button>
          <button type="button" className="process-graph-button" onClick={collapseAll}>
            <ArrowsInSimple size={15} aria-hidden /> Collapse all
          </button>
          <button type="button" className="process-graph-button" onClick={fit}>
            <CornersOut size={15} aria-hidden /> Fit view
          </button>
          <button type="button" className="process-graph-button" onClick={resetLayout}>
            <ArrowCounterClockwise size={15} aria-hidden /> Reset layout
          </button>
        </div>
      </div>
      {/* Always mounted so screen readers announce the text when it appears; hidden by :empty when blank. */}
      <p role="status" className="process-graph-notice">
        {noticeText ?? startNotice}
      </p>
      {compact && hierarchy.roots.length > 1 && (
        <div className="process-graph-machines" role="group" aria-labelledby={jumpLabel}>
          <span id={jumpLabel} className="process-graph-machines-label">
            Jump to machine
          </span>
          {hierarchy.roots.map((id) => {
            const root = /** @type {import("./model.js").TreeNode} */ (hierarchy.nodes.get(id));
            return (
              <button key={id} type="button" className="process-graph-machine" onClick={() => jumpTo(id)}>
                <span
                  className="process-graph-machine-swatch"
                  style={{ background: MACHINE_COLORS[root.machineIndex % MACHINE_COLORS.length] }}
                  aria-hidden
                />
                <span className="process-graph-machine-name">{root.label}</span>
              </button>
            );
          })}
        </div>
      )}
      <section
        ref={canvasRef}
        className={compact ? "process-graph-canvas is-compact" : "process-graph-canvas"}
        style={canvasHeight ? { height: canvasHeight } : undefined}
        aria-label="Process connection map"
      >
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodesChange={onNodesChange}
          onNodeDragStop={onNodeDragStop}
          onEdgeClick={onEdgeClick}
          nodeClickDistance={DRAG_THRESHOLD}
          nodeDragThreshold={DRAG_THRESHOLD}
          nodesConnectable={false}
          nodesFocusable={false}
          elementsSelectable={false}
          deleteKeyCode={null}
          selectionKeyCode={null}
          multiSelectionKeyCode={null}
          panOnDrag
          zoomOnScroll={false}
          zoomOnPinch
          zoomActivationKeyCode={ZOOM_KEYS}
          preventScrolling={zoomKeyHeld}
          minZoom={MIN_ZOOM}
          maxZoom={2}
          fitView={!compact}
          fitViewOptions={FIT}
          ariaLabelConfig={ARIA_LABELS}
          attributionPosition="top-right"
        >
          <Background gap={24} color="#d3dce6" />
          <Controls
            showInteractive={false}
            showFitView={!compact}
            fitViewOptions={FIT}
            orientation={compact ? "horizontal" : "vertical"}
            position={compact ? "bottom-right" : "bottom-left"}
          >
            {compact && (
              <ControlButton
                className="react-flow__controls-fitview"
                onClick={fit}
                title={FIT_VIEW_LABEL}
                aria-label={FIT_VIEW_LABEL}
              >
                <CornersOut aria-hidden />
              </ControlButton>
            )}
          </Controls>
          <MiniMap
            pannable
            zoomable
            nodeColor={(node) => String(node.data?.color ?? LINK_STROKE)}
            nodeBorderRadius={3}
            maskColor="rgba(226, 233, 240, 0.65)"
          />
        </ReactFlow>
      </section>
      <div className="process-graph-footer">
        <div className="process-graph-status">
          <p className="process-graph-summary" aria-live="polite">
            {`Showing ${nodeCount} node${nodeCount === 1 ? "" : "s"} and ${linkCount} process link${linkCount === 1 ? "" : "s"}`}
          </p>
          <p className="process-graph-hint">{ZOOM_HINT}</p>
        </div>
        <ul className="process-graph-legend" aria-label="Map legend">
          <li>
            <svg width="26" height="8" aria-hidden>
              <line x1="1" y1="4" x2="25" y2="4" stroke={LINK_STROKE} strokeWidth="3" />
            </svg>
            Process link, wider with more socket pairs
          </li>
          <li>
            <svg width="26" height="8" aria-hidden>
              <line x1="1" y1="4" x2="25" y2="4" stroke={LINK_STROKE} strokeWidth="3" strokeDasharray="6 4" />
            </svg>
            Socket-log or unattributed evidence
          </li>
        </ul>
      </div>
    </div>
  );
}
