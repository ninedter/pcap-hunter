// @ts-check
/**
 * Machine-neutral graph model for the process connection map. Pure data: no React, no DOM.
 * Machines are the roots of a drill-down tree; socket links join one tree path per machine.
 */

/** @typedef {{ id: string, name: string }} Machine */
/** @typedef {{ machine: string, process: string, pid: string, ip: string, port: string, basis: string }} End */
/** @typedef {{ id: string, rowKey: string, transport: string, ends: [End, End], log: boolean }} GraphLink */
/**
 * @typedef {{
 *   id: string, machine: string, machineIndex: number, level: string, value: string, label: string,
 *   depth: number, parent: string | null, children: string[], rowKeys: Set<string>
 * }} TreeNode
 */
/** @typedef {{ nodes: Map<string, TreeNode>, roots: string[], endPaths: Map<string, [string[], string[]]> }} Hierarchy */
/** @typedef {TreeNode & { expandable: boolean, expanded: boolean, sockets: number }} VisibleNode */
/**
 * @typedef {{
 *   id: string, source: string, target: string, linkIds: string[], sockets: number, log: boolean, unattributed: boolean
 * }} AggregatedLink
 */
/**
 * A node by id, or a link by the socket links it carries, so it survives expanding or collapsing its ends.
 * @typedef {{ kind: "node", id: string } | { kind: "edge", linkIds: string[] }} Selection
 */
/** @typedef {{ level: string, totalNodes: number, oneFits: boolean }} OverCapLevel */

export const LEVELS = ["process", "ip", "port", "pid"];
export const LEVEL_LABELS = {
  machine: "Machine",
  process: "Process",
  ip: "IP",
  port: "Port",
  pid: "PID",
};
export const MAX_VISIBLE_NODES = 600;
export const MACHINE_COLORS = [
  "#226a98",
  "#287665",
  "#8a5a00",
  "#7b4ea3",
  "#a23b4b",
];

/**
 * Turn each (socket row, process combination) into one link between two machines.
 * @param {{ rows: any[] }} result UiCapturePairs response
 * @param {Machine[]} machines left then right capture
 * @param {(row: any, example: any, side: "left" | "right") => { name: string, pid: any, basis: string }} ownerFor
 * @param {(row: any) => string} keyFor
 * @returns {GraphLink[]}
 */
export function capturePairLinks(result, machines, ownerFor, keyFor) {
  /** @type {GraphLink[]} */
  const links = [];
  for (const row of result.rows) {
    const rowKey = keyFor(row);
    const local =
      row.left_local === 0 || row.left_local === 1 ? row.left_local : null;
    const sockets = [
      local === null ? null : row.endpoints[local],
      local === null ? null : row.endpoints[1 - local],
    ];
    row.examples.forEach((example, index) => {
      const ends = /** @type {[End, End]} */ (
        ["left", "right"].map((side, i) => {
          const owner = ownerFor(
            row,
            example,
            /** @type {"left" | "right"} */ (side),
          );
          const socket = sockets[i];
          return {
            machine: machines[i].id,
            process: owner.name,
            pid:
              owner.pid === null || owner.pid === undefined
                ? ""
                : String(owner.pid),
            ip: socket ? String(socket.ip) : "",
            port: socket ? String(socket.port) : "",
            basis: owner.basis,
          };
        })
      );
      links.push({
        id: JSON.stringify([rowKey, index]),
        rowKey,
        transport: row.transport,
        ends,
        log: ends.some((end) =>
          (end.basis ?? "").toLowerCase().includes("socket log"),
        ),
      });
    });
  }
  return links;
}

/**
 * @param {string} level
 * @param {End} end
 * @param {string} transport
 * @returns {{ value: string, label: string }}
 */
function levelValue(level, end, transport) {
  if (level === "process") return { value: end.process, label: end.process };
  if (level === "pid")
    return {
      value: end.pid || "?",
      label: end.pid ? `PID ${end.pid}` : "PID unknown",
    };
  if (level === "ip")
    return { value: end.ip || "?", label: end.ip || "Unattributed socket" };
  return {
    value: `${transport}/${end.port || "?"}`,
    label: end.port
      ? `${transport} ${end.port}`
      : `${transport} · unattributed`,
  };
}

/**
 * Build the per-machine drill-down trees for a level order. Machines are always the roots.
 * @param {Machine[]} machines
 * @param {GraphLink[]} links
 * @param {string[]} order
 * @returns {Hierarchy}
 */
export function buildHierarchy(machines, links, order) {
  /** @type {Map<string, TreeNode>} */
  const nodes = new Map();
  const roots = machines.map((machine, machineIndex) => {
    const id = JSON.stringify([machine.id]);
    nodes.set(id, {
      id,
      machine: machine.id,
      machineIndex,
      level: "machine",
      value: machine.id,
      label: machine.name,
      depth: 0,
      parent: null,
      children: [],
      rowKeys: new Set(),
    });
    return id;
  });
  const machineIndex = new Map(
    machines.map((machine, index) => [machine.id, index]),
  );
  /** @type {Map<string, [string[], string[]]>} */
  const endPaths = new Map();
  for (const link of links) {
    const paths = link.ends.map((end) => {
      const root = JSON.stringify([end.machine]);
      const path = [root];
      const parts = [];
      nodes.get(root)?.rowKeys.add(link.rowKey);
      order.forEach((level, depth) => {
        const { value, label } = levelValue(level, end, link.transport);
        parts.push([level, value]);
        const id = JSON.stringify([end.machine, ...parts]);
        if (!nodes.has(id)) {
          nodes.set(id, {
            id,
            machine: end.machine,
            machineIndex: machineIndex.get(end.machine) ?? 0,
            level,
            value,
            label,
            depth: depth + 1,
            parent: path[path.length - 1],
            children: [],
            rowKeys: new Set(),
          });
          nodes.get(path[path.length - 1])?.children.push(id);
        }
        nodes.get(id)?.rowKeys.add(link.rowKey);
        path.push(id);
      });
      return path;
    });
    endPaths.set(link.id, /** @type {[string[], string[]]} */ (paths));
  }
  for (const node of nodes.values()) {
    node.children.sort((a, b) => {
      const left = /** @type {TreeNode} */ (nodes.get(a));
      const right = /** @type {TreeNode} */ (nodes.get(b));
      return (
        right.rowKeys.size - left.rowKeys.size ||
        left.label.localeCompare(right.label)
      );
    });
  }
  return { nodes, roots, endPaths };
}

/**
 * How many nodes an expansion shows.
 * @param {Hierarchy} hierarchy
 * @param {Set<string>} expanded
 * @returns {number}
 */
export function visibleCount(hierarchy, expanded) {
  let count = 0;
  const stack = [...hierarchy.roots];
  while (stack.length) {
    const id = /** @type {string} */ (stack.pop());
    count += 1;
    const children = hierarchy.nodes.get(id)?.children ?? [];
    if (children.length && expanded.has(id))
      for (const child of children) stack.push(child);
  }
  return count;
}

/**
 * Open a node. The sub-branches that were open before it collapsed open again when the whole restore fits under
 * the cap. When it does not but the node's own level fits, only that level opens and the remembered sub-branches
 * are forgotten. Otherwise the expansion is refused; total is then the count for opening the one level.
 * full is the count for the whole restore, and dropped the number of remembered sub-branches it forgot.
 * @param {Hierarchy} hierarchy
 * @param {Set<string>} expanded
 * @param {string} id
 * @param {number} [cap]
 * @returns {{ expanded: Set<string>, total: number, full: number, dropped: number, outcome: "restored" | "one-level" | "refused" }}
 */
export function expandNode(hierarchy, expanded, id, cap = MAX_VISIBLE_NODES) {
  const restored = new Set(expanded);
  restored.add(id);
  const total = visibleCount(hierarchy, restored);
  if (total <= cap) return { expanded: restored, total, full: total, dropped: 0, outcome: "restored" };
  const single = new Set(restored);
  let dropped = 0;
  const stack = [...(hierarchy.nodes.get(id)?.children ?? [])];
  while (stack.length) {
    const child = /** @type {string} */ (stack.pop());
    const children = hierarchy.nodes.get(child)?.children ?? [];
    if (single.delete(child) && children.length) dropped += 1;
    for (const next of children) stack.push(next);
  }
  if (!dropped) return { expanded, total, full: total, dropped: 0, outcome: "refused" };
  const oneLevel = visibleCount(hierarchy, single);
  if (oneLevel <= cap) return { expanded: single, total: oneLevel, full: total, dropped, outcome: "one-level" };
  return { expanded, total: oneLevel, full: total, dropped: 0, outcome: "refused" };
}

/**
 * The nearest shown ancestor of a node that sits inside a collapsed branch, so the map can mark where it is.
 * Null when the node itself is shown or is not in the hierarchy.
 * @param {Hierarchy} hierarchy
 * @param {Set<string>} shown ids of the visible nodes
 * @param {string} id
 * @returns {string | null}
 */
export function visibleAncestor(hierarchy, shown, id) {
  if (shown.has(id)) return null;
  let parent = hierarchy.nodes.get(id)?.parent ?? null;
  while (parent && !shown.has(parent)) parent = hierarchy.nodes.get(parent)?.parent ?? null;
  return parent;
}

/**
 * The first drill-down level when opening every machine would pass the cap.
 * oneFits says whether opening a single machine would stay within it.
 * @param {Hierarchy} hierarchy
 * @param {number} [cap]
 * @returns {OverCapLevel | null}
 */
export function overCapLevel(hierarchy, cap = MAX_VISIBLE_NODES) {
  const roots = hierarchy.roots.length;
  let totalNodes = roots;
  let level = "";
  let oneFits = false;
  for (const root of hierarchy.roots) {
    const children = hierarchy.nodes.get(root)?.children ?? [];
    if (!children.length) continue;
    totalNodes += children.length;
    level ||= hierarchy.nodes.get(children[0])?.level ?? "";
    if (roots + children.length <= cap) oneFits = true;
  }
  return level && totalNodes > cap ? { level, totalNodes, oneFits } : null;
}

/**
 * Open the machine roots only when all their first-level nodes fit under the cap.
 * @param {Hierarchy} hierarchy
 * @param {number} [cap]
 * @returns {Set<string>}
 */
export function defaultExpanded(hierarchy, cap = MAX_VISIBLE_NODES) {
  return overCapLevel(hierarchy, cap) ? new Set() : new Set(hierarchy.roots);
}

/**
 * Keep an expansion that fits under the cap. Otherwise keep its open nodes shallowest first while they fit.
 * @param {Hierarchy} hierarchy
 * @param {Set<string>} expanded
 * @param {number} [cap]
 * @returns {{ expanded: Set<string>, trimmed: boolean }}
 */
export function fitExpanded(hierarchy, expanded, cap = MAX_VISIBLE_NODES) {
  if (visibleCount(hierarchy, expanded) <= cap)
    return { expanded, trimmed: false };
  /** @type {Set<string>} */
  const kept = new Set();
  let visible = hierarchy.roots.length;
  let depth = [...hierarchy.roots];
  while (depth.length) {
    const next = [];
    for (const id of depth) {
      const children = hierarchy.nodes.get(id)?.children ?? [];
      if (!children.length || !expanded.has(id)) continue;
      if (visible + children.length > cap) continue;
      kept.add(id);
      visible += children.length;
      for (const child of children) next.push(child);
    }
    depth = next;
  }
  return { expanded: kept, trimmed: true };
}

/**
 * Open whole depths, shallowest first, while the visible node count stays within the cap.
 * When even the first level does not fit, the machines stay collapsed.
 * @param {Hierarchy} hierarchy
 * @param {number} [cap]
 * @returns {{ expanded: Set<string>, capped: boolean }}
 */
export function expandAllWithinCap(hierarchy, cap = MAX_VISIBLE_NODES) {
  const counts = [];
  for (const node of hierarchy.nodes.values())
    counts[node.depth] = (counts[node.depth] || 0) + 1;
  let visible = counts[0] || 0;
  let open = 0; // nodes shallower than this depth are expanded
  while (open + 1 < counts.length && visible + counts[open + 1] <= cap) {
    visible += counts[open + 1];
    open += 1;
  }
  const expanded = new Set(
    [...hierarchy.nodes.values()]
      .filter((node) => node.depth < open && node.children.length)
      .map((n) => n.id),
  );
  return {
    expanded: open ? expanded : defaultExpanded(hierarchy, cap),
    capped: open + 1 < counts.length,
  };
}

/**
 * The nodes currently shown, the tree edges between them, and links folded to their deepest visible ancestors.
 * @param {Hierarchy} hierarchy
 * @param {GraphLink[]} links
 * @param {Set<string>} expanded
 * @returns {{ nodes: VisibleNode[], treeEdges: { id: string, source: string, target: string }[], links: AggregatedLink[] }}
 */
export function visibleGraph(hierarchy, links, expanded) {
  /** @type {VisibleNode[]} */
  const nodes = [];
  const treeEdges = [];
  const visible = new Set();
  /** @param {string} id */
  const walk = (id) => {
    const node = /** @type {TreeNode} */ (hierarchy.nodes.get(id));
    const expandable = node.children.length > 0;
    const open = expandable && expanded.has(id);
    visible.add(id);
    nodes.push({
      ...node,
      expandable,
      expanded: open,
      sockets: node.rowKeys.size,
    });
    if (!open) return;
    for (const child of node.children) {
      treeEdges.push({
        id: JSON.stringify([id, child]),
        source: id,
        target: child,
      });
      walk(child);
    }
  };
  hierarchy.roots.forEach(walk);
  /** @type {Map<string, AggregatedLink & { keys: Set<string> }>} */
  const grouped = new Map();
  for (const link of links) {
    const paths = hierarchy.endPaths.get(link.id);
    if (!paths) continue;
    const [source, target] = paths.map((path) => {
      let id = path[0];
      for (const step of path) {
        if (!visible.has(step)) break;
        id = step;
      }
      return id;
    });
    const id = JSON.stringify([source, target]);
    let item = grouped.get(id);
    if (!item) {
      item = {
        id,
        source,
        target,
        linkIds: [],
        sockets: 0,
        log: false,
        unattributed: false,
        keys: new Set(),
      };
      grouped.set(id, item);
    }
    item.linkIds.push(link.id);
    item.keys.add(link.rowKey);
    item.log ||= link.log;
    item.unattributed ||= link.ends.some((end) => !end.ip);
  }
  const aggregated = [...grouped.values()].map(({ keys, ...rest }) => ({
    ...rest,
    sockets: keys.size,
  }));
  return { nodes, treeEdges, links: aggregated };
}

/**
 * The visible links that now carry a link selection's socket links.
 * @param {{ links: AggregatedLink[] }} graph
 * @param {Selection | null} selection
 * @returns {AggregatedLink[]}
 */
export function selectedLinks(graph, selection) {
  if (selection?.kind !== "edge") return [];
  const ids = new Set(selection.linkIds);
  return graph.links.filter((link) => link.linkIds.some((id) => ids.has(id)));
}

/**
 * Socket row keys behind a selection; no selection means every row.
 * A link selection names its socket links, so the graph's current folding does not change its rows.
 * @param {Hierarchy} hierarchy
 * @param {{ links: AggregatedLink[] }} graph
 * @param {GraphLink[]} links
 * @param {Selection | null} selection
 * @returns {Set<string>}
 */
export function rowKeysForSelection(hierarchy, graph, links, selection) {
  if (!selection) return new Set(links.map((link) => link.rowKey));
  if (selection.kind === "node")
    return new Set(hierarchy.nodes.get(selection.id)?.rowKeys);
  const ids = new Set(selection.linkIds);
  return new Set(
    links.filter((link) => ids.has(link.id)).map((link) => link.rowKey),
  );
}
