// @ts-check
/**
 * Deterministic layout for the process connection map. Pure data: no React, no DOM.
 * Two or fewer machines mirror toward the middle; three or more get radial sectors.
 */

export const NODE_WIDTH = 184;
export const NODE_HEIGHT = 40;

/** Share of a machine's sector that its leaves may use; the rest keeps neighbouring sectors apart. */
const SECTOR_FILL = 0.9;

/** @typedef {import("./model.js").VisibleNode} VisibleNode */
/** @typedef {{ x: number, y: number }} Point */

/**
 * Children that are actually visible, in model order.
 * @param {VisibleNode} node
 * @param {Map<string, VisibleNode>} nodes
 * @returns {VisibleNode[]}
 */
function visibleChildren(node, nodes) {
  if (!node.expanded) return [];
  /** @type {VisibleNode[]} */
  const out = [];
  for (const id of node.children) {
    const child = nodes.get(id);
    if (child) out.push(child);
  }
  return out;
}

/**
 * Stack leaves in DFS order (one unit apart); each parent sits at the mean of its first and last child.
 * @param {string} rootId
 * @param {Map<string, string[]>} kids visible child ids per node
 * @returns {{ slots: Map<string, number>, leaves: number }}
 */
function slotTree(rootId, kids) {
  /** @type {Map<string, number>} */
  const slots = new Map();
  let leaves = 0;
  /** @param {string} id */
  const walk = (id) => {
    const children = kids.get(id) ?? [];
    if (!children.length) {
      slots.set(id, leaves);
      leaves += 1;
      return;
    }
    children.forEach(walk);
    const first = /** @type {number} */ (slots.get(children[0]));
    const last = /** @type {number} */ (slots.get(children[children.length - 1]));
    slots.set(id, (first + last) / 2);
  };
  walk(rootId);
  return { slots, leaves };
}

/**
 * Reorder the entries that have a value by that value (ties keep model order); the rest keep their slots.
 * @param {string[]} ids
 * @param {Map<string, number>} bary
 * @returns {string[]}
 */
function reorderByBarycenter(ids, bary) {
  const slots = [];
  const movable = [];
  ids.forEach((id, index) => {
    if (bary.has(id)) {
      slots.push(index);
      movable.push({ id, index, value: /** @type {number} */ (bary.get(id)) });
    }
  });
  movable.sort((a, b) => a.value - b.value || a.index - b.index);
  const out = [...ids];
  slots.forEach((slot, i) => {
    out[slot] = movable[i].id;
  });
  return out;
}

/**
 * True when any two node rectangles are closer than the minimum clearance (sweep over x, so near-linear).
 * @param {Map<string, Point>} layout
 * @param {number} rowGap
 * @returns {boolean}
 */
function hasOverlap(layout, rowGap) {
  const needX = NODE_WIDTH + 16;
  const needY = Math.max(rowGap, NODE_HEIGHT + 4);
  const pts = [...layout.values()].sort((a, b) => a.x - b.x);
  for (let i = 0; i < pts.length; i++)
    for (let j = i + 1; j < pts.length && pts[j].x - pts[i].x < needX; j++)
      if (Math.abs(pts[j].y - pts[i].y) < needY) return true;
  return false;
}

/** @param {number} value */
const clean = (value) => value + 0; // folds -0 into 0 so results compare equal

/**
 * @param {{ nodes: VisibleNode[], treeEdges: unknown[], links: { source: string, target: string }[] }} graph
 * @param {number} machineCount
 * @param {{ columnGap?: number, rowGap?: number }} [options]
 * @returns {Map<string, Point>} top-left coordinates for React Flow nodes
 */
export function layoutGraph(
  graph,
  machineCount,
  { columnGap = 240, rowGap = 52 } = {},
) {
  /** @type {Map<string, Point>} */
  const out = new Map();
  if (!graph.nodes.length) return out;
  /** @type {Map<string, VisibleNode>} */
  const nodes = new Map(graph.nodes.map((n) => [n.id, n]));
  /** @type {Map<string, string[]>} */
  const kids = new Map(
    graph.nodes.map((n) => [n.id, visibleChildren(n, nodes).map((c) => c.id)]),
  );
  const count = Math.max(1, Math.floor(machineCount) || 1);
  const roots = [];
  for (let i = 0; i < count; i++) {
    const root = graph.nodes.find((n) => n.machineIndex === i && n.depth === 0);
    roots.push(root ? root.id : null);
  }

  const maxDepth = (/** @type {string} */ rootId) => {
    let deepest = 0;
    /** @param {string} id */
    const walk = (id) => {
      deepest = Math.max(deepest, /** @type {VisibleNode} */ (nodes.get(id)).depth);
      (kids.get(id) ?? []).forEach(walk);
    };
    walk(rootId);
    return deepest;
  };

  if (count <= 2) {
    /** @type {Map<string, number>} */
    const ys = new Map();
    /** @param {string} rootId */
    const placeY = (rootId) => {
      const { slots } = slotTree(rootId, kids);
      const values = [...slots.values()];
      const mid = (Math.min(...values) + Math.max(...values)) / 2;
      for (const [id, slot] of slots) ys.set(id, (slot - mid) * rowGap);
    };

    const [rootA, rootB] = roots;
    const depthA = rootA ? maxDepth(rootA) : 0;
    const depthB = rootB ? maxDepth(rootB) : 0;
    if (rootA) placeY(rootA);

    if (rootB) {
      // One barycenter sweep: order each sibling group by the machine-0 nodes its links touch.
      /** @type {Map<string, number[]>} */
      const partners = new Map();
      for (const link of graph.links) {
        const s = nodes.get(link.source);
        const t = nodes.get(link.target);
        if (!s || !t || s.machineIndex === t.machineIndex) continue;
        const [mine, other] = s.machineIndex === 1 ? [s, t] : [t, s];
        if (mine.machineIndex !== 1 || other.machineIndex !== 0) continue;
        const y = ys.get(other.id);
        if (y === undefined) continue;
        const list = partners.get(mine.id) ?? [];
        list.push(y);
        partners.set(mine.id, list);
      }
      /** @type {Map<string, number[]>} */
      const subtree = new Map();
      /** @param {string} id */
      const collect = (id) => {
        const all = [...(partners.get(id) ?? [])];
        for (const child of kids.get(id) ?? []) all.push(...collect(child));
        subtree.set(id, all);
        return all;
      };
      collect(rootB);
      /** @type {Map<string, number>} */
      const bary = new Map();
      for (const [id, list] of subtree)
        if (list.length)
          bary.set(id, list.reduce((a, b) => a + b, 0) / list.length);
      for (const [id, children] of kids)
        if (nodes.get(id)?.machineIndex === 1)
          kids.set(id, reorderByBarycenter(children, bary));
      placeY(rootB);
    }

    const rootBX = (depthA + depthB) * columnGap + 2 * columnGap;
    for (const node of graph.nodes) {
      const y = ys.get(node.id);
      if (y === undefined) continue;
      const x =
        node.machineIndex === 0
          ? node.depth * columnGap
          : rootBX - node.depth * columnGap;
      out.set(node.id, { x: clean(x), y: clean(y) });
    }
    return out;
  }

  // Radial sectors: roots on the outer ring, deeper levels step toward the middle.
  const sector = ((2 * Math.PI) / count) * SECTOR_FILL;
  const trees = roots.map((rootId) => (rootId ? slotTree(rootId, kids) : null));
  const deepest = Math.max(0, ...roots.map((id) => (id ? maxDepth(id) : 0)));
  const widest = Math.max(1, ...trees.map((t) => t?.leaves ?? 0));
  // Same-depth nodes are at least one leaf step apart in angle. Start from the chord bound, then grow
  // the inner ring until no two node rectangles (any depth, any machine) touch.
  const step = sector / widest;
  const chordRadius = widest > 1 ? rowGap / (2 * Math.sin(step / 2)) : 0;
  let innerRadius = Math.max(columnGap, chordRadius);
  const placements = roots.flatMap((rootId, index) => {
    const tree = trees[index];
    if (!rootId || !tree) return [];
    const centerAngle = -Math.PI / 2 + (2 * Math.PI * index) / count;
    return [...tree.slots].map(([id, slot]) => ({
      id,
      depth: /** @type {VisibleNode} */ (nodes.get(id)).depth,
      angle: centerAngle + sector * ((slot + 0.5) / tree.leaves - 0.5),
    }));
  });
  /** @param {number} inner */
  const place = (inner) => {
    const outer = inner + deepest * columnGap;
    /** @type {Map<string, Point>} */
    const layout = new Map();
    for (const { id, depth, angle } of placements) {
      const radius = outer - depth * columnGap;
      layout.set(id, {
        x: clean(Math.cos(angle) * radius - NODE_WIDTH / 2),
        y: clean(Math.sin(angle) * radius - NODE_HEIGHT / 2),
      });
    }
    return layout;
  };
  let layout = place(innerRadius);
  for (let i = 0; i < 400 && hasOverlap(layout, rowGap); i++) {
    innerRadius *= 1.04;
    layout = place(innerRadius);
  }
  for (const [id, point] of layout) out.set(id, point);
  return out;
}

/**
 * Dragged positions win, but only for nodes that are still in the layout.
 * @param {Map<string, Point>} layout
 * @param {Record<string, Point>} overrides
 * @returns {Map<string, Point>}
 */
export function mergePositions(layout, overrides) {
  const merged = new Map(layout);
  for (const [id, point] of Object.entries(overrides ?? {}))
    if (merged.has(id)) merged.set(id, { x: point.x, y: point.y });
  return merged;
}
