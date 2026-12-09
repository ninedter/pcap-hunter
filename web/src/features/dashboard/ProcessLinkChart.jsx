// @ts-check
import { ResponsiveContainer, Sankey } from "recharts";

export function processLinks(rows, ownerFor) {
  const pairs = new Map();
  for (const row of rows) {
    for (const example of row.examples) {
      const left = ownerFor(row, example, "left"),
        right = ownerFor(row, example, "right");
      const id = JSON.stringify([left.name, right.name]);
      if (!pairs.has(id)) pairs.set(id, { id, left: left.name, right: right.name, sockets: new Set(), log: false });
      const pair = pairs.get(id);
      pair.sockets.add(row);
      pair.log ||= [left, right].some((owner) => owner.basis.toLowerCase().includes("socket log"));
    }
  }
  return [...pairs.values()].sort((a, b) => b.sockets.size - a.sockets.size || a.id.localeCompare(b.id));
}

function ProcessNode({ x, y, width, height, payload }) {
  const first = payload.side === "left";
  return (
    <g>
      <rect x={x} y={y} width={width} height={height} rx={2} fill={first ? "#226a98" : "#287665"} />
      <text
        x={first ? x + width + 5 : x - 5}
        y={y + height / 2}
        dy=".34em"
        textAnchor={first ? "start" : "end"}
        className="pair-node-label"
      >
        {payload.name.length > 24 ? payload.name.slice(0, 23) + "…" : payload.name}
        <title>{payload.name}</title>
      </text>
    </g>
  );
}

export function ProcessLinkChart({ groups, leftName, rightName, active, onChange }) {
  if (!groups.length) return null;
  const top = groups.slice(0, 12),
    nodes = [],
    indices = new Map();
  function index(side, name) {
    const key = JSON.stringify([side, name]);
    if (!indices.has(key)) {
      indices.set(key, nodes.length);
      nodes.push({ side, name });
    }
    return indices.get(key);
  }
  const links = top.map((g) => ({
    source: index("left", g.left),
    target: index("right", g.right),
    value: g.sockets.size,
    id: g.id,
  }));
  const height = Math.max(
    160,
    30 * Math.max(new Set(top.map((g) => g.left)).size, new Set(top.map((g) => g.right)).size),
  );
  return (
    <section className="pair-overview" aria-label="Process link graph">
      <div className="pair-chart-heading">
        <h4>Process links</h4>
        <span>Link width shows socket pairs</span>
      </div>
      <div className="pair-chart-hosts">
        <strong>{leftName}</strong>
        <strong>{rightName}</strong>
      </div>
      <ResponsiveContainer width="100%" height={height}>
        <Sankey
          data={{ nodes, links }}
          nodeWidth={7}
          nodePadding={14}
          iterations={20}
          margin={{ left: 3, right: 3, top: 5, bottom: 5 }}
          node={(props) => <ProcessNode {...props} />}
          link={(props) => {
            const g = top[props.index];
            return (
              <path
                d={`M${props.sourceX},${props.sourceY} C${props.sourceControlX},${props.sourceY} ${props.targetControlX},${props.targetY} ${props.targetX},${props.targetY}`}
                fill="none"
                stroke={active === g.id ? "#176696" : "#83acb9"}
                strokeOpacity={!active || active === g.id ? 0.72 : 0.2}
                strokeWidth={Math.max(1, props.linkWidth)}
                className="pair-link-path"
                onClick={() => onChange(active === g.id ? "" : g.id)}
              >
                <title>
                  {g.left} ↔ {g.right} · {g.sockets.size} socket pairs{g.log ? " · includes socket-log evidence" : ""}
                </title>
              </path>
            );
          }}
        />
      </ResponsiveContainer>
      <label>
        Process link{" "}
        <select value={active} onChange={(e) => onChange(e.target.value)}>
          <option value="">All process links</option>
          {top.map((g) => (
            <option key={g.id} value={g.id}>
              {g.left} ↔ {g.right} ({g.sockets.size}){g.log ? " · includes socket log" : ""}
            </option>
          ))}
        </select>
      </label>
      {groups.length > top.length && (
        <small>
          Showing the {top.length} busiest of {groups.length} links. All returned socket pairs are searchable below.
        </small>
      )}
    </section>
  );
}
