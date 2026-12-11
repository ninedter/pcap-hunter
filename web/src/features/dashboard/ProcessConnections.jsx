// @ts-check
import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowsLeftRight, PlugsConnected } from "@phosphor-icons/react";
import { responseJson } from "../../workbench.js";
import { LineageDialog } from "../investigate/LineageDialog.jsx";
import { ProcessGraphMap } from "./processGraph/ProcessGraphMap.jsx";
import { capturePairLinks, rowKeysForSelection, selectedLinks } from "./processGraph/model.js";
import { pluralNoun } from "../../lib/plural.js";
import "./processConnections.css";

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiCapturePairs"]} Comparison */
/** @typedef {import("../../generated/ui-api").components["schemas"]["SocketPair"]} SocketPair */

function address(endpoint) {
  return endpoint.ip.includes(":") ? `[${endpoint.ip}]:${endpoint.port}` : `${endpoint.ip}:${endpoint.port}`;
}

function socketKey(protocol, first, second) {
  return JSON.stringify([protocol, ...[first, second].sort()]);
}

/** Full label path of a hierarchy node, machine first. */
function nodePath(hierarchy, id) {
  const labels = [];
  for (let node = hierarchy.nodes.get(id); node; node = node.parent ? hierarchy.nodes.get(node.parent) : undefined)
    labels.unshift(node.label);
  return labels.join(" › ");
}

/** The deepest hierarchy node that every id is, or sits under. */
function commonAncestor(hierarchy, ids) {
  let shared = null;
  for (const id of ids) {
    const path = [];
    for (let node = hierarchy.nodes.get(id); node; node = node.parent ? hierarchy.nodes.get(node.parent) : undefined)
      path.unshift(node.id);
    if (!shared) shared = path;
    let depth = 0;
    while (depth < shared.length && shared[depth] === path[depth]) depth += 1;
    shared = shared.slice(0, depth);
  }
  return shared?.at(-1);
}

/** Name a selected link by the deepest ends its shown links share, so it keeps one name when expanding splits it. */
function selectionLabel(hierarchy, graph, selection) {
  if (selection.kind === "node") return nodePath(hierarchy, selection.id);
  const shown = selectedLinks(graph, selection);
  if (!shown.length) return "";
  const source = commonAncestor(hierarchy, shown.map((link) => link.source));
  const target = commonAncestor(hierarchy, shown.map((link) => link.target));
  return `${nodePath(hierarchy, source)} ↔ ${nodePath(hierarchy, target)}`;
}

const keyFor = (row) => socketKey(row.transport, address(row.endpoints[0]), address(row.endpoints[1]));

/** Read the capture-time lsof client observations. An exact PCAP socket/PID anchors each attachment. */
export function readSocketLog(document, rows, side, digest) {
  if (document?.capture_sha256 && document.capture_sha256 !== digest)
    throw new Error("This log belongs to a different capture.");
  if (!Array.isArray(document?.clients) || document.clients.length > 10000)
    throw new Error("Choose a client socket observation JSON file.");
  const allowed = new Map(rows.map((row) => [keyFor(row), row]));
  const sockets = new Map();
  let anchored = false;
  for (const client of document.clients) {
    if (!Array.isArray(client?.socket)) continue;
    for (const entry of client.socket) {
      if (!Array.isArray(entry) || entry.length !== 4) continue;
      const [name, id, protocol, path] = entry;
      const pid = Number(id);
      if (
        !Number.isSafeInteger(pid) ||
        pid <= 0 ||
        pid !== Number(client.pid) ||
        typeof path !== "string" ||
        typeof name !== "string" ||
        !name ||
        name.length > 256 ||
        /[\x00-\x1f]/.test(name)
      )
        continue;
      const parts = path.split("->");
      if (parts.length !== 2) continue;
      const key = socketKey(protocol, parts[0], parts[1]);
      const row = allowed.get(key);
      if (!row) continue;
      const existing = sockets.get(key);
      if (sockets.has(key) && (existing?.pid !== pid || existing?.name !== name)) sockets.set(key, null);
      else sockets.set(key, { pid, name });
    }
  }
  for (const [key, record] of sockets) {
    if (record && allowed.get(key).examples.some((e) => e[side]?.pid === record.pid && e[side]?.name === record.name))
      anchored = true;
  }
  if (!anchored) throw new Error("No socket, PID and process name in this log match the selected capture.");
  return sockets;
}

function processLabel(owner, uncertain, socket) {
  if (uncertain) return { name: "Unresolved candidates", pid: "", basis: "Capture" };
  if (owner) {
    if (owner.name) return { name: owner.name, pid: owner.pid, basis: "Capture" };
    if (socket?.pid === owner.pid)
      return { name: socket.name, pid: owner.pid, basis: "PID in capture · name from socket log" };
    return { name: "Name unavailable", pid: owner.pid, basis: "Capture" };
  }
  return socket
    ? { ...socket, basis: "Socket log only" }
    : { name: "Owner unavailable", pid: "", basis: "No exclusive process observation" };
}

function LogInput({ label, onLoad, attached, onClear }) {
  return (
    <div className="pair-log">
      <label>
        {label}
        <input
          type="file"
          accept=".json,application/json"
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (file) onLoad(file);
          }}
        />
      </label>
      {attached && (
        <button className="text-button" onClick={onClear}>
          Remove log
        </button>
      )}
    </div>
  );
}

function socketPairs(count) {
  return `${count} socket pair${count === 1 ? "" : "s"}`;
}

function Results({ result, left, right }) {
  const [query, setQuery] = useState("");
  const [selection, setSelection] = useState(null);
  const [shape, setShape] = useState(null);
  const [protocol, setProtocol] = useState("All");
  const [selected, setSelected] = useState("");
  const [page, setPage] = useState(0);
  const [logs, setLogs] = useState({ left: null, right: null });
  const [error, setError] = useState("");
  const [frame, setFrame] = useState(null);
  async function attach(file, side) {
    try {
      if (file.size > 1024 * 1024) throw new Error("Choose a socket log under 1 MiB.");
      const log = readSocketLog(JSON.parse(await file.text()), result.rows, side, result[side + "_sha256"]);
      setLogs((old) => ({ ...old, [side]: log }));
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not read socket log.");
    }
  }
  const ownerFor = useCallback(
    (row, ex, side) => processLabel(ex[side], ex[side + "_uncertain"], logs[side]?.get(keyFor(row))),
    [logs],
  );
  const machines = useMemo(
    () => [
      { id: left.id, name: left.name },
      { id: right.id, name: right.name },
    ],
    [left.id, left.name, right.id, right.name],
  );
  const links = useMemo(() => capturePairLinks(result, machines, ownerFor, keyFor), [result, machines, ownerFor]);
  const onHierarchy = useCallback((hierarchy, graph) => setShape({ hierarchy, graph }), []);
  const onSelect = (next) => {
    setSelection(next);
    setPage(0);
  };
  const allowed = useMemo(
    () => (selection && shape ? rowKeysForSelection(shape.hierarchy, shape.graph, links, selection) : null),
    [selection, shape, links],
  );
  const selectionText = selection && shape ? selectionLabel(shape.hierarchy, shape.graph, selection) : "";
  const visible = result.rows.filter((row) => {
    if (allowed && !allowed.has(keyFor(row))) return false;
    if (protocol !== "All" && row.transport !== protocol) return false;
    const values = row.endpoints.map(address);
    for (const ex of row.examples)
      for (const side of ["left", "right"]) {
        const proc = ownerFor(row, ex, side);
        values.push(proc.name, String(proc.pid));
      }
    return values.join(" ").toLowerCase().includes(query.trim().toLowerCase());
  });
  const index = Math.min(page, Math.max(0, Math.ceil(visible.length / 6) - 1));
  const shown = visible.slice(index * 6, index * 6 + 6);
  const current = shown.find((row) => keyFor(row) === selected) || shown[0];
  function ownerCard(row, ex, side) {
    const owner = ownerFor(row, ex, side);
    const item = side === "left" ? left : right;
    const number = ex[side + "_frame"];
    const leftLocal = row.left_local === 0 || row.left_local === 1 ? row.left_local : null;
    const local = leftLocal === null || side === "left" ? leftLocal : 1 - leftLocal;
    const basis =
      row.local_basis === "direction"
        ? " (from packet direction)"
        : row.local_basis === "prominence"
          ? " (inferred from capture traffic)"
          : "";
    return (
      <div className="pair-owner">
        <small>{item.name}</small>
        <strong>{owner.name}</strong>
        {owner.pid && <span>PID {owner.pid}</span>}
        <span>
          {local === null ? "Local socket not attributed" : `Local socket ${address(row.endpoints[local])}${basis}`}
        </span>
        <span>{owner.basis}</span>
        <button
          type="button"
          className="text-button"
          onClick={() => setFrame({ id: item.id, name: item.name, number, hash: result[side + "_sha256"] })}
        >
          Frame {number}
        </button>
      </div>
    );
  }
  return (
    <>
      <div className="pair-metrics">
        <span>
          <strong>{result.total}</strong> {pluralNoun(result.total, "socket pair")}
        </span>
        <span>
          <strong>{result.paired_total}</strong> with both PIDs in captures
        </span>
        <span>
          <strong>{result.matched}</strong> unique matching {pluralNoun(result.matched, "packet")}
        </span>
      </div>
      {result.partial && <p role="status">Saved frame or process coverage is partial.</p>}
      {result.rows.length < result.total && <p>Showing the {result.rows.length} {pluralNoun(result.rows.length, "busiest socket pair")}.</p>}
      {!result.total ? (
        <p role="status">
          No unique matching TCP or UDP packets within {result.clock_window_seconds} {pluralNoun(result.clock_window_seconds, "second")}. Check the capture windows,
          link types and saved frame coverage.
        </p>
      ) : (
        <>
          <ProcessGraphMap
            machines={machines}
            links={links}
            selection={selection}
            onSelect={onSelect}
            onHierarchy={onHierarchy}
          />
          {selectionText && (
            <p className="pair-selection" role="status">
              Map selection: {selectionText} · {socketPairs(allowed.size)}
              <button type="button" className="text-button" onClick={() => onSelect(null)}>
                Clear
              </button>
            </p>
          )}
          <div className="pair-filters">
            <input
              aria-label="Filter process connections"
              placeholder="Find process, PID, IP or port"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(0);
              }}
            />
            <label>
              Transport{" "}
              <select
                value={protocol}
                onChange={(e) => {
                  setProtocol(e.target.value);
                  setPage(0);
                }}
              >
                {["All", "TCP", "UDP"].map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </select>
            </label>
          </div>
          <div className="pair-layout">
            <div className="pair-inventory" aria-label="Matching socket pairs">
              {shown.map((row) => {
                const ex = row.examples[0];
                return (
                  <button
                    key={keyFor(row)}
                    className="pair-row"
                    type="button"
                    aria-pressed={current === row}
                    onClick={() => setSelected(keyFor(row))}
                  >
                    <strong>
                      {ownerFor(row, ex, "left").name} ↔ {ownerFor(row, ex, "right").name}
                    </strong>
                    <span>
                      {row.transport} · {row.endpoints.map(address).join(" ↔ ")}
                    </span>
                  </button>
                );
              })}
              {!shown.length && <p>No socket pairs match this filter.</p>}
              {visible.length > 6 && (
                <div className="pair-pages">
                  <button className="text-button" disabled={!index} onClick={() => setPage(index - 1)}>
                    Previous
                  </button>
                  <span>
                    {index + 1} / {Math.ceil(visible.length / 6)}
                  </span>
                  <button
                    className="text-button"
                    disabled={(index + 1) * 6 >= visible.length}
                    onClick={() => setPage(index + 1)}
                  >
                    Next
                  </button>
                </div>
              )}
            </div>
            {current && (
              <section className="pair-detail" aria-label="Selected process connection">
                <h3>{current.transport} connection evidence</h3>
                <p className="pair-address">{current.endpoints.map(address).join(" ↔ ")}</p>
                <p>
                  {current.paired} of {current.matched} {pluralNoun(current.matched, "matching packet")} {current.paired === 1 ? "carries" : "carry"} a PID in both captures.
                </p>
                {current.examples.map((ex) => (
                  <div className="pair-diagram" key={ex.left_frame}>
                    {ownerCard(current, ex, "left")}
                    <ArrowsLeftRight size={24} aria-label="Matching packet" />
                    {ownerCard(current, ex, "right")}
                  </div>
                ))}
                {current.examples_total > current.examples.length && (
                  <p>
                    Showing {current.examples.length} of {current.examples_total} process combinations.
                  </p>
                )}
              </section>
            )}
          </div>
          <details className="pair-logs">
            <summary>Attach capture-time socket logs</summary>
            <p>Choose a JSON client socket log for its capture. Log-only names and PIDs are labeled separately.</p>
            {["left", "right"].map((side) => (
              <LogInput
                key={side}
                label={(side === "left" ? left : right).name}
                attached={logs[side]}
                onLoad={(file) => attach(file, side)}
                onClear={() => setLogs((old) => ({ ...old, [side]: null }))}
              />
            ))}
            {error && <p role="alert">{error}</p>}
          </details>
        </>
      )}
      {frame && (
        <LineageDialog
          analysisId={frame.id}
          captureHash={frame.hash}
          record={{ frames: [frame.number] }}
          onClose={() => setFrame(null)}
        >
          <p>
            {frame.name} · frame {frame.number}
          </p>
        </LineageDialog>
      )}
    </>
  );
}

function Compare({ item }) {
  const [leftId, setLeft] = useState(item.analyses[0]?.id || "");
  const [rightId, setRight] = useState(item.analyses[1]?.id || "");
  const [attempt, setAttempt] = useState(0);
  const [reply, setReply] = useState(/** @type {{key:string, data?:Comparison, error?:string} | null} */ (null));
  const key = JSON.stringify([item.id, leftId, rightId, attempt]);
  useEffect(() => {
    if (!leftId || !rightId || leftId === rightId) return;
    const ctrl = new AbortController();
    const params = new URLSearchParams({ left_id: leftId, right_id: rightId });
    fetch(`/api/ui/cases/${encodeURIComponent(item.id)}/process-connections?${params}`, {
      signal: ctrl.signal,
      cache: "no-store",
    })
      .then(responseJson)
      .then((data) => {
        if (!ctrl.signal.aborted) setReply({ key, data });
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) setReply({ key, error: e.message });
      });
    return () => ctrl.abort();
  }, [key, leftId, rightId, item.id]);
  const left = item.analyses.find((a) => a.id === leftId),
    right = item.analyses.find((a) => a.id === rightId);
  const response = reply?.key === key ? reply : null;
  return (
    <>
      <div className="pair-selectors">
        {[
          { id: leftId, set: setLeft, label: "First capture" },
          { id: rightId, set: setRight, label: "Second capture" },
        ].map(({ id, set, label }) => (
          <label key={label}>
            {label}
            <select value={id} onChange={(e) => set(e.target.value)}>
              {item.analyses.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>
      {leftId === rightId ? (
        <p role="status">Select two different endpoint captures.</p>
      ) : response?.error ? (
        <p role="alert">
          {response.error}{" "}
          <button className="text-button" onClick={() => setAttempt((v) => v + 1)}>
            Retry
          </button>
        </p>
      ) : !response ? (
        <p role="status">Matching captured packets…</p>
      ) : (
        <Results key={key} result={response.data} left={left} right={right} />
      )}
    </>
  );
}

export function ProcessConnections({ item, privateView }) {
  return (
    <section className="process-connections dashboard-view-target" id="process-connections" tabIndex={-1}>
      <h2>
        <PlugsConnected size={22} /> Cross-host process connections
      </h2>
      {privateView ? (
        <p>Process identities are hidden in privacy view.</p>
      ) : !item || item.analyses.length < 2 ? (
        <p>Upload two endpoint PCAPNG captures together in Analyze to compare their processes here.</p>
      ) : (
        <>
          <p>
            Choose captures taken on separate endpoints. Each link uses matching packet bytes and shows the process
            observed by each recorder.
          </p>
          <Compare key={JSON.stringify([item.id, ...item.analyses.map((a) => a.id)])} item={item} />
        </>
      )}
    </section>
  );
}
