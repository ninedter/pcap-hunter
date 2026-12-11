// @ts-check
import { useEffect, useState } from "react";
import { ArrowRight } from "@phosphor-icons/react";
import { responseJson } from "../../workbench.js";

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiDestinationProcesses"]} DestinationProcesses */
const findingBasis = { direct: "Cited frame", shared: "Shared candidate", observed: "Cited observation", related: "Linked by process" };

export function DestinationProcesses({ analysisId, endpoint, protocol, onFlows, onFinding }) {
  const [data, setData] = useState(/** @type {DestinationProcesses | null} */ (null));
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [showAll, setShowAll] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({ endpoint });
    if (protocol) params.set("protocol", protocol);
    setFailed(false);
    fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/destination-processes?${params}`,
      { signal: controller.signal, cache: "no-store" }).then(responseJson).then(payload => {
      if (!controller.signal.aborted) setData(payload);
    }).catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [analysisId, endpoint, protocol, attempt]);
  const processes = data?.processes || [];
  return <>
    <section className="destination-processes" aria-label="Processes on capture host">
      <h3>Processes on capture host</h3>
      {failed ? <p role="alert">Could not load process observations. <button type="button" onClick={() => setAttempt(n => n + 1)}>Retry</button></p>
        : !data ? <p role="status">Loading process observations…</p>
        : !processes.length && <p>No process annotations retained for this traffic.</p>}
      {(showAll ? processes : processes.slice(0, 3)).map(proc => (
        <details key={proc.key}>
          <summary><strong>{proc.name || "Name unavailable"}</strong>{proc.pid != null && ` · PID ${proc.pid}`}
            {proc.role === "darwin_effective" && " · effective process"}</summary>
          <p>{[proc.start_time ? `Started ${proc.start_time}` : "Start time unavailable", proc.section != null && `section ${proc.section}`,
            proc.interface != null && `interface ${proc.interface}`].filter(Boolean).join(" · ")}</p>
          <button type="button" onClick={() => onFlows({ endpoint, protocol, snapshotId: data.snapshot_id,
            processKey: proc.key, name: proc.name || (proc.pid == null ? "Name unavailable" : `PID ${proc.pid}`) })}>
            {proc.flow_count === 1 ? "Open 1 matching flow" : `Open ${proc.flow_count} matching flows`}
          </button>
          {proc.findings.length ? <ul aria-label="Related findings">{proc.findings.map(f =>
            <li key={f.id}><span>{findingBasis[f.basis]} · </span><button type="button" onClick={() => onFinding(f.id)}>{f.title}</button></li>
          )}</ul> : <p>No finding linked by retained frames.</p>}
        </details>
      ))}
      {processes.length > 3 && <button type="button" aria-expanded={showAll} onClick={() => setShowAll(!showAll)}>
        {showAll ? "Show fewer processes" : `Show all ${processes.length} process observations`}
      </button>}
      {data?.partial && <p>Process coverage is partial.</p>}
      {data?.findings_limited && <p>Finding links are limited for this capture.</p>}
    </section>
    <button type="button" className="button secondary full" onClick={() => onFlows({ endpoint, protocol, snapshotId: data?.snapshot_id })}>
      Open matching flows <ArrowRight size={16} />
    </button>
  </>;
}
