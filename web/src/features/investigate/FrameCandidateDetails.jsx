// @ts-check
import { useEffect, useState } from "react";
import { responseJson } from "../../workbench.js";
import { processInstanceKey } from "../findings/FindingProcessBreakdown.jsx";

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiFrameCandidate"]} CandidateDetails */
export function FrameCandidateDetails({ flow, frame, candidate, onNavigate }) {
  const { analysis_id: analysisId, snapshot_id: snapshotId } = flow;
  const [data, setData] = useState(/** @type {CandidateDetails | null} */ (null));
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [allFindings, setAllFindings] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    setError(false);
    const url = `/api/ui/analyses/${encodeURIComponent(analysisId)}/flows/${encodeURIComponent(flow.id)}` +
      `/frames/${frame}/candidates/${candidate.index}?${new URLSearchParams({ snapshot_id: snapshotId })}`;
    fetch(url, { signal: controller.signal, cache: "no-store" }).then(responseJson).then(result => {
      if (!controller.signal.aborted) setData(result);
    }).catch(() => { if (!controller.signal.aborted) setError(true); });
    return () => controller.abort();
  }, [analysisId, snapshotId, flow.id, frame, candidate.index, attempt]);

  const { name, pid, start_time, section, interface: iface } = candidate;
  const label = [name || "Name unavailable", pid != null && `PID ${pid}`].filter(Boolean).join(" · ");
  const scope = { analysisId, snapshotId, instanceKey: data?.instance_key, name, pid, start_time, section, interface: iface };
  const go = (screen, state) => onNavigate(screen, state, { flowId: flow.id, frame, index: candidate.index });
  function openFinding(findingId) {
    go("findings", {
      findingFilters: { analysisId, process: processInstanceKey(candidate) },
      mapFinding: { analysisId, findingId, instanceKey: scope.instanceKey, snapshotId },
    });
  }

  return <section className="frame-candidate-details" aria-label={`Evidence for ${label}`}>
    <h3>{label}</h3>
    {error ? <p role="alert">Could not load this candidate’s evidence. <button type="button" className="link-button" onClick={() => setAttempt(n => n + 1)}>Retry</button></p>
      : !data ? <p role="status">Loading candidate evidence…</p>
      : data.identity !== "resolved" ? <p>{data.identity === "conflict"
        ? "Conflicting executable names were recorded for this lifetime. Only the observation on this frame can be shown."
        : "This observation lacks a verified process lifetime. Only the evidence on this frame can be shown."}</p>
      : <>
        <h4>Related findings</h4>
        {data.findings === null ? <p>Findings from this saved snapshot are unavailable.</p>
          : data.findings.length ? <ul>{(allFindings ? data.findings : data.findings.slice(0, 4)).map(f =>
            <li key={f.id}><button type="button" className="link-button" onClick={() => openFinding(f.id)}>{f.title}</button>
              <small>{f.basis === "direct" ? "Includes sole-candidate evidence" : "Shared-candidate evidence only"}</small></li>)}</ul>
          : <p>No related findings in the retained evidence.</p>}
        {data.findings?.length > 4 && <button type="button" className="link-button" aria-expanded={allFindings} onClick={() => setAllFindings(!allFindings)}>
          {allFindings ? "Show fewer findings" : `Show all ${data.findings.length} findings`}</button>}
        {data.findings_limited && <p>Finding links are limited to retained evidence.</p>}
        <h4>Flow endpoints</h4>
        {data.endpoints.length > 0 && <p>Endpoints observed in either direction.</p>}
        {data.endpoints.length > 0 && <ul>{data.endpoints.map(endpoint => <li key={endpoint.ip}>
          <button type="button" className="link-button" onClick={() => go("investigate", { investigateTab: "raw",
            mapFlows: { analysisId, snapshotId, instanceKey: scope.instanceKey, name: label, startTime: start_time,
              section, interface: iface, endpoint: endpoint.ip },
          })}>{endpoint.ip} · {endpoint.flow_count} matching {endpoint.flow_count === 1 ? "flow" : "flows"}</button>
          {endpoint.candidate_count > 0 && <small>{endpoint.candidate_count === endpoint.flow_count
            ? "No retained frame identifies this process as the sole candidate."
            : `${endpoint.candidate_count} of ${endpoint.flow_count} flows lack sole-candidate evidence.`}</small>}
        </li>)}</ul>}
        {!data.endpoint_count && <p>No endpoints recorded on the matching flows.</p>}
        {data.endpoint_count > data.endpoints.length && <p>{data.endpoints.length} of {data.endpoint_count} flow endpoints shown.</p>}
        <button type="button" className="button secondary" onClick={() => go("dashboard", {mapProcess: scope})}>View destinations on map</button>
        {data.partial && <p>Process observations are partial.</p>}
      </>}
  </section>;
}
