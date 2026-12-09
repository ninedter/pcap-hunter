// @ts-check
import { useMemo, useState } from "react";
import { FrameCandidateDetails } from "./FrameCandidateDetails.jsx";
import { LineageDialog } from "./LineageDialog.jsx";

/** @typedef {import("../../generated/ui-api").components["schemas"]["FlowRecord"]} FlowRecord */
const labels = { only: "Only selected process", shared: "Shared candidates", unknown: "Exclusivity unknown" };
const previewCount = 4;

/** @param {FlowRecord} flow */
function frameEvidence(flow) {
  const observations = flow.processes || [];
  const selected = new Set(flow.matching_process_indices || []);
  /** @type {Map<number, number[]>} */
  const byFrame = new Map();
  for (const index of selected) {
    for (const number of observations[index]?.frames || []) byFrame.set(number, []);
  }
  observations.forEach((obs, index) => {
    for (const number of new Set(obs.frames)) byFrame.get(number)?.push(index);
  });
  return [...byFrame.entries()].sort(([a], [b]) => a - b).map(([number, indices]) => {
    const candidates = indices.map(index => ({ ...observations[index], index, selected: selected.has(index) }));
    const sole = candidates.length === 1 && candidates[0].role === "native" && candidates[0].single_frames?.includes(number);
    const basis = candidates.some(proc => !proc.selected) ? "shared" : sole ? "only" : "unknown";
    return { number, candidates, basis };
  });
}

/** @param {{ flow: FlowRecord, recordId?: string, onSelectFlow?: () => void, onNavigate?: (screen: string, state: object, source: {flowId: string, frame: number, index: number}) => void, restore?: {frame: number, index: number}, onDismiss?: () => void }} props */
export function FlowSupportingFrames({ flow, recordId, onSelectFlow, onNavigate, restore, onDismiss }) {
  const frames = useMemo(() => frameEvidence(flow), [flow]);
  const [expanded, setExpanded] = useState(false);
  const [opened, setOpened] = useState(restore?.frame ?? null);
  const frame = frames.find(item => item.number === opened);
  const [inspectedIndex, setInspectedIndex] = useState(restore?.index ?? null);
  const inspected = frame?.candidates.find(proc => proc.index === inspectedIndex);
  const groups = Object.entries(labels).map(([key, label]) => ({
    label, items: frames.filter(item => item.basis === key),
  })).filter(group => group.items.length);
  const sampled = (flow.processes || []).some(proc => proc.count > proc.frames.length);
  return <section className="flow-supporting-frames" aria-label="Supporting frames" aria-describedby={recordId}>
    <h3>Supporting frames <span>({frames.length} retained)</span></h3>
    {groups.map(({ label, items }) => <div className="flow-frame-group" key={label}>
      <span>{label}</span>
      {(expanded ? items : items.slice(0, previewCount)).map(item =>
        <button key={item.number} type="button" className="link-button" aria-haspopup="dialog"
          aria-label={`Frame #${item.number} · ${label}`} onClick={() => { onSelectFlow?.(); setOpened(item.number); }}>#{item.number}</button>)}
    </div>)}
    {groups.some(group => group.items.length > previewCount) &&
      <button type="button" className="text-button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
        {expanded ? "Show fewer frames" : `Show all ${frames.length} frames`}
      </button>}
    {!frames.length && <p>No supporting frame numbers were retained for this selection.</p>}
    {(sampled || flow.processes_truncated) && <p>Process observations for this flow are partial.</p>}
    {frame && <LineageDialog analysisId={flow.analysis_id} captureHash={flow.source_artifact_sha256} record={{ lineage: { frames: [frame.number] } }} onClose={() => { setOpened(null); setInspectedIndex(null); onDismiss?.(); }}>
      <section className="frame-attribution" aria-label="Frame attribution">
        <h3>Frame #{frame.number} · {labels[frame.basis]}</h3>
        <p>{flow.src}{flow.sport != null && ` · ${flow.sport}`} → {flow.dst}{flow.dport != null && ` · ${flow.dport}`} · {flow.proto || "Unknown protocol"}</p>
        <p>{frame.basis === "only" ? "The capture identified the selected process as the sole candidate on this frame."
          : frame.basis === "shared" ? "The capture recorded multiple process candidates on this frame."
          : "The saved annotations do not establish whether the selected process was the only candidate."}</p>
        <ul aria-label="Recorded process candidates">
          {frame.candidates.map(proc => <li key={proc.index}>
            {onNavigate && !proc.selected && frame.basis === "shared" ?
              <button type="button" className="link-button" aria-pressed={inspectedIndex === proc.index}
                onClick={() => setInspectedIndex(current => current === proc.index ? null : proc.index)}>
                {proc.name || "Name unavailable"}{proc.pid != null && ` · PID ${proc.pid}`}
              </button> : <strong>{proc.name || "Name unavailable"}{proc.pid != null && ` · PID ${proc.pid}`}</strong>}
            {proc.selected && (inspected ? " · Flow filter" : " · Selected")}
            {inspected?.index === proc.index && " · Inspecting"}
            <small>{[proc.start_time && `Started ${proc.start_time}`, proc.section != null && `Section ${proc.section}`,
              proc.interface != null && `Interface ${proc.interface}`, proc.role === "darwin" && "Darwin process",
              proc.role === "darwin_effective" && "Darwin effective process"].filter(Boolean).join(" · ")}</small>
          </li>)}
        </ul>
        {inspected && onNavigate && <FrameCandidateDetails key={`${frame.number}-${inspected.index}`}
          flow={flow} frame={frame.number} candidate={inspected} onNavigate={onNavigate} />}
      </section>
    </LineageDialog>}
  </section>;
}
