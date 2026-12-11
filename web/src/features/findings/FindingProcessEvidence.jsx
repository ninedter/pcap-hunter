// @ts-check
import { useId } from "react";

/** @param {{label: string, frames: number[], onFrames: (frames: number[]) => void}} props */
export function FrameSet({ label, frames, onFrames }) {
  if (!frames.length) return null;
  const numbers = frames.slice(0, 6).map(n => `#${n}`).join(", ");
  const preview = frames.length > 6 ? `${numbers} (+${frames.length - 6} more)` : numbers;
  return <p>{label}{" · "}
    <button type="button" className="link-button" aria-haspopup="dialog" onClick={() => onFrames(frames)}
      aria-label={`View ${label.toLowerCase()} in packet lineage · ${preview}`}>
      {preview}
    </button>
  </p>;
}

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiFinding"]} Finding */
/** @param {{id: string, links: import("../../generated/ui-api").components["schemas"]["FindingProcessLink"][],
 * byId: Map<string, Finding>, expanded: boolean, onToggle: () => void, onRelated: (target: Finding) => void,
 * onFrames: (frames: number[]) => void}} props */
export function FindingProcessEvidence({ id, links, byId, expanded, onToggle, onRelated, onFrames }) {
  const panelId = useId();
  const names = [...new Set(links.map(link => link.name || `PID ${link.pid}`))];
  return <div className="finding-process-evidence">
    <button type="button" className="text-button" id={`process-evidence-${id}`} aria-expanded={expanded}
      aria-controls={panelId} onClick={onToggle}>
      Related by process · {names.slice(0, 2).join(", ")}{names.length > 2 && ` (+${names.length - 2})`}
    </button>
    <div id={panelId} hidden={!expanded}>
      {expanded && links.map(link => {
        const [here, there] = link.left.finding_id === id ? [link.left, link.right] : [link.right, link.left];
        const target = byId.get(there.finding_id);
        if (!target) return null;
        return <section className="process-finding-pair" key={JSON.stringify([target.id, link.section, link.interface, link.pid, link.start_time, link.name])}>
          <p><strong>{link.name || "Name unavailable"} · PID {link.pid}</strong>
            {" · started "}{link.start_time}{" · section "}{link.section}{" · interface "}{link.interface}</p>
          <p>Also observed on{" "}
            <button type="button" className="link-button" onClick={() => onRelated(target)}>{target.title}</button>
            {target.suppressed && " · suppressed"}
          </p>
          <FrameSet label="This finding’s supporting frames" frames={here.frames} onFrames={onFrames} />
          <FrameSet label="Related finding’s supporting frames" frames={there.frames} onFrames={onFrames} />
          <FrameSet label="This finding’s shared-candidate frames" frames={here.shared_frames} onFrames={onFrames} />
          <FrameSet label="Related finding’s shared-candidate frames" frames={there.shared_frames} onFrames={onFrames} />
          {(here.sampled || there.sampled) && <p>Showing retained packet evidence for this pair.</p>}
        </section>;
      })}
    </div>
  </div>;
}
