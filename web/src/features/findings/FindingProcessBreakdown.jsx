// @ts-check
import { useState } from "react";

/** @typedef {import("../../generated/ui-api").components["schemas"]["FindingProcessInstance"]} ProcessInstance */
/** @param {Pick<ProcessInstance, "section" | "interface" | "pid" | "start_time">} instance */
export function processInstanceKey(instance) {
  return JSON.stringify([instance.section, instance.interface, instance.pid, instance.start_time]);
}

/** @param {ProcessInstance[]} instances @param {Set<string>} findingIds */
export function summarizeFindingProcesses(instances, findingIds) {
  return instances.map(instance => {
    const findings = instance.findings.filter(support => findingIds.has(support.finding_id));
    const supported = findings.filter(support => support.frames.length > 0).length;
    return { ...instance, key: processInstanceKey(instance), findings, supported };
  }).filter(row => row.findings.length).sort((a, b) =>
    b.supported - a.supported || b.findings.length - a.findings.length ||
    (a.name || "").localeCompare(b.name || "") || a.pid - b.pid || a.key.localeCompare(b.key));
}

/** @param {{rows: ReturnType<typeof summarizeFindingProcesses>, selectedKey: string, limited: boolean, onSelect: (key: string) => void}} props */
export function FindingProcessBreakdown({ rows, selectedKey, limited, onSelect }) {
  const [showAll, setShowAll] = useState(false);
  const previewCount = 4;
  const selectedIndex = rows.findIndex(row => row.key === selectedKey);
  const shown = showAll ? rows : rows.slice(0, previewCount);
  if (!showAll && selectedIndex >= previewCount) shown[previewCount - 1] = rows[selectedIndex];
  return <div className="findings-overview-block findings-by-process">
    <h3>By process</h3>
    {rows.length ? <ul className="findings-process-list" aria-label="Filter findings by process instance">
      {shown.map(row => {
        const candidates = row.findings.length - row.supported;
        return <li key={row.key}>
          <button type="button" aria-pressed={selectedKey === row.key} onClick={() => onSelect(row.key)}>
            <strong>{row.name || "Name unavailable"} · PID {row.pid}</strong>
            <span className="findings-process-count">{row.findings.length} {row.findings.length === 1 ? "finding" : "findings"}
              {candidates > 0 && (row.supported ? ` · ${candidates} shared only` : " · shared only")}
            </span>
            <span className="findings-process-identity">Started {row.start_time} · Section {row.section} · Interface {row.interface}</span>
          </button>
        </li>;
      })}
    </ul> : <p className="findings-overview-note">No process instance identified on the cited frames for these findings.</p>}
    {rows.length > previewCount && <button type="button" className="text-button" aria-expanded={showAll} onClick={() => setShowAll(!showAll)}>
      {showAll ? "Show fewer processes" : `Show all ${rows.length} processes`}
    </button>}
    {limited && <p className="findings-overview-note">Process breakdown is limited to retained finding evidence.</p>}
  </div>;
}
