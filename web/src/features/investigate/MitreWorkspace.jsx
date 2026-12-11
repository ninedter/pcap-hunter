// @ts-check
import { useId, useState } from "react";
import { CheckCircle, WarningCircle, X } from "@phosphor-icons/react";
import { STAGE_COVERAGE_LABELS, buildStageCoverage } from "../../progress.js";
import { buildAttackNavigatorLayer } from "../../uiActions.js";
import { downloadText } from "../../lib/download.js";
import { SegmentedTabs, TabPanel } from "../../components/SegmentedTabs.jsx";
import { ScrollableDataTable } from "../../components/ScrollableDataTable.jsx";
import { ExportCards } from "../../components/ExportCards.jsx";

export function MitreWorkspace({ data, initialView = "findings" }) {
  const tabsId = useId();
  const [view, setView] = useState(["findings", "coverage", "export"].includes(initialView) ? initialView : "findings");
  const [selectedTechnique, setSelectedTechnique] = useState(/** @type {any} */ (null));
  const mapping = data.attack_mapping || {};
  const techniques = Array.isArray(mapping.techniques) ? mapping.techniques : [];
  const tactics = Object.keys(mapping.tactics_summary || {});
  const stageCoverage = buildStageCoverage(data.stages);
  const visibilityGaps = stageCoverage.filter((item) => item.gap).length;

  const exportActions = [
    {
      title: "ATT&CK Navigator layer",
      copy: "Download a Navigator-compatible layer with confidence scores, evidence, and limitations.",
      label: "Download",
      action: () => downloadText("pcap-hunter-attack-navigator.json", JSON.stringify(buildAttackNavigatorLayer(mapping), null, 2), "application/json"),
    },
    {
      title: "Technique evidence JSON",
      copy: "Export every network hypothesis with its supporting evidence and analyst caveats.",
      label: "Download",
      action: () => downloadText("pcap-hunter-attack-evidence.json", JSON.stringify(mapping, null, 2), "application/json"),
    },
  ];

  return (
    <div className="workspace-stack">
      <div className="scope-banner">
        <WarningCircle size={21} />
        <div>
          <strong>Network evidence creates ATT&CK hypotheses, not proof of endpoint execution.</strong>
          <span>Validate raw flows and endpoint telemetry before confirming a technique.</span>
        </div>
      </div>
      <div className="metric-grid five">
        <article><strong>{techniques.length}</strong><span>Hypotheses</span></article>
        <article><strong>{tactics.length}</strong><span>Tactics</span></article>
        <article><strong>{visibilityGaps}</strong><span>Visibility gaps</span></article>
        <article><strong>{data.flows}</strong><span>Parsed flows</span></article>
        <article><strong>{String(mapping.overall_severity || "low").toUpperCase()}</strong><span>Mapping severity</span></article>
      </div>
      <SegmentedTabs
        items={[{ id: "findings", label: "Findings" }, { id: "coverage", label: "Coverage & gaps" }, { id: "export", label: "Exports" }]}
        active={view}
        onChange={(next) => { setView(next); setSelectedTechnique(null); }}
        label="MITRE view"
        idPrefix={tabsId}
      />
      <TabPanel idPrefix={tabsId} id={view}>
      {view === "findings" && (
        <section className="panel table-panel">
          <ScrollableDataTable className="mitre-table" label="MITRE ATT&CK hypotheses" hasRowButtons={techniques.length > 0}>
            <div className="table-row table-head">
              <span>ID</span><span>Technique</span><span>Tactic</span><span>Confidence</span><span>Disposition</span>
            </div>
            {techniques.length ? techniques.map((item, index) => {
              const id = item.technique_id || item.id || `Hypothesis ${index + 1}`;
              const confidence = Number(item.confidence || item.score || 0);
              return (
                <button
                  type="button"
                  className="table-row"
                  key={id}
                  onClick={() => setSelectedTechnique(item)}
                  aria-expanded={selectedTechnique === item}
                >
                  <strong>{id}</strong>
                  <span>{item.technique_name || item.name || "Mapped network behavior"}</span>
                  <span>{item.tactic || item.tactic_name || "Unspecified"}</span>
                  <span>{Math.round(confidence * (confidence <= 1 ? 100 : 1))}%</span>
                  <span>{item.disposition || "Unreviewed"}</span>
                </button>
              );
            }) : (
              <div className="empty-state-note">
                <CheckCircle size={17} weight="fill" />
                <span>No ATT&CK hypotheses were produced for this analysis.</span>
              </div>
            )}
          </ScrollableDataTable>
          {selectedTechnique && (
            <div className="technique-detail" role="region" aria-live="polite">
              <div className="technique-detail-head">
                <div>
                  <span className="eyebrow">ATT&CK hypothesis</span>
                  <h3>{selectedTechnique.technique_id || selectedTechnique.id} · {selectedTechnique.technique_name || selectedTechnique.name}</h3>
                  <p>{selectedTechnique.tactic || selectedTechnique.tactic_name || "Unspecified tactic"} · {selectedTechnique.data_components?.join(" · ") || "Network evidence"}</p>
                </div>
                <button type="button" className="icon-button" onClick={() => setSelectedTechnique(null)} aria-label="Close technique details">
                  <X size={18} />
                </button>
              </div>
              <div className="technique-detail-grid">
                <div>
                  <strong>Supporting evidence</strong>
                  <ul>{(selectedTechnique.evidence || ["No supporting evidence text was recorded."]).map((item, index) => <li key={`${item}-${index}`}>{item}</li>)}</ul>
                </div>
                <div>
                  <strong>Limitations</strong>
                  <ul>{(selectedTechnique.limitations || ["No limitations were recorded."]).map((item, index) => <li key={`${item}-${index}`}>{item}</li>)}</ul>
                </div>
              </div>
              {selectedTechnique.references?.length > 0 && (
                <div className="technique-references">
                  <strong>References</strong>
                  {selectedTechnique.references.map((item) => <a href={item} target="_blank" rel="noreferrer" key={item}>{item}</a>)}
                </div>
              )}
            </div>
          )}
        </section>
      )}
      {view === "coverage" && (
        <section className="panel">
          <div className="panel-title">
            <div>
              <h2>Capture profile & detector coverage</h2>
              <p>Unavailable stages are shown as visibility gaps, never clean results.</p>
            </div>
          </div>
          <div className="coverage-list">
            {stageCoverage.map((item) => (
              <div key={item.key} className={`coverage-${item.status}`}>
                <span>{item.status === "available" ? <CheckCircle size={17} weight="fill" /> : <WarningCircle size={17} />}{item.label}</span>
                <strong>{STAGE_COVERAGE_LABELS[item.status]}</strong>
              </div>
            ))}
          </div>
        </section>
      )}
      {view === "export" && <ExportCards items={exportActions} />}
      </TabPanel>
    </div>
  );
}
