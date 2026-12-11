// @ts-check
import { useId, useState } from "react";
import { ArrowLeft, File, WarningCircle } from "@phosphor-icons/react";
import { isPrivacyMode } from "../../privacy.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { ScrollableDataTable } from "../../components/ScrollableDataTable.jsx";
import { SegmentedTabs, TabPanel } from "../../components/SegmentedTabs.jsx";
import { Notice } from "../../components/Notice.jsx";
import { pluralNoun } from "../../lib/plural.js";

/** Context longer than this wraps to its first lines behind a toggle; shorter context shows in full. */
const LONG_CONTEXT = 120;

/**
 * An IOC's context. Zeek file provenance can run to hundreds of characters of comma-joined ids,
 * so long text is cut to a few lines with a button that shows all of it. A button rather than a
 * title tooltip, because a tooltip is out of reach by keyboard and on a touch screen; the full text
 * stays in the document either way, so a screen reader reads it all.
 */
function IocContext({ text }) {
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  const value = String(text ?? "");
  if (value.length <= LONG_CONTEXT) return <span className="ioc-context">{value}</span>;
  return (
    <span className="ioc-context">
      <span id={id} className={expanded ? "ioc-context-text" : "ioc-context-text clamped"}>{value}</span>
      <button type="button" className="text-button" aria-expanded={expanded} aria-controls={id} onClick={() => setExpanded((open) => !open)}>
        {expanded ? "Show less" : "Show full context"}
      </button>
    </span>
  );
}

export function CaseDetail({ item, workbench, onBack }) {
  const tabsId = useId();
  const [tab, setTab] = useState("analyses");
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState("");
  const [savingNote, setSavingNote] = useState(false);

  if (!item) {
    return (
      <div className="screen">
        <button type="button" className="back-button" onClick={onBack}>
          <ArrowLeft size={16} /> Back to cases
        </button>
        <Notice>This case is no longer available.</Notice>
      </div>
    );
  }

  const addNote = async () => {
    if (!note.trim()) return;
    setNoteError("");
    setSavingNote(true);
    try {
      await workbench.addNote(item.id, note.trim());
      setNote("");
    } catch (error) {
      setNoteError(error instanceof Error ? error.message : "The note could not be saved. Your text is still in the box.");
    } finally {
      setSavingNote(false);
    }
  };

  const caseEvidence = item.id === workbench.active_case_id ? workbench.dashboard.evidence : [];

  return (
    <div className="screen">
      <button type="button" className="back-button upper-layer-back" onClick={onBack}>
        <ArrowLeft size={16} /> Back to cases
      </button>
      <PageHeading
        title={item.title}
        description={`${item.id} · ${item.status.replaceAll("_", " ")} · ${item.severity} severity · updated ${new Date(item.updated_at).toLocaleString()}`}
      />
      <div className="case-meta">
        <span><strong>{item.analysis_count}</strong> {pluralNoun(item.analysis_count, "capture")}</span>
        <span><strong>{item.ioc_count}</strong> {pluralNoun(item.ioc_count, "IOC")}</span>
        <span><strong>{item.note_count}</strong> {pluralNoun(item.note_count, "note")}</span>
        <span><strong>Tags</strong> {(item.tags || []).join(" · ") || "none"}</span>
      </div>
      <SegmentedTabs
        items={[{ id: "analyses", label: "Analyses" }, { id: "notes", label: "Notes" }, { id: "iocs", label: "IOCs" }]}
        active={tab}
        onChange={setTab}
        label="Case detail"
        idPrefix={tabsId}
      />
      <TabPanel idPrefix={tabsId} id={tab}>
      {tab === "analyses" && (
        <section className="panel">
          <div className="panel-title">
            <div>
              <h2>Saved analyses</h2>
              <p>Every completed upload is autosaved here by the background worker.</p>
            </div>
          </div>
          {item.analyses.map((analysis) => (
            <div className="analysis-row" key={analysis.id}>
              <File size={21} />
              <div>
                <strong>{analysis.name}</strong>
                <span>{analysis.packet_count} {pluralNoun(analysis.packet_count, "packet")} · {analysis.flow_count} {pluralNoun(analysis.flow_count, "flow")} · analyzed {new Date(analysis.analyzed_at).toLocaleString()}</span>
              </div>
              <span>{analysis.ioc_count} {pluralNoun(analysis.ioc_count, "IOC")}</span>
              <button
                type="button"
                className="button secondary"
                disabled={isPrivacyMode(window.location.search)}
                onClick={async () => {
                  await workbench.selectAnalysis(analysis.id);
                  window.location.assign(`/investigate${window.location.search}`);
                }}
              >
                Open in Investigate
              </button>
            </div>
          ))}
          {!item.analyses.length && (
            <div className="empty-state-note">
              <File size={17} />
              <span>No analyses have been added to this case.</span>
            </div>
          )}
        </section>
      )}
      {tab === "notes" && (
        <section className="panel notes-panel">
          <textarea
            value={note}
            onChange={(event) => setNote(event.target.value)}
            placeholder="Add an investigation note…"
            aria-label="Investigation note"
          />
          {noteError && (
            <div className="error-notice" role="alert">
              <WarningCircle size={19} />
              <span>{noteError}</span>
            </div>
          )}
          <button type="button" className="button primary" disabled={!note.trim() || savingNote} onClick={addNote}>
            {savingNote ? "Saving…" : "Add note"}
          </button>
          {item.notes.map((entry) => (
            <div className="note-item" key={entry.id}>
              <strong>{new Date(entry.created_at).toLocaleString()}</strong>
              <p>{entry.content}</p>
            </div>
          ))}
        </section>
      )}
      {tab === "iocs" && (
        <section className="panel table-panel">
          <div className="panel-title compact">
            <div>
              <h2>Case IOCs</h2>
              <p>{caseEvidence.length ? "Evidence from the active analysis." : "Open the active case to view its in-memory evidence inventory."}</p>
            </div>
          </div>
          <ScrollableDataTable className="case-ioc-table" label="Case IOCs">
            <div className="table-row table-head">
              <span>Value</span><span>Type</span><span>Context</span><span>Severity</span><span>Analysis</span>
            </div>
            {caseEvidence.map((entry) => (
              <div className="table-row" key={`${entry.type}-${entry.value}`}>
                <strong>{entry.value}</strong>
                <span>{entry.type}</span>
                <IocContext text={entry.context} />
                <span>{entry.status}</span>
                <span>{entry.source}</span>
              </div>
            ))}
          </ScrollableDataTable>
        </section>
      )}
      </TabPanel>
    </div>
  );
}
