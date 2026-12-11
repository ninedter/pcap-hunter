// @ts-check
import { useEffect, useId, useState } from "react";
import { X } from "@phosphor-icons/react";
import { ModalDialog } from "../../components/ModalDialog.jsx";
import { defangReportText } from "../../defangReport.js";
import { loadCitedEvidence } from "./citedEvidence.js";
import { pluralNoun } from "../../lib/plural.js";
import "./reportClaims.css";

/** @typedef {import("../../generated/ui-api").components["schemas"]["CitedReport"]} CitedReport */
/** @typedef {import("../../generated/ui-api").components["schemas"]["Citation"]} Citation */
/** @typedef {Awaited<ReturnType<typeof loadCitedEvidence>>} EvidenceDetail */

function CitationDialog({ analysisId, snapshotId, citation, onClose }) {
  const titleId = useId();
  const [record, setRecord] = useState(/** @type {EvidenceDetail | null} */ (null));
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    loadCitedEvidence(analysisId, snapshotId, citation.id, controller.signal)
      .then((loaded) => { if (!controller.signal.aborted) setRecord(loaded); })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [analysisId, snapshotId, citation.id]);

  return (
    <ModalDialog labelledBy={titleId} className="report-citation-dialog" onClose={onClose}>
      <div className="modal-head">
        <div>
          <h2 id={titleId}>Cited evidence</h2>
          <p>{defangReportText(citation.value)} · {citation.type}</p>
        </div>
        <button type="button" className="icon-button" aria-label="Close cited evidence" onClick={onClose}>
          <X size={20} aria-hidden="true" />
        </button>
      </div>
      {failed && <p className="error-notice" role="alert">The cited evidence could not be loaded.</p>}
      {!record && !failed && <p role="status">Loading cited evidence…</p>}
      {record && (
        <div className="evidence-detail">
          <pre>{JSON.stringify(record, null, 2)}</pre>
        </div>
      )}
    </ModalDialog>
  );
}

/** @param {{report: CitedReport, analysisId?: string | null, privacyMode: boolean}} props */
export function ReportClaims({ report, analysisId, privacyMode }) {
  const titleId = useId();
  const [citation, setCitation] = useState(/** @type {Citation | null} */ (null));
  const outcome = {
    resolved: "Evidence citations resolved",
    insufficient_evidence: "Insufficient evidence",
    fallback: "AI claims unavailable",
  }[report.outcome];

  return (
    <section className="report-claims" aria-labelledby={titleId}>
      <h3 id={titleId}>AI claims</h3>
      <p>{outcome}{report.dropped_claims > 0 ? ` · ${report.dropped_claims} ${pluralNoun(report.dropped_claims, "claim")} omitted due to unknown citations` : ""}</p>
      {privacyMode && report.claims.length > 0 && <p>Claim statements and citation details are hidden in privacy view.</p>}
      {!privacyMode && report.claims.length > 0 && (
        <ol className="report-claim-list">
          {report.claims.map((claim, index) => (
            <li key={index}>
              <strong>{defangReportText(claim.statement)}</strong>
              <div>Severity {claim.severity} · Confidence {claim.confidence}
                {claim.techniques.length > 0 && ` · ATT&CK ${claim.techniques.join(", ")}`}
              </div>
              <ul className="report-citations" aria-label="Evidence citations">
                {claim.evidence.map((item) => (
                  <li key={item.id}>
                    <button type="button" className="button secondary" disabled={!analysisId} onClick={() => setCitation(item)}>
                      {defangReportText(item.value) || item.type} · <code>{item.id}</code>
                    </button>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ol>
      )}
      {citation && analysisId && !privacyMode && (
        <CitationDialog
          analysisId={analysisId}
          snapshotId={report.snapshot_id}
          citation={citation}
          onClose={() => setCitation(null)}
        />
      )}
    </section>
  );
}
