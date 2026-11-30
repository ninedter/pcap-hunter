// @ts-check
import { useEffect, useId, useRef, useState } from "react";
import { isPrivacyMode, sanitizeWorkbenchPayload } from "../../privacy.js";
import { lineageQueryFromRecord } from "../../lib/lineage.js";
import { responseJson } from "../../workbench.js";
import { LineageDialog } from "../investigate/LineageDialog.jsx";
import { findingPath } from "./dispositions.js";
import { SuppressionDialog } from "./SuppressionDialog.jsx";

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiFinding"]} Finding */
/** @typedef {import("../../generated/ui-api").components["schemas"]["UiFindingsResponse"]} FindingsResponse */

export function DetectorFindings({ analysisId }) {
  const headingId = useId();
  const filterRef = useRef(/** @type {HTMLSelectElement | null} */ (null));
  const [findings, setFindings] = useState(/** @type {Finding[]} */ ([]));
  const [filter, setFilter] = useState("all");
  const [selected, setSelected] = useState(/** @type {Finding | null} */ (null));
  const [lineage, setLineage] = useState(/** @type {Finding | null} */ (null));
  const [revision, setRevision] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const privateView = isPrivacyMode(window.location.search);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError("");
    fetch(findingPath(analysisId), { cache: "no-store", signal: controller.signal })
      .then(responseJson)
      .then((/** @type {FindingsResponse} */ payload) => {
        if (!controller.signal.aborted) setFindings(payload.findings);
      })
      .catch(() => {
        if (!controller.signal.aborted) setError("Could not load detector findings.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [analysisId, revision]);

  async function save(body) {
    await responseJson(await fetch(findingPath(analysisId, selected.id), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }));
    setSelected(null);
    setNotice("Finding marked benign.");
    setRevision((value) => value + 1);
    requestAnimationFrame(() => filterRef.current?.focus());
  }

  const visible = findings.filter((finding) => filter === "all" || finding.suppressed === (filter === "suppressed"));

  return (
    <section className="panel detector-findings" aria-labelledby={headingId} aria-busy={loading}>
      <div className="detector-findings-head">
        <h2 id={headingId}>Detector findings</h2>
        <label>
          Status
          <select ref={filterRef} value={filter} onChange={(event) => setFilter(event.target.value)}>
            <option value="all">All findings</option>
            <option value="active">Active</option>
            <option value="suppressed">Suppressed</option>
          </select>
        </label>
      </div>
      <div role="status">{notice}</div>
      {loading && <p>Loading findings…</p>}
      {error && (
        <div className="error-notice" role="alert">
          {error} <button type="button" className="text-button" onClick={() => setRevision((value) => value + 1)}>Retry</button>
        </div>
      )}
      {!loading && !error && !visible.length && <p>{filter === "all" ? "No detector findings." : `No ${filter} findings.`}</p>}
      {!loading && !error && visible.map((finding) => {
        const item = privateView ? sanitizeWorkbenchPayload(finding) : finding;
        return (
          <article className="detector-finding" key={finding.id}>
            <div>
              <h3>{item.title}</h3>
              <p className="detector-finding-meta">{item.severity} · {item.detector}</p>
              <p>{item.summary}</p>
              {item.suppressed && (
                <p><strong>Suppressed</strong>{item.suppression_reason && (privateView ? " · Reason hidden in privacy view" : ` · ${item.suppression_reason}`)}</p>
              )}
            </div>
            <div className="field-actions">
              {!privateView && lineageQueryFromRecord(finding) && (
                <button type="button" className="button secondary" aria-haspopup="dialog" onClick={() => setLineage(finding)}>Packet lineage</button>
              )}
              {!item.suppressed && <button type="button" className="button secondary" aria-label={`Mark benign: ${item.title}`} onClick={() => { setNotice(""); setSelected(finding); }}>Mark benign</button>}
            </div>
          </article>
        );
      })}
      {selected && (
        <SuppressionDialog finding={selected} privateView={privateView} onClose={() => setSelected(null)} onSave={save} />
      )}
      {!privateView && lineage && <LineageDialog analysisId={analysisId} record={lineage} onClose={() => setLineage(null)} />}
    </section>
  );
}
