// @ts-check
import { useId, useState } from "react";
import { ModalDialog } from "../../components/ModalDialog.jsx";
import { sanitizeWorkbenchPayload } from "../../privacy.js";
import { suppressionBody } from "./dispositions.js";

/** @typedef {import("../../generated/ui-api").components["schemas"]["SuppressionRequest"]["scope"]} Scope */

export function SuppressionDialog({ finding, privateView, onClose, onSave }) {
  const titleId = useId();
  const [scope, setScope] = useState(/** @type {Scope} */ ("finding"));
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [entityIndex, setEntityIndex] = useState(0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const entities = Object.entries(/** @type {Record<string, string[]>} */ (finding.entities))
    .flatMap(([type, values]) => values.map((value) => /** @type {[string, string]} */ ([type, value])));
  const visible = privateView ? sanitizeWorkbenchPayload(finding) : finding;

  async function submit(event) {
    event.preventDefault();
    if (saving) return;
    setError("");
    setSaving(true);
    try {
      await onSave(suppressionBody(scope, reason, expiry, entities[entityIndex]));
    } catch (requestError) {
      setError(privateView ? "Could not save the suppression. Check the reason and expiry and try again." : requestError.message);
      setSaving(false);
    }
  }

  return (
    <ModalDialog labelledBy={titleId} onClose={() => { if (!saving) onClose(); }}>
      <div className="modal-head">
        <div>
          <h2 id={titleId}>Mark benign</h2>
          <p>{visible.title}</p>
        </div>
      </div>
      <form className="finding-disposition-form" onSubmit={submit}>
        <label>
          Scope
          <select value={scope} onChange={(event) => setScope(/** @type {Scope} */ (event.target.value))} disabled={saving}>
            <option value="finding">This finding</option>
            <option value="entity" disabled={!entities.length}>This entity across detectors</option>
            <option value="detector_entity" disabled={!entities.length}>This detector and entity</option>
          </select>
        </label>
        {scope !== "finding" && (
          <label>
            Entity
            <select value={entityIndex} onChange={(event) => setEntityIndex(Number(event.target.value))} disabled={saving}>
              {entities.map(([type, value], index) => (
                <option key={JSON.stringify([type, value])} value={index}>
                  {type} · {privateView ? sanitizeWorkbenchPayload({ value }).value : value}
                </option>
              ))}
            </select>
          </label>
        )}
        <label>
          Reason
          <textarea value={reason} onChange={(event) => setReason(event.target.value)} required maxLength={2000} rows={3} disabled={saving} />
        </label>
        <label>
          Expires (optional, local time)
          <input type="datetime-local" value={expiry} onChange={(event) => setExpiry(event.target.value)} disabled={saving} />
        </label>
        {error && <p className="error-notice" role="alert">{error}</p>}
        <div className="modal-actions">
          <button type="button" className="button secondary" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="button primary" disabled={saving}>{saving ? "Saving…" : "Mark benign"}</button>
        </div>
      </form>
    </ModalDialog>
  );
}
