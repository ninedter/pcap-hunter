// @ts-check
import { useEffect, useState } from "react";
import { GlobeHemisphereWest, WarningCircle, X } from "@phosphor-icons/react";
import { ModalDialog } from "../../components/ModalDialog.jsx";
import { Notice } from "../../components/Notice.jsx";

function firstWhoisValue(value) {
  if (Array.isArray(value)) return value.filter(Boolean).join(", ") || "Not available";
  return value || "Not available";
}

export function WhoisDialog({ indicator, lookupWhois, onClose }) {
  const [result, setResult] = useState(/** @type {any} */ (null));
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    setResult(null);
    setError("");
    lookupWhois(indicator.value)
      .then((payload) => { if (active) setResult(payload); })
      .catch((requestError) => { if (active) setError(requestError instanceof Error ? requestError.message : String(requestError)); });
    return () => { active = false; };
  }, [indicator.value, lookupWhois]);

  const record = result?.record || {};
  const fields = [
    ["Registrar / network", record.registrar || record.name],
    ["Organization", record.org || record.organization],
    ["Registrant", record.registrant || record.registrant_name || record.name],
    ["Country", record.country],
    ["Created", record.creation_date || record.created],
    ["Updated", record.updated_date || record.last_changed],
    ["Expires", record.expiration_date],
    ["Status", record.status],
    ["Email", record.emails || record.email],
    ["Name servers", record.name_servers],
  ];

  return (
    <ModalDialog labelledBy="whois-title" className="whois-modal" onClose={onClose}>
      <div className="modal-head">
        <div>
          <span className="eyebrow">WHOIS / RDAP lookup</span>
          <h2 id="whois-title">{indicator.hostname || indicator.value}</h2>
          <p>{indicator.hostname ? `${indicator.value} · reverse DNS result` : `${indicator.type} registration details`}</p>
        </div>
        <button type="button" className="icon-button" onClick={onClose} aria-label="Close WHOIS details">
          <X size={20} />
        </button>
      </div>
      {!result && !error && (
        <div className="whois-loading">
          <GlobeHemisphereWest size={25} weight="duotone" />
          <div>
            <strong>Looking up registration data…</strong>
            <span>This can take a few seconds.</span>
          </div>
        </div>
      )}
      {error && (
        <div className="error-notice" role="alert">
          <WarningCircle size={18} />
          <span>{error}</span>
        </div>
      )}
      {result && (
        <>
          {record.registrar_lookup_status === "failed" && (
            <Notice tone="warning">Registrar lookup failed. Showing the registry record.</Notice>
          )}
          <div className="whois-grid">
            {fields.map(([label, value]) => (
              <div key={String(label)}>
                <span>{label}</span>
                <strong>{firstWhoisValue(value)}</strong>
              </div>
            ))}
          </div>
          <details className="whois-raw">
            <summary>Full WHOIS record</summary>
            <pre>{JSON.stringify(record, null, 2)}</pre>
          </details>
        </>
      )}
      <div className="modal-actions">
        <button type="button" className="button secondary" onClick={onClose}>Close</button>
      </div>
    </ModalDialog>
  );
}
