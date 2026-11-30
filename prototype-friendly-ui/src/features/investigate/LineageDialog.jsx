// @ts-check
import { useEffect, useState } from "react";
import { DownloadSimple, WarningCircle, X } from "@phosphor-icons/react";
import { ModalDialog } from "../../components/ModalDialog.jsx";
import { lineageQueryFromRecord } from "../../lib/lineage.js";

/** @typedef {import("../../generated/ui-api").components["schemas"]["LineageFilterResponse"]} LineageFilterResponse */

/**
 * @param {Response} response
 * @returns {Promise<string>}
 */
async function errorDetail(response) {
  try {
    const payload = await response.json();
    if (payload && typeof payload.detail === "string") return payload.detail;
  } catch {
    // The body is not JSON. The status is enough for the analyst.
  }
  return "Lineage request failed.";
}

/**
 * Copy-ready tshark and Zeek commands, plus a bounded supporting-capture download.
 *
 * @param {{ analysisId?: string | null, record: unknown, onClose: () => void }} props
 */
export function LineageDialog({ analysisId, record, onClose }) {
  const built = lineageQueryFromRecord(record);
  const queryKey = built ? JSON.stringify(built.query) : "";
  const [commands, setCommands] = useState(/** @type {LineageFilterResponse | null} */ (null));
  const [error, setError] = useState("");
  const [copied, setCopied] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!analysisId || !built) return undefined;
    const controller = new AbortController();
    setBusy(true);
    setError("");
    setCommands(null);
    fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/lineage-filters`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: queryKey,
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(await errorDetail(response));
        setCommands(/** @type {LineageFilterResponse} */ (await response.json()));
      })
      .catch((reason) => {
        if (reason?.name !== "AbortError") setError(reason instanceof Error ? reason.message : "Lineage request failed.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setBusy(false);
      });
    return () => controller.abort();
  }, [analysisId, queryKey]);

  if (!analysisId || !built) return null;
  const { query, canExport } = built;
  const context = record && typeof record === "object" ? /** @type {{ context?: unknown }} */ (record).context : null;
  const chunkData = context && typeof context === "object" ? /** @type {{ data?: unknown }} */ (context).data : null;
  const nestedList = Array.isArray(context) || Array.isArray(chunkData);

  const copy = async (label, text) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(label);
    } catch {
      setError("Select the command and copy it directly.");
    }
  };

  const download = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/supporting.zip`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(query),
      });
      if (!response.ok) throw new Error(await errorDetail(response));
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "supporting.zip";
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Supporting capture download failed.");
    } finally {
      setBusy(false);
    }
  };

  const commandsToCopy = [
    ["tshark", commands?.tshark],
    ["jq", commands?.jq],
    ["zeek-cut", commands?.zeek_cut],
  ].filter((entry) => typeof entry[1] === "string" && entry[1]);

  return (
    <ModalDialog labelledBy="lineage-title" className="lineage-modal" onClose={onClose}>
      <div className="modal-head">
        <div>
          <span className="eyebrow">Packet lineage</span>
          <h2 id="lineage-title">Copy filters and export packets</h2>
          <p>Commands use this record&apos;s addresses, ports, times, frames, and Zeek uid. The display filter is not free text.</p>
        </div>
        <button type="button" className="icon-button" onClick={onClose} aria-label="Close packet lineage">
          <X size={20} aria-hidden="true" />
        </button>
      </div>
      {nestedList && (
        <p>This saved part holds more than one record. Commands use the first record with a validated address, port, time, frame, or Zeek uid.</p>
      )}
      {error && (
        <div className="error-notice" role="alert">
          <WarningCircle size={18} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {busy && !commands && <p role="status">Building the copy-ready filter…</p>}
      <div className="lineage-actions">
        {commandsToCopy.map(([label, text]) => (
          <div className="lineage-command" key={label}>
            <pre>{text}</pre>
            <button type="button" className="button secondary" onClick={() => copy(String(label), String(text))}>
              {copied === label ? "Copied" : `Copy ${label}`}
            </button>
          </div>
        ))}
      </div>
      {!canExport && <p className="lineage-note">This uid has no display filter, so the supporting capture stays disabled.</p>}
      <div className="modal-actions">
        <button type="button" className="button secondary" disabled={!canExport || busy} aria-busy={busy} onClick={download}>
          <DownloadSimple size={16} aria-hidden="true" /> Download supporting PCAP
        </button>
        <button type="button" className="button secondary" onClick={onClose}>Close</button>
      </div>
    </ModalDialog>
  );
}
