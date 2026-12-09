// @ts-check
import { useEffect, useId, useState } from "react";
import { DownloadSimple, WarningCircle, X } from "@phosphor-icons/react";
import { ModalDialog } from "../../components/ModalDialog.jsx";
import { lineageQueriesFromRecord } from "../../lib/lineage.js";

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
 * @param {{ analysisId?: string | null, record: unknown, captureHash?: string | null, children?: import("react").ReactNode, onClose: () => void }} props
 */
export function LineageDialog({ analysisId, record, captureHash, children, onClose }) {
  const titleId = useId();
  const captureQuery = captureHash ? `?${new URLSearchParams({ capture_sha256: captureHash })}` : "";
  const [selected, setSelected] = useState(0);
  const selections = lineageQueriesFromRecord(record);
  const built = selections[selected];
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
    setCopied("");
    setCommands(null);
    fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/lineage-filters${captureQuery}`, {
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
  }, [analysisId, queryKey, captureQuery]);

  if (!analysisId || !built) return null;
  const { query, canExport } = built;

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
      const response = await fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/supporting.zip${captureQuery}`, {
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
    <ModalDialog labelledBy={titleId} className="lineage-modal" onClose={onClose}>
      <div className="modal-head">
        <div>
          <h2 id={titleId}>Packet lineage</h2>
        </div>
        <button type="button" className="icon-button" onClick={onClose} aria-label="Close packet lineage">
          <X size={20} aria-hidden="true" />
        </button>
      </div>
      {children}
      {selections.length > 1 && (
        <label>
          Supporting observation
          <select value={selected} onChange={(event) => setSelected(Number(event.target.value))}>
            {selections.map(({ query }, index) => (
              <option key={index} value={index}>
                {index + 1}. {query.uid || query.dst || query.src || "Packet frames"}
                {query.t0 != null ? ` · ${query.t0}` : ""}
              </option>
            ))}
          </select>
        </label>
      )}
      {built.evidenceSampled && <p>This detection retains a sample of its contributing observations.</p>}
      {built.framesSampled && <p>The packet filter and download use the saved frame sample for this flow.</p>}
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
