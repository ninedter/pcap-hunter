// @ts-check
/** @typedef {import("./generated/ui-api").components} UiComponents */
/** @typedef {import("./generated/ui-api").operations} UiOperations */
/** @typedef {UiOperations["evidence_api_ui_analyses__analysis_id__evidence_get"]["responses"][200]["content"]["application/json"]} UiEvidencePage */
/** @typedef {UiComponents["schemas"]["UiEvidenceDetail"]} UiEvidenceDetail */
/** @typedef {{ value: string, type: string, severity?: string, context?: unknown, record?: any } | { flow: any } | { notice: string }} EvidenceFocus */
import { Fragment, useEffect, useMemo, useState } from "react";
import { FlowDrilldown, IndicatorDrilldown } from "./features/investigate/IndicatorDrilldown.jsx";
import { FlowSupportingFrames } from "./features/investigate/FlowSupportingFrames.jsx";
import { inferIndicatorType } from "./lib/indicators.js";
import { groupedPlural, pluralNoun } from "./lib/plural.js";
import { isPrivacyMode, sanitizeWorkbenchPayload } from "./privacy.js";

export function AnalysisScope({ workbench }) {
  return <section className="panel analysis-scope"><label>Saved analysis<select value={workbench.activeResourceId?.() || ""} onChange={(e) => workbench.selectAnalysis(e.target.value)}><option value="">Latest completed analysis</option>{(workbench.analysisChoices || []).map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label><p>Select an older run to inspect its evidence. Counts describe saved data; packet parsing may be incomplete.</p></section>;
}

const PRIVACY_NOTICE = { notice: "Evidence details are hidden in privacy view." };

/** The indicator to open first when another screen asked for one. */
function initialFocus(kind) {
  if (kind !== "evidence") return null;
  const value = String(window.history.state?.evidenceFocus || "").trim();
  return value ? { value, type: inferIndicatorType(value) } : null;
}

function indicatorFromRecord(record) {
  return { value: String(record.value ?? ""), type: String(record.type || inferIndicatorType(record.value)), severity: record.severity, context: record.context, record };
}

export default function EvidenceExplorer({ workbench, kind = "evidence", onOpenTraffic = undefined, onNavigate = undefined, onScopeCleared = undefined }) {
  const analysisId = workbench.activeResourceId?.();
  const privateView = isPrivacyMode(window.location.search);
  const [requestedScope] = useState(() => window.history.state?.mapFlows);
  const [clearedScope, setClearedScope] = useState(false);
  const scope = !privateView && !clearedScope && kind === "flows" && requestedScope?.analysisId === analysisId ? requestedScope : null;
  const savedFrame = window.history.state?.frameReturn;
  const restore = scope && savedFrame?.analysisId === analysisId && savedFrame.snapshotId === scope.snapshotId ? savedFrame : null;
  function navigateFromFrame(target, state, frame) {
    if (!scope || !onNavigate) return;
    window.history.replaceState({ ...window.history.state, frameReturn: {
      ...frame, analysisId, snapshotId: scope.snapshotId, query, cursor, previous,
    } }, "");
    onNavigate(target, state);
  }
  function dismissFrameReturn() {
    if (window.history.state?.frameReturn) {
      const { frameReturn, ...state } = window.history.state;
      window.history.replaceState(state, "");
    }
  }
  const [page, setPage] = useState(/** @type {UiEvidencePage | null} */ (null));
  const [value, setValue] = useState("");
  const [type, setType] = useState("");
  const [query, setQuery] = useState({ value: "", type: "" });
  const [cursor, setCursor] = useState(null);
  const [previous, setPrevious] = useState([]);
  const [focus, setFocus] = useState(/** @type {EvidenceFocus | null} */ (null));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const hostnames = useMemo(() => new Map((workbench.dashboard?.evidence || [])
    .filter((row) => row?.hostname && row?.value)
    .map((row) => [String(row.value).toLowerCase(), String(row.hostname)])), [workbench.dashboard]);
  useEffect(() => {
    setCursor(restore?.cursor || null); setPrevious(restore?.previous || []);
    const initial = kind === "evidence" ? window.history.state?.evidenceQuery || "" : "";
    const restoredQuery = restore?.query || { value: initial, type: "" };
    setQuery(restoredQuery); setValue(restoredQuery.value); setType(restoredQuery.type);
    const opened = initialFocus(kind);
    setFocus(opened && privateView ? PRIVACY_NOTICE : opened);
  }, [analysisId, kind, privateView]);
  useEffect(() => {
    if (!analysisId) { setPage(null); return; }
    const controller = new AbortController(); setBusy(true); setError(""); setPage(null);
    const params = new URLSearchParams({ kind, limit: "100" });
    if (scope) {
      params.set("endpoint", scope.endpoint);
      if (scope.protocol) params.set("protocol", scope.protocol);
      if (scope.snapshotId) params.set("snapshot_id", scope.snapshotId);
      if (scope.processKey) params.set("process_key", scope.processKey);
      if (scope.instanceKey) params.set("instance_key", scope.instanceKey);
    }
    if (cursor) params.set("cursor", cursor);
    if (query.value) params.set(kind === "flows" ? "source" : "value", query.value);
    if (query.type) params.set(kind === "flows" ? "protocol" : "type", query.type);
    fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/evidence?${params}`, { signal: controller.signal, cache: "no-store" }).then(async (response) => {
      const payload = await response.json(); if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : "Evidence query failed.");
      if (!controller.signal.aborted) setPage(/** @type {UiEvidencePage} */ (payload));
    }).catch((e) => { if (e.name !== "AbortError") setError(e.message); }).finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [analysisId, kind, cursor, query, scope]);
  // An indicator opened from another screen picks up its saved record once a page lists it.
  useEffect(() => {
    if (!page || !focus || !("value" in focus) || focus.record) return;
    const match = (page.items || []).find((item) => "value" in item && String(item.value).toLowerCase() === focus.value.toLowerCase());
    if (match) setFocus(indicatorFromRecord(match));
  }, [page, focus]);
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const evidenceId = params.get("evidence_id"), snapshot = params.get("snapshot_id");
    if (!analysisId || !evidenceId || !snapshot || privateView) return;
    const controller = new AbortController();
    fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/evidence/${encodeURIComponent(evidenceId)}?snapshot_id=${encodeURIComponent(snapshot)}`, { signal: controller.signal }).then(async (response) => {
      const payload = await response.json(); if (!response.ok) throw new Error("The cited evidence could not be loaded.");
      setFocus(indicatorFromRecord(/** @type {UiEvidenceDetail} */ (payload)));
    }).catch((e) => { if (e.name !== "AbortError") setError(e.message); });
    return () => controller.abort();
  }, [analysisId, privateView]);
  if (!analysisId) return <section className="panel"><p>Select a completed analysis to inspect saved evidence.</p></section>;
  const visible = privateView && page ? sanitizeWorkbenchPayload(page) : page;
  const rows = visible?.items || [];
  const processInfo = visible?.coverage?.process_info;
  const openRow = (index) => {
    if (privateView) { setFocus(PRIVACY_NOTICE); return; }
    const item = page.items[index];
    setFocus(kind === "flows" ? { flow: item } : indicatorFromRecord(item));
  };
  function clearQuery() {
    if (scope) {
      const { mapFlows, frameReturn, ...rest } = window.history.state || {};
      window.history.replaceState(rest, "");
      setClearedScope(true);
      setFocus(null);
      onScopeCleared?.();
    }
    setValue(""); setType(""); setQuery({ value: "", type: "" }); setCursor(null); setPrevious([]);
  }
  const selectIndicator = (indicator) => setFocus(privateView ? PRIVACY_NOTICE : { ...indicator });
  const isSelected = (row) => {
    if (!focus || privateView) return false;
    if ("flow" in focus) return Boolean(row.id) && focus.flow?.id === row.id;
    return "value" in focus && String(row.value ?? "").toLowerCase() === focus.value.toLowerCase();
  };
  const hostnameFor = (row) => (privateView || kind === "flows" ? "" : hostnames.get(String(row.value ?? "").toLowerCase()) || "");

  return <div className={`evidence-explorer${focus ? " has-focus" : ""}`}>
    <section className="panel evidence-inventory"><header className="panel-title"><div><h2>{kind === "flows" ? "Complete saved flow inventory" : "Complete saved evidence inventory"}</h2><p>{page?.total_matching?.toLocaleString() || 0} {pluralNoun(page?.total_matching, "matching record")} · {rows.length} on this page</p></div></header>
      {scope && <p className="evidence-coverage">{scope.instanceKey ? "Flow endpoint" : "Destination"} {scope.endpoint}
        {scope.name && ` · ${scope.name}`}{scope.startTime && ` · started ${scope.startTime} · section ${scope.section} · interface ${scope.interface}`}
        {scope.protocol && ` · ${scope.protocol}`}</p>}
      <form className="evidence-query" onSubmit={(e) => { e.preventDefault(); setCursor(null); setPrevious([]); setQuery({ value: value.trim(), type: type.trim() }); }}>
        <label>{kind === "flows" ? "Source IP (exact)" : "Indicator value (exact)"}<input value={value} onChange={(e) => setValue(e.target.value)} maxLength={512} /></label>
        <label>{kind === "flows" ? "Protocol" : "Evidence type"}{kind === "flows" ? <input value={scope?.protocol || type} disabled={Boolean(scope?.protocol)} onChange={(e) => setType(e.target.value)} maxLength={32} placeholder="TCP, DNS, TLS…" /> : <select value={type} onChange={(e) => setType(e.target.value)}>{["", "ip", "domain", "url", "hash", "ja3", "mac", "dns", "tls", "yara", "beacon", "http", "notice", "files", "attack_mapping"].map((item) => <option key={item} value={item}>{item || "All types"}</option>)}</select>}</label>
        <button className="button secondary" disabled={busy}>Search saved data</button><button type="button" className="button secondary" onClick={clearQuery}>Clear</button>
      </form>
      {kind === "flows" && page && <p className="evidence-coverage">{!processInfo ? "Process metadata was not examined."
        : processInfo.reader === "unsupported" ? "Process metadata unavailable with this reader."
        : processInfo.reader === "unannotated_format" ? "Classic PCAP has no PCAPNG process annotations."
        : `Process metadata on ${processInfo.marked.toLocaleString()} of ${groupedPlural(processInfo.examined, "examined frame")}.${processInfo.reader === "darwin_only" ? " Reader supports Darwin annotations only." : ""}${processInfo.partial ? " Coverage is partial." : ""}`}</p>}
      <p className="evidence-coverage">Saved inventory: complete · Packet parse: {page?.coverage?.packet_parse || "unknown"}. Select a record to drill into it. No match does not establish that a threat is absent.</p>
      {error && <div className="error-notice" role="alert">{error}</div>}
      <div className="evidence-records" aria-busy={busy}>{rows.map((row, index) => {
        const hostname = hostnameFor(row);
        const scopedFlow = (scope?.instanceKey || scope?.processKey) && row.analysis_id === analysisId &&
          row.snapshot_id === scope.snapshotId && "matching_process_indices" in row;
        const recordId = scopedFlow ? `matching-flow-${row.id}` : undefined;
        const processNames = [...new Set((row.processes || []).map((proc) => proc.name || `PID ${proc.pid}`))];
        return <Fragment key={`${row.snapshot_id}-${row.id}`}><button id={recordId} type="button" className={`evidence-record${isSelected(row) ? " selected" : ""}`} aria-pressed={isSelected(row)} onClick={() => openRow(index)}>
          <strong>{kind === "flows" ? `${row.src || "Unknown"} → ${row.dst || "Unknown"}` : hostname || row.value}{hostname && <em className="mono">{row.value}</em>}</strong>
          <span>{kind === "flows" ? `${row.proto || "Unknown"} · ${row.count || 0} ${pluralNoun(row.count, "packet")}` : `${row.type} · ${row.severity}`}</span>
          <small>{processNames.length > 0
            ? `Capture host · ${processNames.slice(0, 3).join(", ")}${processNames.length > 3 ? ` (+${processNames.length - 3})` : ""}`
            : typeof row.context === "string" ? row.context : kind === "flows" ? "Open for ports, timing and both endpoints" : "Structured detector evidence · open for details"}</small>
        </button>
          {scopedFlow && <FlowSupportingFrames flow={row} recordId={recordId} onSelectFlow={() => openRow(index)}
            restore={restore?.flowId === row.id ? restore : undefined} onDismiss={dismissFrameReturn}
            onNavigate={onNavigate ? navigateFromFrame : undefined} />}
        </Fragment>;
      })}{!busy && !rows.length && <p>No matching saved records.</p>}</div>
      <div className="evidence-pagination"><button className="button secondary" disabled={busy || !previous.length} onClick={() => { const history = [...previous]; setCursor(history.pop()); setPrevious(history); }}>Previous page</button><button className="button secondary" disabled={busy || !page?.next_cursor} onClick={() => { setPrevious([...previous, cursor]); setCursor(page.next_cursor); }}>Next page</button></div>
    </section>
    {!focus && <aside className="panel drilldown-placeholder" aria-label="Drill-down"><h2>Drill-down</h2><p>Select an indicator or flow to see where it appears in the capture: location, traffic volume, related flows, detections, and threat intel.</p></aside>}
    {focus && "notice" in focus && <section className="panel indicator-drilldown"><header className="drilldown-head"><h2>Evidence details</h2><button type="button" className="button secondary" onClick={() => setFocus(null)}>Close details</button></header><p>{focus.notice}</p></section>}
    {focus && "flow" in focus && <FlowDrilldown key={focus.flow?.id} analysisId={analysisId} flow={focus.flow} onClose={() => setFocus(null)} onSelectIndicator={selectIndicator} />}
    {focus && "value" in focus && (
      <IndicatorDrilldown
        analysisId={analysisId}
        indicator={focus}
        dashboard={workbench.dashboard || {}}
        lookupWhois={workbench.lookupWhois}
        onClose={() => setFocus(null)}
        onOpenTraffic={(ip) => onOpenTraffic?.(ip)}
        onSelectFlow={(flow) => setFocus(privateView ? PRIVACY_NOTICE : { flow })}
        onSelectIndicator={selectIndicator}
      />
    )}
  </div>;
}
