// @ts-check
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Cell, Pie, PieChart } from "recharts";
import { isPrivacyMode, sanitizeWorkbenchPayload } from "../../privacy.js";
import { lineageQueryFromRecord } from "../../lib/lineage.js";
import { responseJson } from "../../workbench.js";
import { LineageDialog } from "../investigate/LineageDialog.jsx";
import { findingPath } from "./dispositions.js";
import { SEVERITY_COLORS, normalizeSeverity, summarizeFindings } from "./findingsSummary.js";
import { SuppressionDialog } from "./SuppressionDialog.jsx";
import { FindingProcessBreakdown, processInstanceKey, summarizeFindingProcesses } from "./FindingProcessBreakdown.jsx";
import { FindingProcessEvidence, FrameSet } from "./FindingProcessEvidence.jsx";
import { pluralNoun } from "../../lib/plural.js";

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiFinding"]} Finding */
/** @typedef {import("../../generated/ui-api").components["schemas"]["UiWorkbenchFindingsResponse"]} FindingsResponse */
/** @typedef {import("../../generated/ui-api").components["schemas"]["FindingProcessLink"]} ProcessLink */

export function DetectorFindings({ analysisId, onOpenMap = undefined, onDisposition = undefined }) {
  const headingId = useId();
  const filterRef = useRef(/** @type {HTMLSelectElement | null} */ (null));
  const [findings, setFindings] = useState(/** @type {Finding[]} */ ([]));
  const saved = window.history.state?.findingFilters;
  const restored = !isPrivacyMode(window.location.search) && saved?.analysisId === analysisId ? saved : null;
  const [filter, setFilter] = useState(restored?.filter || "all");
  const [severityFilter, setSeverityFilter] = useState(restored?.severity || "");
  const [detectorFilter, setDetectorFilter] = useState(restored?.detector || "");
  const [processFilter, setProcessFilter] = useState(restored?.process || "");
  const [selected, setSelected] = useState(/** @type {Finding | null} */ (null));
  const [lineage, setLineage] = useState(/** @type {Finding | {lineage: {frames: number[]}} | null} */ (null));
  const [processes, setProcesses] = useState(/** @type {FindingsResponse["process_correlations"]} */ (null));
  const mapFinding = window.history.state?.mapFinding;
  const requestedId = mapFinding?.analysisId === analysisId && !isPrivacyMode(window.location.search) ? mapFinding.findingId : "";
  const [expanded, setExpanded] = useState(requestedId || "");
  const focusedRequest = useRef("");
  const [revision, setRevision] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const privateView = isPrivacyMode(window.location.search);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError("");
    const path = findingPath(analysisId) + (privateView ? "" : "?include_processes=true");
    fetch(path, { cache: "no-store", signal: controller.signal })
      .then(responseJson)
      .then((/** @type {FindingsResponse} */ payload) => {
        if (!controller.signal.aborted) {
          setFindings(payload.findings);
          setProcesses(privateView ? null : payload.process_correlations);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setError("Could not load detector findings.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [analysisId, revision, privateView]);

  const linksByFinding = useMemo(() => {
    const index = /** @type {Map<string, ProcessLink[]>} */ (new Map());
    for (const link of processes?.links || []) {
      for (const id of [link.left.finding_id, link.right.finding_id]) {
        if (!index.has(id)) index.set(id, []);
        index.get(id).push(link);
      }
    }
    return index;
  }, [processes]);
  const byId = useMemo(() => new Map(findings.map(f => [f.id, f])), [findings]);

  useEffect(() => {
    if (!requestedId || loading || focusedRequest.current === requestedId || !byId.has(requestedId)) return;
    const card = document.getElementById(`finding-card-${requestedId}`);
    if (card) {
      card.focus();
      focusedRequest.current = requestedId;
    }
  }, [byId, loading, requestedId]);

  function openRelated(target) {
    if (filter !== "all" && target.suppressed !== (filter === "suppressed")) setFilter("all");
    if (severityFilter !== normalizeSeverity(target.severity)) setSeverityFilter("");
    if (detectorFilter !== target.detector) setDetectorFilter("");
    if (!processSupport?.has(target.id)) setProcessFilter("");
    setExpanded(target.id);
    requestAnimationFrame(() => document.getElementById(`process-evidence-${target.id}`)?.focus());
  }

  async function save(body) {
    await responseJson(await fetch(findingPath(analysisId, selected.id), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }));
    setSelected(null);
    setNotice("Finding marked benign.");
    onDisposition?.();
    setRevision((value) => value + 1);
    requestAnimationFrame(() => filterRef.current?.focus());
  }

  const statusScoped = useMemo(() => findings.filter((finding) =>
    filter === "all" || finding.suppressed === (filter === "suppressed")), [findings, filter]);
  const processRows = useMemo(() => privateView ? [] : summarizeFindingProcesses(
    processes?.instances || [], new Set(statusScoped.map(finding => finding.id))
  ), [privateView, processes, statusScoped]);
  const activeProcess = processRows.find(row => row.key === processFilter);
  const processSupport = useMemo(() => activeProcess && new Map(
    activeProcess.findings.map(support => [support.finding_id, support])
  ), [activeProcess]);
  const summary = summarizeFindings(statusScoped);
  const busiestDetector = Math.max(0, ...summary.byDetector.map((row) => row.count));
  const visible = statusScoped.filter((finding) => (
    (!severityFilter || normalizeSeverity(finding.severity) === severityFilter)
    && (!detectorFilter || finding.detector === detectorFilter)
    && (!processSupport || processSupport.has(finding.id))
  ));
  const chartFiltered = Boolean(severityFilter || detectorFilter || activeProcess);

  function viewProcessMap() {
    if (!activeProcess?.instance_key || !processes?.snapshot_id || privateView || !onOpenMap) return;
    window.history.replaceState({ ...window.history.state, findingFilters: {
      analysisId, filter, severity: severityFilter, detector: detectorFilter, process: processFilter,
    } }, "");
    const { instance_key, name, pid, start_time, section, interface: iface } = activeProcess;
    onOpenMap({ analysisId, instanceKey: instance_key, snapshotId: processes.snapshot_id, name, pid, start_time, section, interface: iface });
  }

  function openFrames(frames) {
    setLineage({ lineage: { frames } });
  }

  function toggleSeverity(severity) {
    setSeverityFilter((current) => current === severity ? "" : severity);
  }

  if (!loading && !error && requestedId && mapFinding.instanceKey && processFilter && processFilter === restored?.process &&
      (processes?.snapshot_id !== mapFinding.snapshotId || activeProcess?.instance_key !== mapFinding.instanceKey)) {
    return <section className="panel detector-findings"><h2>Detector findings</h2>
      <p role="status">The candidate’s finding selection is unavailable in the current analysis.</p>
      <button type="button" className="button secondary" onClick={() => setProcessFilter("")}>View current findings</button>
    </section>;
  }
  return (
    <section className="panel detector-findings" aria-labelledby={headingId} aria-busy={loading}>
      <div className="detector-findings-head">
        <h2 id={headingId}>Detector findings</h2>
        <label>
          Status
          <select ref={filterRef} value={filter} onChange={(event) => { setFilter(event.target.value); setProcessFilter(""); }}>
            <option value="all">All findings</option>
            <option value="active">Active</option>
            <option value="suppressed">Suppressed</option>
          </select>
        </label>
      </div>
      <div role="status">{notice}</div>
      {!privateView && processes?.legacy_observations && <p>Reanalyze the original capture to check process links for older packet observations.</p>}
      {!privateView && processes?.limited && <p>Process links are limited for this analysis. Additional pairs may exist.</p>}
      {!loading && !error && requestedId && !byId.has(requestedId) && <p role="status">The selected finding is no longer available in this analysis.</p>}
      {loading && <p>Loading findings…</p>}
      {error && (
        <div className="error-notice" role="alert">
          {error} <button type="button" className="text-button" onClick={() => setRevision((value) => value + 1)}>Retry</button>
        </div>
      )}
      {!loading && !error && summary.total > 0 && (
        <div className="findings-overview">
          <div className="findings-overview-block">
            <h3>By severity</h3>
            <div className="findings-severity-breakdown">
              <div className="findings-severity-donut" role="img" aria-label={`${summary.total} ${summary.total === 1 ? "finding" : "findings"} by severity`}>
                <PieChart width={100} height={100} accessibilityLayer={false}>
                  <Pie
                    data={summary.bySeverity} dataKey="count" nameKey="severity"
                    startAngle={90} endAngle={-270} innerRadius={34} outerRadius={49}
                    stroke={summary.bySeverity.length > 1 ? "#fff" : "none"}
                    isAnimationActive={false} rootTabIndex={-1} className="interactive-donut"
                    onClick={(slice) => toggleSeverity(slice.name)}
                  >
                    {summary.bySeverity.map(({ severity }) => (
                      <Cell key={severity} fill={SEVERITY_COLORS[severity]} opacity={severityFilter && severityFilter !== severity ? 0.28 : 1} />
                    ))}
                  </Pie>
                </PieChart>
                <span className="donut-total" aria-hidden="true">
                  <strong>{summary.total.toLocaleString(undefined, { notation: summary.total >= 1000 ? "compact" : "standard" })}</strong>
                  {summary.total === 1 ? "finding" : "findings"}
                </span>
              </div>
              <ul className="findings-severity-legend" aria-label="Filter findings by severity">
                {summary.bySeverity.map((row) => {
                  const active = severityFilter === row.severity;
                  return (
                    <li key={row.severity}>
                      <button
                        type="button" className={active ? "active" : ""} aria-pressed={active}
                        onClick={() => toggleSeverity(row.severity)}
                      >
                        <span className="legend-dot" style={{ background: SEVERITY_COLORS[row.severity] }} aria-hidden="true" />
                        <span className="findings-legend-name">{row.severity}</span>{" "}
                        <b>{row.count}</b>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          </div>
          <div className="findings-overview-block">
            <h3>By detector</h3>
            <ul className="findings-detector-bars" aria-label="Filter findings by detector">
              {summary.byDetector.slice(0, 6).map((row) => {
                const active = detectorFilter === row.detector;
                return (
                  <li key={row.detector}>
                    <button type="button" className={active ? "active" : ""} aria-pressed={active} onClick={() => setDetectorFilter(active ? "" : row.detector)}>
                      <span className="findings-detector-name">{row.detector}</span>
                      <b>{row.count}</b>
                      <span className="findings-detector-meter" aria-hidden="true">
                        <i style={{ width: `${busiestDetector ? Math.max(4, (row.count / busiestDetector) * 100) : 0}%`, background: SEVERITY_COLORS[row.worst] }} />
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
            {summary.byDetector.length > 6 && <p className="findings-overview-note">{summary.byDetector.length - 6} more {pluralNoun(summary.byDetector.length - 6, "detector")} in the list below.</p>}
          </div>
          {!privateView && processes?.instances && <FindingProcessBreakdown
            rows={processRows} selectedKey={activeProcess?.key || ""} limited={processes.instances_limited}
            onSelect={key => setProcessFilter(current => current === key ? "" : key)} />}
        </div>
      )}
      {!loading && !error && chartFiltered && (
        <p className="findings-filter-note">
          Showing {visible.length} of {statusScoped.length} {pluralNoun(statusScoped.length, "finding")}
          {severityFilter && ` · ${severityFilter} severity`}{detectorFilter && ` · ${detectorFilter}`}
          {activeProcess && ` · ${activeProcess.name || "Process"} · PID ${activeProcess.pid}`}
          {activeProcess?.instance_key && processes?.snapshot_id && onOpenMap && <>{" "}<button type="button" className="button secondary"
            onClick={viewProcessMap}>View destinations on map</button></>}
          {" "}<button type="button" className="text-button" onClick={() => { setSeverityFilter(""); setDetectorFilter(""); setProcessFilter(""); }}>Clear chart filters</button>
        </p>
      )}
      {!loading && !error && !visible.length && <p>{chartFiltered ? "No findings match the chart filters." : filter === "all" ? "No detector findings." : `No ${filter} findings.`}</p>}
      {!loading && !error && visible.map((finding) => {
        const item = privateView ? sanitizeWorkbenchPayload(finding) : finding;
        const support = processSupport?.get(finding.id);
        const links = (linksByFinding.get(finding.id) || []).filter(link => !activeProcess || processInstanceKey(link) === activeProcess.key);
        return (
          <article className="detector-finding" id={`finding-card-${finding.id}`} tabIndex={-1} key={finding.id}>
            <div>
              <h3>{item.title}</h3>
              <p className="detector-finding-meta">{item.severity} · {item.detector}</p>
              <p>{item.summary}</p>
              {support && <div className="process-finding-pair">
                <FrameSet label="Supporting frames" frames={support.frames} onFrames={openFrames} />
                <FrameSet label="Shared-candidate frames" frames={support.shared_frames} onFrames={openFrames} />
                {support.sampled && <p>Showing a sample of the process evidence for this finding.</p>}
              </div>}
              {!privateView && links.length > 0 && <FindingProcessEvidence
                id={item.id} links={links} byId={byId} expanded={expanded === item.id}
                onToggle={() => setExpanded(expanded === item.id ? "" : item.id)} onRelated={openRelated}
                onFrames={openFrames} />}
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
