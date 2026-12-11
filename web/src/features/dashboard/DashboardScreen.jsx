// @ts-check
import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { Bell, Check, CheckCircle, DownloadSimple, MagnifyingGlass, Play, Pulse, ShieldCheck } from "@phosphor-icons/react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { PIPELINE_STAGES as pipelineStages, summarizeStageCoverage } from "../../progress.js";
import { describeMappedDestinations } from "../../verdict.js";
import { isPrivacyMode } from "../../privacy.js";
import { filterDashboardMapFlows, formatTrafficBytes } from "../../dashboardFilters.js";
import { placeFlowsByContinent } from "../../mapAggregation.js";
import { useProcessMap } from "./useProcessMap.js";
import { getTrafficViewTool } from "../../trafficViews.js";
import { downloadText } from "../../lib/download.js";
import { getScrollBehavior } from "../../lib/motion.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { ChunkErrorBoundary } from "../../components/ChunkErrorBoundary.jsx";
import { CaptureMetricCards } from "../../components/CaptureMetrics.jsx";
import { describeCaptureWindow } from "../../dashboardGlance.js";
import { TrafficGlance } from "./TrafficGlance.jsx";
import { pluralNoun } from "../../lib/plural.js";

const loadWorldFlowMap = () => import("./WorldFlowMap.jsx");

export function DashboardScreen({ workbench, onNavigate }) {
  const [WorldFlowMapComponent, setWorldFlowMapComponent] = useState(() => lazy(loadWorldFlowMap));
  const analysisId = workbench.activeResourceId?.();
  const privateView = isPrivacyMode(window.location.search);
  const savedMap = !privateView && window.history.state?.destinationMap;
  const restore = savedMap && savedMap.analysisId === analysisId ? savedMap : null;
  const [query, setQuery] = useState(restore?.query || "");
  const [protocol, setProtocol] = useState(restore?.protocol || "All");
  const [requestedProcess, setRequestedProcess] = useState(() => window.history.state?.mapProcess);
  const processScope = !privateView && requestedProcess?.analysisId === analysisId && requestedProcess?.instanceKey
    ? requestedProcess : null;
  const processMap = useProcessMap(processScope, protocol);
  function clearProcess() {
    const { mapProcess, destinationMap, ...state } = window.history.state || {};
    window.history.replaceState(state, "");
    setRequestedProcess(null);
  }
  function pivot(endpoint, target, state) {
    if (!privateView) window.history.replaceState({ ...window.history.state, destinationMap: { analysisId, endpoint, query, protocol } }, "");
    onNavigate(target, state);
  }
  const [topMode, setTopMode] = useState("IP");
  const focusTarget = getTrafficViewTool(window.location.hash.slice(1))?.target || "";
  const dashboard = workbench.dashboard;
  const { mapFlows, otherEndpoints } = useMemo(() => {
    if (!processScope) return { mapFlows: filterDashboardMapFlows(dashboard.map_flows, { query, protocol }), otherEndpoints: [] };
    const mapped = new Map(processMap.data?.mapped.map(row => [row.ip, row]));
    const located = [], other = [];
    for (const row of processMap.data?.endpoints || []) {
      const geo = mapped.get(row.ip);
      const bytes = formatTrafficBytes(row.byte_count);
      if (geo) located.push({ ...geo, ...row, bytes });
      else other.push({ ...row, city: "", country: "", bytes, assessment: "Not assessed" });
    }
    return { mapFlows: filterDashboardMapFlows(located, { query }), otherEndpoints: filterDashboardMapFlows(other, { query }) };
  }, [dashboard.map_flows, processScope, processMap.data, query, protocol]);
  // Privacy view plots destinations by continent only; the masked payload itself is left as is.
  const { placed: plottedFlows, unplotted: unplottedFlows } = useMemo(
    () => privateView ? placeFlowsByContinent(mapFlows) : { placed: mapFlows, unplotted: [] },
    [privateView, mapFlows],
  );
  const topData = topMode === "IP" ? dashboard.top_ips : dashboard.top_domains;
  const issueCount = dashboard.yara_issues + dashboard.cert_issues;
  const clearDashboardFilters = () => { setQuery(""); setProtocol("All"); if (processScope) clearProcess(); };
  const exportDashboard = () => downloadText(
    "pcap-hunter-dashboard.json",
    JSON.stringify({
      case_id: workbench.active_case_id,
      analysis_id: workbench.active_analysis_id,
      dashboard,
    }, null, 2),
    "application/json",
  );
  const openIndicator = (value) => onNavigate("investigate/evidence", { evidenceQuery: value, evidenceFocus: value });
  const openTopItem = (row) => openIndicator(row.name);
  const captureSummary = dashboard.capture_summary || {};
  const captureWindow = describeCaptureWindow(captureSummary);
  const protocolChoices = ["All", "TCP", "UDP", "DNS"];
  if (!protocolChoices.includes(protocol)) protocolChoices.push(protocol);

  useEffect(() => {
    if (!focusTarget) return undefined;
    const frame = window.requestAnimationFrame(() => {
      const target = document.getElementById(focusTarget);
      if (!target) return;
      target.scrollIntoView({ behavior: getScrollBehavior(), block: "start" });
      target.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [focusTarget]);

  return (
    <div className="screen dashboard-screen">
      <PageHeading
        title="Dashboard"
        description={[workbench.active_case_title !== workbench.active_capture_name && workbench.active_case_title, workbench.active_capture_name, captureWindow].filter(Boolean).join(" · ")}
        actions={(
          <>
            <span className="coverage-badge">
              <Check size={14} /> {summarizeStageCoverage(dashboard.stages).available}/{pipelineStages.length} stages recorded
            </span>
            <button
              type="button"
              className="button secondary"
              onClick={() => onNavigate("investigate/traffic", { trafficProtocol: protocol === "All" ? "" : protocol })}
            >
              <Play size={17} /> Open traffic replay
            </button>
            <button type="button" className="button secondary" onClick={exportDashboard}>
              <DownloadSimple size={17} /> Export dashboard
            </button>
          </>
        )}
      />
      <div className="dashboard-filter-bar">
        <div className="dashboard-search">
          <MagnifyingGlass size={19} aria-hidden="true" />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search IPs or locations on the dashboard…"
            aria-label="Search dashboard IPs and locations"
          />
        </div>
        <div className="protocol-filters" aria-label="Protocol filter">
          {protocolChoices.map((item) => (
            <button type="button" className={protocol === item ? "active" : ""} aria-pressed={protocol === item} onClick={() => setProtocol(item)} key={item}>
              {item}
            </button>
          ))}
        </div>
        <span className="public-only-note"><ShieldCheck size={15} /> {processScope ? "Selected process instance" : "Public destinations only"}</span>
        <button type="button" className="text-button" onClick={clearDashboardFilters}>Clear filters</button>
        <span className="filter-count">
          {processScope ? `${mapFlows.length} mapped · ${otherEndpoints.length} other flow ${pluralNoun(otherEndpoints.length, "endpoint")}`
            : [
              describeMappedDestinations(plottedFlows.length, (dashboard.map_flows || []).length, dashboard.map_flows_total),
              unplottedFlows.length > 0 && `${unplottedFlows.length.toLocaleString()} without a known continent, not plotted`,
              privateView ? "home anchor hidden" : "home anchor included",
            ].filter(Boolean).join(" · ")}
        </span>
      </div>
      <ChunkErrorBoundary
        resetKey={workbench.active_analysis_id || "world-flow-map"}
        className="panel world-map-panel chunk-error-panel"
        title="Global flow map could not be loaded"
        description="The map module failed to load, which can happen after a deployment update. All other Dashboard metrics, charts, and tables remain available."
        onRetry={() => setWorldFlowMapComponent(() => lazy(loadWorldFlowMap))}
      >
        <Suspense fallback={<section className="panel world-map-panel map-loading-fallback" role="status">Loading global flow map…</section>}>
          <WorldFlowMapComponent
            key={processScope ? JSON.stringify([analysisId, processScope.instanceKey]) : "all"}
            flows={plottedFlows}
            unplottedFlows={unplottedFlows}
            otherEndpoints={otherEndpoints}
            processScope={processScope}
            processMap={processMap}
            onClearProcess={clearProcess}
            home={privateView ? undefined : dashboard.home}
            privateView={privateView}
            autoFocus={focusTarget === "world-flow-map" || Boolean(processScope)}
            analysisId={privateView ? "" : analysisId}
            protocol={protocol === "All" ? "" : protocol}
            initialIp={restore?.endpoint || ""}
            onOpenFlows={scope => privateView ? openIndicator(scope.endpoint) : pivot(scope.endpoint, "investigate/raw-data", {
              mapFlows: { analysisId, ...scope },
            })}
            onOpenFinding={(endpoint, findingId) => pivot(endpoint, "findings", { mapFinding: { analysisId, findingId } })}
          />
        </Suspense>
      </ChunkErrorBoundary>
      <CaptureMetricCards summary={captureSummary} fallback={dashboard} />
      <section className="detection-status" aria-label="Detection status">
        <span><ShieldCheck size={16} /> Risk {dashboard.risk}</span>
        <span><Bell size={16} /> {dashboard.alerts} {pluralNoun(dashboard.alerts, "alert")}</span>
        <span><Pulse size={16} /> {dashboard.beacons} {pluralNoun(dashboard.beacons, "beacon")}</span>
        <span><CheckCircle size={16} /> {issueCount} {pluralNoun(issueCount, "YARA / certificate issue")}</span>
      </section>
      <TrafficGlance
        dashboard={dashboard}
        activeProtocol={protocol}
        activeQuery={query}
        onProtocolSelect={setProtocol}
        onCountrySelect={setQuery}
        onOpenHost={openIndicator}
        onOpenProtocolBreakdown={() => onNavigate("investigate/traffic", { trafficChart: "all-capture-protocol-distribution" })}
      />
      <section className="top-analysis panel dashboard-view-target" id="top-10-analysis" tabIndex={-1}>
        <div className="panel-title compact">
          <div>
            <h2>Top 10 analysis</h2>
            <p>Switch between the IP-centric and domain-centric views analysts already know.</p>
          </div>
          <div className="button-group">
            <button type="button" className={`button ${topMode === "IP" ? "primary" : "secondary"}`} onClick={() => setTopMode("IP")}>IP view</button>
            <button type="button" className={`button ${topMode === "Domain" ? "primary" : "secondary"}`} onClick={() => setTopMode("Domain")}>Domain view</button>
          </div>
        </div>
        {!topData.length ? (
          <p className="empty-state-note">{topMode === "Domain" ? "No domains were observed in this capture." : "No IP endpoints were observed in this capture."}</p>
        ) : <div className="top-analysis-grid">
          <div>
            <div className="chart-heading roomy">
              <strong>{topMode === "IP" ? "Top source & destination IPs" : "Top queried & resolved domains"}</strong>
              <span>By flow or DNS query count</span>
            </div>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={topData} layout="vertical" margin={{ left: 18, right: 34, top: 10, bottom: 8 }}>
                <XAxis type="number" hide />
                <YAxis type="category" dataKey="name" width={150} tick={{ fill: "#66728a", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip />
                <Bar dataKey="value" fill="#378fd7" radius={[0, 5, 5, 0]} barSize={12} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="top-table">
            <div className="top-table-head">
              <span>{topMode === "IP" ? "Endpoint" : "Domain"}</span>
              <span>Count</span>
            </div>
            {topData.map((row) => (
              <button type="button" key={row.name} onClick={() => openTopItem(row)}>
                <strong>{row.name}</strong>{" "}
                <b>{row.value}</b>{" "}
                <span className="visually-hidden">— open evidence</span>
              </button>
            ))}
          </div>
        </div>}
      </section>
    </div>
  );
}

export default DashboardScreen;
