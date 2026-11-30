// @ts-check
import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { Bell, Check, CheckCircle, DownloadSimple, MagnifyingGlass, Play, Pulse, ShieldCheck } from "@phosphor-icons/react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { PIPELINE_STAGES as pipelineStages, summarizeStageCoverage } from "../../progress.js";
import { describeMappedDestinations } from "../../verdict.js";
import { filterDashboardMapFlows } from "../../dashboardFilters.js";
import { getTrafficViewTool } from "../../trafficViews.js";
import { downloadText } from "../../lib/download.js";
import { getScrollBehavior } from "../../lib/motion.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { ChunkErrorBoundary } from "../../components/ChunkErrorBoundary.jsx";
import { CaptureMetricCards, CaptureScope, EndpointRanking } from "../../components/CaptureMetrics.jsx";
import { ProtocolByteDistribution } from "../../components/ProtocolByteDistribution.jsx";
import { TrafficOverview } from "../../components/TrafficOverview.jsx";
import { FamiliarVisualizations } from "./FamiliarVisualizations.jsx";

const loadWorldFlowMap = () => import("./WorldFlowMap.jsx");

export function DashboardScreen({ workbench, onNavigate }) {
  const [WorldFlowMapComponent, setWorldFlowMapComponent] = useState(() => lazy(loadWorldFlowMap));
  const [query, setQuery] = useState("");
  const [protocol, setProtocol] = useState("All");
  const [timeBucket, setTimeBucket] = useState("");
  const [topMode, setTopMode] = useState("IP");
  const focusTarget = getTrafficViewTool(window.location.hash.slice(1))?.target || "";
  const dashboard = workbench.dashboard;
  const mapFlows = useMemo(
    () => filterDashboardMapFlows(dashboard.map_flows, { query, protocol, time: timeBucket }),
    [dashboard.map_flows, query, protocol, timeBucket],
  );
  const topData = topMode === "IP" ? dashboard.top_ips : dashboard.top_domains;
  const issueCount = dashboard.yara_issues + dashboard.cert_issues;
  const clearDashboardFilters = () => { setQuery(""); setProtocol("All"); setTimeBucket(""); };
  const exportDashboard = () => downloadText(
    "pcap-hunter-dashboard.json",
    JSON.stringify({
      case_id: workbench.active_case_id,
      analysis_id: workbench.active_analysis_id,
      dashboard,
    }, null, 2),
    "application/json",
  );
  const openTopItem = (row) => onNavigate("investigate", { investigateTab: "evidence", evidenceQuery: row.name });
  const captureSummary = dashboard.capture_summary || {};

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
        description={`The familiar visual overview, restored for ${workbench.active_case_title || "the active capture set"}.`}
        actions={(
          <>
            <span className="coverage-badge">
              <Check size={14} /> {summarizeStageCoverage(dashboard.stages).available}/{pipelineStages.length} stages recorded
            </span>
            <button
              type="button"
              className="button secondary"
              onClick={() => onNavigate("investigate", { investigateTab: "traffic", trafficProtocol: protocol === "All" ? "" : protocol })}
            >
              <Play size={17} /> Open traffic replay
            </button>
            <button type="button" className="button secondary" onClick={exportDashboard}>
              <DownloadSimple size={17} /> Export dashboard
            </button>
          </>
        )}
      />
      <CaptureScope summary={captureSummary} replay={dashboard.traffic_replay} />
      <CaptureMetricCards summary={captureSummary} fallback={dashboard} />
      <section className="detection-status" aria-label="Detection status">
        <span><ShieldCheck size={16} /> Risk {dashboard.risk}</span>
        <span><Bell size={16} /> {dashboard.alerts} alerts</span>
        <span><Pulse size={16} /> {dashboard.beacons} beacons</span>
        <span><CheckCircle size={16} /> {issueCount} YARA / certificate issues</span>
      </section>
      <div className="traffic-summary-grid">
        <ProtocolByteDistribution
          protocols={dashboard.protocol_distribution}
          activeProtocol={protocol}
          onProtocolSelect={setProtocol}
          showDonut
          onOpenTraffic={() => onNavigate("investigate", {
            investigateTab: "traffic",
            trafficProtocol: protocol === "All" ? "" : protocol,
            trafficChart: "all-capture-protocol-distribution",
          })}
        />
        <EndpointRanking
          endpoints={dashboard.endpoint_ranking || []}
          onOpen={(trafficIp) => onNavigate("investigate", { investigateTab: "traffic", trafficIp })}
        />
      </div>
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
          {["All", "TCP", "UDP", "DNS"].map((item) => (
            <button type="button" className={protocol === item ? "active" : ""} onClick={() => setProtocol(item)} key={item}>
              {item}
            </button>
          ))}
        </div>
        <span className="public-only-note"><ShieldCheck size={15} /> Public destinations only</span>
        <button type="button" className="text-button" onClick={clearDashboardFilters}>Clear filters</button>
        <span className="filter-count">
          {describeMappedDestinations(mapFlows.length, (dashboard.map_flows || []).length, dashboard.map_flows_total)} · home anchor included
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
            flows={mapFlows}
            home={dashboard.home}
            autoFocus={focusTarget === "world-flow-map"}
            onOpenFlows={(flow) => onNavigate("investigate", { investigateTab: "evidence", evidenceQuery: flow?.ip || "" })}
          />
        </Suspense>
      </ChunkErrorBoundary>
      <TrafficOverview
        expanded
        data={dashboard}
        activeProtocol={protocol}
        activeTime={timeBucket}
        onProtocolSelect={setProtocol}
        onTimeSelect={setTimeBucket}
        onClearFilters={() => { setProtocol("All"); setTimeBucket(""); }}
        filterTarget="map"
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
        <div className="top-analysis-grid">
          <div>
            <div className="chart-heading roomy">
              <strong>{topMode === "IP" ? "Top source & destination IPs" : "Top queried & resolved domains"}</strong>
              <span>By flow or DNS query count</span>
            </div>
            <ResponsiveContainer width="100%" height={270}>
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
              <button type="button" key={row.name} onClick={() => openTopItem(row)} aria-label={`Open evidence for ${row.name}`}>
                <strong>{row.name}</strong>
                <b>{row.value}</b>
              </button>
            ))}
          </div>
        </div>
      </section>
      <FamiliarVisualizations data={dashboard} focusTarget={focusTarget} />
    </div>
  );
}

export default DashboardScreen;
