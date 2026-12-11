// @ts-check
import { useEffect, useMemo, useState } from "react";
import { ArrowRight, ChartLine, Funnel, Pulse, ShareNetwork, Waveform } from "@phosphor-icons/react";
import { trafficViewTools } from "../../trafficViews.js";
import TrafficReplay from "../../TrafficReplay.jsx";
import { summarizeTrafficReplayEvents } from "../../trafficReplay.js";
import { getScrollBehavior } from "../../lib/motion.js";
import { CaptureMetricCards, CaptureScope, EndpointRanking } from "../../components/CaptureMetrics.jsx";
import { ProtocolByteDistribution } from "../../components/ProtocolByteDistribution.jsx";
import { TrafficOverview } from "../../components/TrafficOverview.jsx";
import { pluralNoun } from "../../lib/plural.js";

export function TrafficWorkspace({ data, onOpenTrafficView, onChangeTab, initialIp = "" }) {
  const [filterMode, setFilterMode] = useState(() => (
    initialIp || window.history.state?.trafficIp ? "ip" : window.history.state?.trafficProtocol ? "protocol" : "all"
  ));
  const [ipQuery, setIpQuery] = useState(() => initialIp || window.history.state?.trafficIp || "");
  const [protocol, setProtocol] = useState(() => (initialIp ? "All" : window.history.state?.trafficProtocol || "All"));
  const [timeBucket, setTimeBucket] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [excludePrivate, setExcludePrivate] = useState(false);

  const protocolNames = (data.protocols || []).map((item) => item.name);
  const timeBuckets = (data.traffic || []).map((item) => item.time);
  const replayFilters = { ip: ipQuery, protocol, from, to, excludePrivate };
  const hasActiveTrafficFilters = Boolean(ipQuery.trim() || protocol !== "All" || timeBucket || from || to || excludePrivate);
  const scopedReplay = useMemo(
    () => summarizeTrafficReplayEvents(data.traffic_replay, replayFilters),
    [data.traffic_replay, replayFilters.ip, replayFilters.protocol, replayFilters.from, replayFilters.to, replayFilters.excludePrivate],
  );

  const clearFilters = () => {
    setFilterMode("all");
    setIpQuery("");
    setProtocol("All");
    setTimeBucket("");
    setFrom("");
    setTo("");
    setExcludePrivate(false);
  };

  const chooseMode = (nextMode) => {
    if (nextMode === "all") return clearFilters();
    setFilterMode(nextMode);
    if (nextMode === "ip") { setProtocol("All"); setTimeBucket(""); setFrom(""); setTo(""); }
    if (nextMode === "protocol") { setIpQuery(""); setTimeBucket(""); setFrom(""); setTo(""); }
    if (nextMode === "time") { setIpQuery(""); setProtocol("All"); setTimeBucket(""); }
  };

  const shortcuts = [
    /** @type {const} */ (["Cross-file correlation", "Review shared indicators across captures", ShareNetwork, "evidence", "Evidence"]),
    /** @type {const} */ (["Beacon candidates", `${data.beacons || 0} candidate${data.beacons === 1 ? "" : "s"} detected`, Pulse, "mitre-attack", "MITRE ATT&CK"]),
    /** @type {const} */ (["Flow anomalies", "Inspect exact packets, ports, and timestamps", Waveform, "raw-data", "Raw data"]),
  ];

  const selectProtocol = (value) => {
    if (value === "All") return clearFilters();
    setProtocol(value);
    setIpQuery("");
    setTimeBucket("");
    setFrom("");
    setTo("");
    setFilterMode("protocol");
  };

  useEffect(() => {
    if (window.history.state?.trafficChart !== "all-capture-protocol-distribution") return undefined;
    const frame = window.requestAnimationFrame(() => {
      const target = document.getElementById("all-capture-protocol-distribution");
      target?.scrollIntoView({ behavior: getScrollBehavior(), block: "start" });
      target?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  return (
    <div className="workspace-stack">
      <TrafficOverview
        expanded
        data={data}
        activeProtocol={protocol}
        activeTime={timeBucket}
        onProtocolSelect={selectProtocol}
        onTimeSelect={(value) => {
          if (!value) return clearFilters();
          setTimeBucket(value);
          setIpQuery("");
          setProtocol("All");
          setFrom("");
          setTo("");
          setFilterMode("time");
        }}
        onClearFilters={clearFilters}
        filterTarget="workspace"
        contextMode="workspace"
      />
      <CaptureScope summary={data.capture_summary} replay={data.traffic_replay} />
      <CaptureMetricCards
        replayScope={{
          event_count: scopedReplay.events.length,
          bytes: scopedReplay.totalBytes,
          flow_count: scopedReplay.flowCount,
          endpoint_count: scopedReplay.endpointCount,
        }}
      />
      <ProtocolByteDistribution
        protocols={data.protocol_distribution}
        activeProtocol={protocol}
        onProtocolSelect={selectProtocol}
        title="All-capture protocol bytes"
        description="Parsed byte volume across the active capture. Selecting a protocol filters replay widgets below; it does not change these all-capture values."
        expandByDefault
        sectionId="all-capture-protocol-distribution"
      />
      <div className="filter-bar" aria-label="Traffic filters">
        <button type="button" className={`filter-chip ${filterMode === "all" ? "active" : ""}`} onClick={() => chooseMode("all")} aria-pressed={filterMode === "all"}>
          <Funnel size={15} /> All flows
        </button>
        <button type="button" className={`filter-chip ${filterMode === "ip" ? "active" : ""}`} onClick={() => chooseMode("ip")} aria-pressed={filterMode === "ip"}>
          IP
        </button>
        <button type="button" className={`filter-chip ${filterMode === "protocol" ? "active" : ""}`} onClick={() => chooseMode("protocol")} aria-pressed={filterMode === "protocol"}>
          Protocol
        </button>
        <button type="button" className={`filter-chip ${filterMode === "time" ? "active" : ""}`} onClick={() => chooseMode("time")} aria-pressed={filterMode === "time"}>
          Time range
        </button>
        <label className="compact-check">
          <input type="checkbox" checked={excludePrivate} onChange={(event) => setExcludePrivate(event.target.checked)} /> Exclude private IPs
        </label>
        <button type="button" className="text-button" onClick={clearFilters} disabled={!hasActiveTrafficFilters}>Clear filters</button>
      </div>
      {filterMode !== "all" && (
        <div className="traffic-filter-controls">
          {filterMode === "ip" && (
            <label>Filter traffic by IP<input value={ipQuery} onChange={(event) => setIpQuery(event.target.value)} /></label>
          )}
          {filterMode === "protocol" && (
            <label>
              Protocol
              <select value={protocol} onChange={(event) => selectProtocol(event.target.value)}>
                <option>All</option>
                {protocolNames.map((item) => <option key={item}>{item}</option>)}
              </select>
            </label>
          )}
          {filterMode === "time" && (
            <>
              <label>From<input type="datetime-local" value={from} onChange={(event) => setFrom(event.target.value)} /></label>
              <label>To<input type="datetime-local" value={to} onChange={(event) => setTo(event.target.value)} /></label>
              <label>
                Overview-only time point
                <select value={timeBucket} onChange={(event) => setTimeBucket(event.target.value)}>
                  <option value="">All times</option>
                  {timeBuckets.map((item) => <option key={item}>{item}</option>)}
                </select>
              </label>
            </>
          )}
          <span>{scopedReplay.events.length} {pluralNoun(scopedReplay.events.length, "replay event")} · {scopedReplay.endpointCount} {pluralNoun(scopedReplay.endpointCount, "endpoint")}</span>
        </div>
      )}
      <ProtocolByteDistribution
        protocols={scopedReplay.protocol_distribution}
        activeProtocol={protocol}
        onProtocolSelect={selectProtocol}
        title="Replay-sample protocol lengths"
        description="Known returned-event lengths after the current filters. Events without sampled lengths are excluded, so these totals can differ from all-capture bytes above."
        expandByDefault
        sectionId="replay-sample-protocol-distribution"
      />
      <TrafficReplay
        replay={data.traffic_replay}
        filters={replayFilters}
        onFilterChange={({ protocol: value }) => value !== undefined && selectProtocol(value || "All")}
      />
      <EndpointRanking
        endpoints={scopedReplay.endpoint_ranking}
        actionLabel="filter replay by this IP"
        onOpen={(nextIp) => {
          setIpQuery(nextIp);
          setProtocol("All");
          setTimeBucket("");
          setFrom("");
          setTo("");
          setFilterMode("ip");
        }}
        description="Known returned-event lengths across the current replay sample; events without sampled lengths are excluded."
      />
      <div className="three-card-grid">
        {shortcuts.map(([title, copy, Icon, target, targetLabel]) => (
          <button
            type="button"
            className="mini-card"
            key={title}
            onClick={() => onChangeTab(target)}
          >
            <Icon size={24} weight="duotone" aria-hidden="true" />
            <div><h3>{title}<span className="visually-hidden">.</span></h3><p>{copy} <span className="visually-hidden">— open {targetLabel}</span></p></div>
            <ArrowRight size={18} aria-hidden="true" />
          </button>
        ))}
      </div>
      <section className="panel" id="additional-traffic-views">
        <div className="panel-title compact">
          <div>
            <h2>Additional traffic views</h2>
            <p>Open the visualization that best answers your current question.</p>
          </div>
        </div>
        <div className="tool-grid">
          {trafficViewTools.map((tool) => (
            <button
              type="button"
              key={tool.target}
              onClick={() => onOpenTrafficView(tool.target)}
              aria-label={`Open ${tool.label}`}
            >
              <ChartLine size={19} />{tool.label}<ArrowRight size={16} />
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}

export default TrafficWorkspace;
