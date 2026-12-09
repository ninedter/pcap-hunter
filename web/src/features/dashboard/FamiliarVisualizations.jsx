// @ts-check
import { useId, useState } from "react";
import { ClockCounterClockwise, DownloadSimple, Pulse, ShareNetwork } from "@phosphor-icons/react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Sankey,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import { getDashboardViewForTarget } from "../../trafficViews.js";
import { getDashboardChartExport } from "../../uiActions.js";
import { downloadText } from "../../lib/download.js";
import { SegmentedTabs, TabPanel } from "../../components/SegmentedTabs.jsx";
import { ProcessConnections } from "./ProcessConnections.jsx";
import { ChartEmptyState } from "../../components/ChartEmptyState.jsx";

export function FamiliarVisualizations({ data, focusTarget = "", activeCase = null, privateView = false }) {
  const tabsId = useId();
  const [view, setView] = useState(() => getDashboardViewForTarget(focusTarget));
  const profileHeat = data?.heatmap || [];
  const liveSankey = data?.sankey || { nodes: [], links: [] };
  const liveNetwork = data?.network || [];
  const livePacketSizes = data?.packet_sizes || [];
  const liveArrivals = data?.inter_arrivals || [];
  const liveTimeline = data?.attack_timeline || [];
  const sankeyNames = liveSankey.nodes.map((node) => node.name);

  const exportCurrentChart = () => {
    const chartExport = getDashboardChartExport(view, data);
    downloadText(chartExport.filename, chartExport.content, "application/json");
  };

  return (
    <section className="dashboard-advanced" id="dashboard-deep-dives">
      <div className="section-heading">
        <div>
          <h2>Deep-Dive Visualization</h2>
          <p>The established flow, topology, timeline, and profiling views remain one click away.</p>
        </div>
        {view !== "processes" && <button type="button" className="button secondary" onClick={exportCurrentChart}>
          <DownloadSimple size={17} /> Export current chart
        </button>}
      </div>
      <SegmentedTabs
        items={[
          { id: "paths", label: "Sankey flow", icon: ShareNetwork },
          { id: "network", label: "Network graph", icon: ShareNetwork },
          { id: "processes", label: "Process connections", icon: ShareNetwork },
          { id: "profile", label: "Traffic profiling", icon: Pulse },
          { id: "timeline", label: "Attack timeline", icon: ClockCounterClockwise },
        ]}
        active={view}
        onChange={setView}
        label="Dashboard visualization"
        idPrefix={tabsId}
      />
      <TabPanel idPrefix={tabsId} id={view} className="panel advanced-chart-panel">
        {view === "paths" && (
          <div className="advanced-chart dashboard-view-target" id="sankey-flow" tabIndex={-1}>
            <div className="chart-heading roomy">
              <strong>Traffic flow · client → service → server</strong>
              <span>Width represents packet volume; hover a path for detail.</span>
            </div>
            {liveSankey.links.length ? (
              <>
                <div className="sankey-label-grid">
                  <div><span>Observed nodes</span><strong>{sankeyNames.slice(0, 2).join(" · ")}</strong></div>
                  <div><span>Services</span><strong>{sankeyNames.filter((name) => name.includes(" / ")).slice(0, 2).join(" · ") || "Protocol paths"}</strong></div>
                  <div><span>Destinations</span><strong>{sankeyNames.slice(-3).join(" · ")}</strong></div>
                </div>
                <ResponsiveContainer width="100%" height={300}>
                  <Sankey data={liveSankey} nodePadding={28} nodeWidth={12} margin={{ top: 10, right: 24, bottom: 10, left: 24 }} link={{ stroke: "#83aee0" }}>
                    <Tooltip />
                  </Sankey>
                </ResponsiveContainer>
              </>
            ) : (
              <ChartEmptyState label="No flow paths are available for this capture." />
            )}
          </div>
        )}
        {view === "network" && (
          <div className="network-layout dashboard-view-target" id="network-graph" tabIndex={-1}>
            <div className="advanced-chart">
              <div className="chart-heading roomy">
                <strong>Network communication graph</strong>
                <span>Node size reflects total connections; local nodes use the red home color.</span>
              </div>
              {liveNetwork.length ? (
                <ResponsiveContainer width="100%" height={355}>
                  <ScatterChart margin={{ top: 24, right: 24, bottom: 18, left: 18 }}>
                    <CartesianGrid stroke="#edf1f6" />
                    <XAxis type="number" dataKey="x" domain={[0, 100]} hide />
                    <YAxis type="number" dataKey="y" domain={[0, 100]} hide />
                    <ZAxis type="number" dataKey="size" range={[90, 1000]} />
                    <Tooltip cursor={{ strokeDasharray: "3 3" }} />
                    <Scatter data={liveNetwork} fill="#378fd7">
                      {liveNetwork.map((node) => <Cell key={node.name} fill={node.private ? "#ff3942" : "#378fd7"} />)}
                    </Scatter>
                  </ScatterChart>
                </ResponsiveContainer>
              ) : (
                <ChartEmptyState label="No network graph is available for this capture." />
              )}
            </div>
            <div className="network-key">
              {liveNetwork.map((node) => (
                <div key={node.name}>
                  <span className={node.private ? "home" : ""} />
                  <strong>{node.name}</strong>
                  <small>{node.size} weighted connections</small>
                </div>
              ))}
            </div>
          </div>
        )}
        {view === "processes" && <ProcessConnections item={activeCase} privateView={privateView} />}
        {view === "profile" && (
          <div className="profile-view">
            <div className="profile-charts">
              <div className="dashboard-view-target" id="packet-size-histogram" tabIndex={-1}>
                <div className="chart-heading roomy"><strong>Packet size distribution</strong><span>Bytes per packet</span></div>
                <ResponsiveContainer width="100%" height={245}>
                  <BarChart data={livePacketSizes}>
                    <CartesianGrid stroke="#edf1f6" vertical={false} />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10, fill: "#748096" }} />
                    <YAxis tick={{ fontSize: 10, fill: "#748096" }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#378fd7" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="dashboard-view-target" id="inter-arrival-histogram" tabIndex={-1}>
                <div className="chart-heading roomy"><strong>Inter-arrival distribution</strong><span>Seconds between packets</span></div>
                <ResponsiveContainer width="100%" height={245}>
                  <BarChart data={liveArrivals}>
                    <CartesianGrid stroke="#edf1f6" vertical={false} />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10, fill: "#748096" }} />
                    <YAxis tick={{ fontSize: 10, fill: "#748096" }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#3dbb6f" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
            <div className="heatmap-wrap dashboard-view-target" id="traffic-heatmap" tabIndex={-1}>
              <div className="chart-heading roomy">
                <strong id={`${tabsId}-heatmap-title`}>Traffic timeline heatmap · sampled packet activity</strong>
                <span id={`${tabsId}-heatmap-description`}>{profileHeat.length
                  ? "Brighter cells indicate more sampled packets in that interval."
                  : "No packet samples are available."}</span>
              </div>
              <div className="traffic-heatmap" role="img" aria-labelledby={`${tabsId}-heatmap-title`} aria-describedby={`${tabsId}-heatmap-description`}>
                {profileHeat.map((value, index) => <span key={index} data-level={value} />)}
              </div>
              <div className="heatmap-axis"><span>Start</span><span>25%</span><span>50%</span><span>75%</span><span>End</span></div>
            </div>
          </div>
        )}
        {view === "timeline" && (
          <div className="advanced-chart dashboard-view-target" id="attack-timeline" tabIndex={-1}>
            <div className="chart-heading roomy">
              <strong>Attack timeline</strong>
              <span>Analytical observations ordered by capture minute and severity.</span>
            </div>
            {liveTimeline.length ? (
              <ResponsiveContainer width="100%" height={350}>
                <ScatterChart margin={{ top: 25, right: 25, bottom: 25, left: 5 }}>
                  <CartesianGrid stroke="#edf1f6" />
                  <XAxis type="number" dataKey="time" name="Capture minute" unit=" min" domain={[0, 60]} tick={{ fontSize: 11, fill: "#748096" }} />
                  <YAxis
                    type="number"
                    dataKey="severity"
                    name="Severity"
                    domain={[0, 4]}
                    ticks={[0, 1, 2, 3, 4]}
                    tickFormatter={(value) => ["Info", "Low", "Medium", "High", "Critical"][value]}
                    width={70}
                    tick={{ fontSize: 11, fill: "#748096" }}
                  />
                  <ZAxis type="number" dataKey="size" range={[90, 360]} />
                  <Tooltip cursor={{ strokeDasharray: "3 3" }} />
                  <Scatter data={liveTimeline} fill="#f3aa35" />
                </ScatterChart>
              </ResponsiveContainer>
            ) : (
              <ChartEmptyState
                label="Attack timeline is not available for this analysis."
                detail="No attack-timeline data was provided, so this empty view is not evidence that nothing happened. Use Findings and Investigate for detections."
              />
            )}
          </div>
        )}
      </TabPanel>
    </section>
  );
}
