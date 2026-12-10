// @ts-check
import { useId } from "react";
import { CartesianGrid, Cell, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";
import { ChartEmptyState } from "../../components/ChartEmptyState.jsx";
import { pluralNoun } from "../../lib/plural.js";

export function NetworkGraph({ data }) {
  const titleId = useId();
  const liveNetwork = data?.network || [];
  return (
    <section className="panel visualization-panel network-layout dashboard-view-target" id="network-graph" tabIndex={-1} aria-labelledby={titleId}>
      <div className="network-chart">
        <div className="chart-heading roomy">
          <strong id={titleId}>Network communication graph</strong>
          <span>Node size reflects total connections; local nodes use the red home color.</span>
        </div>
        {liveNetwork.length ? (
          <div className="visualization-canvas">
            <ResponsiveContainer width="100%" height="100%">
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
          </div>
        ) : (
          <ChartEmptyState label="No network graph is available for this capture." />
        )}
      </div>
      <div className="network-key">
        {liveNetwork.map((node) => (
          <div key={node.name}>
            <span className={node.private ? "home" : ""} />
            <strong>{node.name}</strong>
            <small>{node.size} {pluralNoun(node.size, "weighted connection")}</small>
          </div>
        ))}
      </div>
    </section>
  );
}

export default NetworkGraph;
