// @ts-check
import { useId } from "react";
import { ResponsiveContainer, Sankey, Tooltip } from "recharts";
import { ChartEmptyState } from "../../components/ChartEmptyState.jsx";

export function SankeyFlow({ data }) {
  const titleId = useId();
  const liveSankey = data?.sankey || { nodes: [], links: [] };
  const sankeyNames = liveSankey.nodes.map((node) => node.name);
  return (
    <section className="panel visualization-panel dashboard-view-target" id="sankey-flow" tabIndex={-1} aria-labelledby={titleId}>
      <div className="chart-heading roomy">
        <strong id={titleId}>Traffic flow · client → service → server</strong>
        <span>Width represents packet volume; hover a path for detail.</span>
      </div>
      {liveSankey.links.length ? (
        <>
          <div className="sankey-label-grid">
            <div><span>Observed nodes</span><strong>{sankeyNames.slice(0, 2).join(" · ")}</strong></div>
            <div><span>Services</span><strong>{sankeyNames.filter((name) => name.includes(" / ")).slice(0, 2).join(" · ") || "Protocol paths"}</strong></div>
            <div><span>Destinations</span><strong>{sankeyNames.slice(-3).join(" · ")}</strong></div>
          </div>
          <div className="visualization-canvas">
            <ResponsiveContainer width="100%" height="100%">
              <Sankey data={liveSankey} nodePadding={28} nodeWidth={12} margin={{ top: 10, right: 24, bottom: 10, left: 24 }} link={{ stroke: "#83aee0" }}>
                <Tooltip />
              </Sankey>
            </ResponsiveContainer>
          </div>
        </>
      ) : (
        <ChartEmptyState label="No flow paths are available for this capture." />
      )}
    </section>
  );
}

export default SankeyFlow;
