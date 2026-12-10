// @ts-check
import { useId } from "react";

export function TrafficHeatmap({ data }) {
  const id = useId();
  const profileHeat = data?.heatmap || [];
  return (
    <section className="panel visualization-panel dashboard-view-target" id="traffic-heatmap" tabIndex={-1} aria-labelledby={`${id}-heatmap-title`}>
      <div className="chart-heading roomy">
        <strong id={`${id}-heatmap-title`}>Traffic timeline heatmap · sampled packet activity</strong>
        <span id={`${id}-heatmap-description`}>{profileHeat.length
          ? "Brighter cells indicate more sampled packets in that interval."
          : "No packet samples are available."}</span>
      </div>
      <div className="traffic-heatmap" role="img" aria-labelledby={`${id}-heatmap-title`} aria-describedby={`${id}-heatmap-description`}>
        {profileHeat.map((value, index) => <span key={index} data-level={value} />)}
      </div>
      <div className="heatmap-axis"><span>Start</span><span>25%</span><span>50%</span><span>75%</span><span>End</span></div>
    </section>
  );
}

export default TrafficHeatmap;
