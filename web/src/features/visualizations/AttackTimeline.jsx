// @ts-check
import { useId } from "react";
import { CartesianGrid, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";
import { ChartEmptyState } from "../../components/ChartEmptyState.jsx";

export function AttackTimeline({ data }) {
  const titleId = useId();
  const liveTimeline = data?.attack_timeline || [];
  return (
    <section className="panel visualization-panel dashboard-view-target" id="attack-timeline" tabIndex={-1} aria-labelledby={titleId}>
      <div className="chart-heading roomy">
        <strong id={titleId}>Attack timeline</strong>
        <span>Analytical observations ordered by capture minute and severity.</span>
      </div>
      {liveTimeline.length ? (
        <div className="visualization-canvas">
          <ResponsiveContainer width="100%" height="100%">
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
        </div>
      ) : (
        <ChartEmptyState
          label="Attack timeline is not available for this analysis."
          detail="No attack-timeline data was provided, so this empty view is not evidence that nothing happened. Use Findings and Investigate for detections."
        />
      )}
    </section>
  );
}

export default AttackTimeline;
