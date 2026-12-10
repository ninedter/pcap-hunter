// @ts-check
import { useId } from "react";
import { CartesianGrid, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";
import { ChartEmptyState } from "../../components/ChartEmptyState.jsx";
import { pluralNoun } from "../../lib/plural.js";
import { timelineAxis } from "../../lib/timelineAxis.js";

/** Marker areas in px², smallest to largest severity. @type {[number, number]} */
const MARKER_AREA = [90, 360];
/** Inset the plot by the largest marker's radius plus a gap, so no marker touches an axis line or its labels. */
const AXIS_INSET = Math.ceil(Math.sqrt(MARKER_AREA[1] / Math.PI)) + 6;

export function AttackTimeline({ data }) {
  const titleId = useId();
  const liveTimeline = data?.attack_timeline || [];
  const axis = timelineAxis(liveTimeline, data?.capture_summary?.duration_seconds);
  const formatTime = (value) => `${value} ${axis.unit === "days" ? pluralNoun(value, "day") : axis.unit}`;
  return (
    <section className="panel visualization-panel dashboard-view-target" id="attack-timeline" tabIndex={-1} aria-labelledby={titleId}>
      <div className="chart-heading roomy">
        <strong id={titleId}>Attack timeline</strong>
        <span>Analytical observations by time from capture start and severity.</span>
      </div>
      {axis.points.length ? (
        <div className="visualization-canvas">
          <ResponsiveContainer width="100%" height="100%">
            <ScatterChart margin={{ top: 25, right: 25, bottom: 25, left: 5 }}>
              <CartesianGrid stroke="#edf1f6" />
              <XAxis
                type="number"
                dataKey="x"
                name="Time from capture start"
                tickFormatter={formatTime}
                domain={axis.domain}
                ticks={axis.ticks}
                padding={{ left: AXIS_INSET, right: AXIS_INSET }}
                tick={{ fontSize: 11, fill: "#748096" }}
              />
              <YAxis
                type="number"
                dataKey="severity"
                name="Severity"
                domain={[0, 4]}
                ticks={[0, 1, 2, 3, 4]}
                tickFormatter={(value) => ["Info", "Low", "Medium", "High", "Critical"][value]}
                width={70}
                padding={{ top: AXIS_INSET, bottom: AXIS_INSET }}
                tick={{ fontSize: 11, fill: "#748096" }}
              />
              <ZAxis type="number" dataKey="size" range={MARKER_AREA} />
              <Tooltip
                cursor={{ strokeDasharray: "3 3" }}
                formatter={(value, _name, entry) => entry.dataKey === "x" ? formatTime(value) : value}
              />
              <Scatter data={axis.points} fill="#f3aa35" />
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
