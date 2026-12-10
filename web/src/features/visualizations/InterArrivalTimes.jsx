// @ts-check
import { useId } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export function InterArrivalTimes({ data }) {
  const titleId = useId();
  const liveArrivals = data?.inter_arrivals || [];
  return (
    <section className="panel visualization-panel dashboard-view-target" id="inter-arrival-histogram" tabIndex={-1} aria-labelledby={titleId}>
      <div className="chart-heading roomy"><strong id={titleId}>Inter-arrival distribution</strong><span>Seconds between packets</span></div>
      <div className="visualization-canvas">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={liveArrivals}>
            <CartesianGrid stroke="#edf1f6" vertical={false} />
            <XAxis dataKey="bucket" tick={{ fontSize: 10, fill: "#748096" }} />
            <YAxis tick={{ fontSize: 10, fill: "#748096" }} />
            <Tooltip />
            <Bar dataKey="count" fill="#3dbb6f" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

export default InterArrivalTimes;
