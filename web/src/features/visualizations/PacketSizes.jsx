// @ts-check
import { useId } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export function PacketSizes({ data }) {
  const titleId = useId();
  const livePacketSizes = data?.packet_sizes || [];
  return (
    <section className="panel visualization-panel dashboard-view-target" id="packet-size-histogram" tabIndex={-1} aria-labelledby={titleId}>
      <div className="chart-heading roomy"><strong id={titleId}>Packet size distribution</strong><span>Bytes per packet</span></div>
      <div className="visualization-canvas">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={livePacketSizes}>
            <CartesianGrid stroke="#edf1f6" vertical={false} />
            <XAxis dataKey="bucket" tick={{ fontSize: 10, fill: "#748096" }} />
            <YAxis tick={{ fontSize: 10, fill: "#748096" }} />
            <Tooltip />
            <Bar dataKey="count" fill="#378fd7" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

export default PacketSizes;
