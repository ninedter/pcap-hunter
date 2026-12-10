// @ts-check
import { useState } from "react";
import { Funnel } from "@phosphor-icons/react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ReferenceLine,
  ResponsiveContainer,
  Text,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { formatTimelineTick, isMultiDayTimeline } from "../dashboardFilters.js";
import { fitLabel, labelAxisWidth } from "../lib/chartLabels.js";
import { ChartEmptyState } from "./ChartEmptyState.jsx";
import { pluralNoun } from "../lib/plural.js";

const TALKER_FONT_SIZE = 11;
// Fits every IPv4 address; longer labels widen the axis up to half the chart.
const TALKER_AXIS_MIN = 104;
// Recharts ends a left axis label tickSize (6) + tickMargin (2) px short of the plot.
const TALKER_LABEL_GAP = 8;

/**
 * A Top talkers label. One too long for the axis is shortened around a middle ellipsis; its full
 * value stays the hover title and, with the shortened text hidden, the name screen readers announce.
 */
function TalkerTick({ room = TALKER_AXIS_MIN - TALKER_LABEL_GAP, ...tickProps }) {
  const name = String(tickProps.payload?.value ?? "");
  const shown = fitLabel(name, room, TALKER_FONT_SIZE);
  if (shown === name) return <Text {...tickProps}>{name}</Text>;
  return (
    <g role="group">
      <title>{name}</title>
      <Text {...tickProps} aria-hidden="true">{shown}</Text>
    </g>
  );
}

export function ChartTooltip({ active = false, payload = [], label = "" } = {}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="chart-tooltip">
      <strong>{label}</strong>
      <span>{payload[0].value} {pluralNoun(payload[0].value, "flow")}</span>
    </div>
  );
}

export function TrafficOverview({
  expanded = false,
  data,
  activeProtocol = "All",
  activeTime = "",
  onProtocolSelect = undefined,
  onTimeSelect = undefined,
  onClearFilters = undefined,
  filterTarget = "overview",
  contextMode = "linked",
}) {
  const [showAllProtocols, setShowAllProtocols] = useState(false);
  const [talkerChartWidth, setTalkerChartWidth] = useState(0);
  const protocols = data?.protocols ?? [];
  const talkers = data?.top_talkers ?? [];
  const timeline = data?.traffic ?? [];
  const talkerAxisWidth = labelAxisWidth(talkers.map((row) => String(row.name)), talkerChartWidth, {
    min: TALKER_AXIS_MIN,
    fontSize: TALKER_FONT_SIZE,
    gap: TALKER_LABEL_GAP,
  });
  const totalFlows = data?.flows ?? protocols.reduce((sum, row) => sum + row.value, 0);
  const selectedProtocol = protocols.find((item) => item.name === activeProtocol);
  const hasLinkedFilter = Boolean(selectedProtocol || activeTime);
  const selectProtocol = (name) => onProtocolSelect?.(activeProtocol === name ? "All" : name);
  const interactiveCopy = contextMode === "workspace"
    ? "All-capture flow context; replay filters and widgets follow below."
    : filterTarget === "map"
      ? "Click a protocol or time point to filter the world map"
      : "Click a protocol or time point to filter this traffic overview";
  const summaryLabel = contextMode === "workspace"
    ? "Replay widgets filtered; all-capture overview marker"
    : filterTarget === "map"
      ? "Map"
      : "Traffic overview";
  const compactProtocols = protocols.slice(0, 6);
  const visibleProtocols = showAllProtocols || !selectedProtocol || compactProtocols.some((item) => item.name === selectedProtocol.name)
    ? (showAllProtocols ? protocols : compactProtocols)
    : [...compactProtocols, selectedProtocol];

  return (
    <section className={`traffic-section ${expanded ? "expanded" : ""}`}>
      <div className="section-heading">
        <div>
          <h2>Traffic overview</h2>
          <p>{onProtocolSelect || onTimeSelect ? interactiveCopy : "Protocol distribution, top talkers, and traffic volume over time."}</p>
        </div>
        {expanded && (
          <div className={`linked-filter-summary ${hasLinkedFilter ? "active" : ""}`} aria-live="polite">
            <Funnel size={16} aria-hidden="true" />
            {contextMode === "workspace" ? (
              <>
                <span>
                  {selectedProtocol
                    ? `Replay widgets filtered by ${selectedProtocol.name}; protocol counts remain all-capture.`
                    : activeTime
                      ? `All-capture overview point marked at ${activeTime} UTC; replay range is unchanged.`
                      : "All-capture protocol counts; replay filters and overview markers are controlled separately."}
                </span>
                {hasLinkedFilter && <button type="button" onClick={onClearFilters}>Clear</button>}
              </>
            ) : hasLinkedFilter ? (
              <>
                <span>{summaryLabel} filtered by {[selectedProtocol?.name, activeTime && `${activeTime} UTC`].filter(Boolean).join(" · ")}</span>
                <button type="button" onClick={onClearFilters}>Clear</button>
              </>
            ) : (
              <span>{filterTarget === "map" ? "Visualizations linked to map" : "Filters ready"}</span>
            )}
          </div>
        )}
      </div>
      <div className="traffic-card">
        <div className="protocol-panel">
          {protocols.length ? (
            <>
              <div
                className="donut-wrap"
                aria-label={
                  contextMode === "workspace"
                    ? "All-capture protocol counts; selecting a protocol filters the replay widgets below"
                    : onProtocolSelect
                      ? "Interactive protocol distribution"
                      : "Protocol distribution"
                }
              >
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={protocols}
                      dataKey="value"
                      innerRadius={expanded ? 49 : 42}
                      outerRadius={expanded ? 64 : 58}
                      paddingAngle={1}
                      stroke="#fff"
                      strokeWidth={2}
                      onClick={(entry) => entry?.name && selectProtocol(entry.name)}
                      className={onProtocolSelect ? "interactive-donut" : undefined}
                    >
                      {protocols.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} opacity={selectedProtocol && selectedProtocol.name !== entry.name ? 0.28 : 1} />
                      ))}
                    </Pie>
                  </PieChart>
                </ResponsiveContainer>
                <span className="donut-total">
                  <strong>{selectedProtocol?.value ?? totalFlows}</strong>
                  {selectedProtocol?.name ?? "Flows"}
                </span>
              </div>
              <div className="legend-wrap">
                <div className="legend" id="traffic-protocol-flow-counts" aria-label="Protocol flow counts">
                  {visibleProtocols.map((item) => (
                    onProtocolSelect ? (
                      <button
                        type="button"
                        className={activeProtocol === item.name ? "active" : ""}
                        aria-pressed={activeProtocol === item.name}
                        onClick={() => selectProtocol(item.name)}
                        key={item.name}
                        title={
                          contextMode === "workspace"
                            ? `Filter replay widgets to ${item.name}; counts remain all-capture`
                            : `Filter the ${filterTarget === "map" ? "map" : "traffic overview"} to ${item.name}`
                        }
                      >
                        <span className="legend-dot" style={{ background: item.color }} />
                        <span className="legend-name">{item.name}</span>
                        <b>{item.value}</b>
                      </button>
                    ) : (
                      <div key={item.name} title={`${item.name}: ${item.value} ${pluralNoun(item.value, "flow")}`}>
                        <span className="legend-dot" style={{ background: item.color }} />
                        <span className="legend-name">{item.name}</span>
                        <b>{item.value}</b>
                      </div>
                    )
                  ))}
                </div>
                {protocols.length > 6 && (
                  <button
                    type="button"
                    className="protocol-disclosure compact"
                    onClick={() => setShowAllProtocols((current) => !current)}
                    aria-expanded={showAllProtocols}
                    aria-controls="traffic-protocol-flow-counts"
                  >
                    {showAllProtocols ? "Show fewer flow protocols" : `Show all ${protocols.length} flow protocols`}
                  </button>
                )}
              </div>
            </>
          ) : (
            <ChartEmptyState label="No protocol flow counts are available for this capture." />
          )}
        </div>
        <div className="chart-panel">
          <div className="chart-heading">
            <strong>Top talkers</strong>
            <span>By total bytes</span>
          </div>
          <ResponsiveContainer width="100%" height={expanded ? 190 : 126} onResize={(width) => setTalkerChartWidth(Math.round(width))}>
            <BarChart data={talkers} layout="vertical" margin={{ left: 8, right: 28, top: 4, bottom: 4 }}>
              <XAxis type="number" hide />
              <YAxis
                type="category"
                dataKey="name"
                width={talkerAxisWidth}
                tick={<TalkerTick room={talkerAxisWidth - TALKER_LABEL_GAP} fill="#66728a" fontSize={TALKER_FONT_SIZE} />}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip />
              <Bar dataKey="bytes" fill="#3d9bea" radius={[0, 5, 5, 0]} barSize={7} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div
          className={`chart-panel timeline-panel ${onTimeSelect ? "interactive-chart-panel" : ""}`}
          data-testid={onTimeSelect ? "traffic-timeline-chart" : undefined}
          role={onTimeSelect ? "group" : undefined}
          aria-label={
            onTimeSelect
              ? contextMode === "workspace"
                ? "All-capture traffic timeline with an overview-only time marker"
                : `Traffic timeline ${filterTarget === "map" ? "map" : "workspace"} filter`
              : undefined
          }
        >
          <div className="chart-heading">
            <strong>Traffic over time</strong>
            <span>
              {contextMode === "workspace"
                ? activeTime
                  ? `All-capture overview point marked at ${activeTime} UTC; replay range is unchanged · click again to clear`
                  : "All-capture flows per minute · click a point to mark it without changing replay range"
                : activeTime
                  ? `${summaryLabel} filtered to ${activeTime} UTC · click again to clear`
                  : onTimeSelect
                    ? `Flows per minute · click a point to filter the ${filterTarget === "map" ? "map" : "traffic overview"}`
                    : "Flows per minute"}
            </span>
          </div>
          <ResponsiveContainer width="100%" height={expanded ? 195 : 132}>
            <AreaChart
              data={timeline}
              margin={{ left: 4, right: 8, top: 10, bottom: 0 }}
              onClick={(state) => state?.activeLabel && onTimeSelect?.(activeTime === state.activeLabel ? "" : state.activeLabel)}
            >
              <CartesianGrid stroke="#eef1f6" vertical={false} />
              <XAxis
                dataKey="time"
                tickFormatter={formatTimelineTick}
                tick={{ fill: "#77839a", fontSize: 10 }}
                axisLine={{ stroke: "#dce2eb" }}
                tickLine={false}
                interval={isMultiDayTimeline(timeline) ? "preserveStartEnd" : 2}
                minTickGap={14}
              />
              <YAxis allowDecimals={false} tick={{ fill: "#77839a", fontSize: 10 }} axisLine={false} tickLine={false} />
              <Tooltip content={<ChartTooltip />} />
              {activeTime && <ReferenceLine x={activeTime} stroke="#ff3942" strokeWidth={2} strokeDasharray="4 3" />}
              <Area
                type="monotone"
                dataKey="flows"
                stroke="#3d9bea"
                strokeWidth={2.3}
                fill="#e9f4fe"
                activeDot={{ r: 5, fill: "#ff3942", stroke: "#fff", strokeWidth: 2 }}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}
