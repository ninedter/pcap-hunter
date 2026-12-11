// @ts-check
import { ArrowsLeftRight, ChartLine, Copy, GlobeHemisphereWest } from "@phosphor-icons/react";
import { formatTrafficBytes } from "../dashboardFilters.js";
import { ChartEmptyState } from "./ChartEmptyState.jsx";
import { groupedPlural, pluralNoun } from "../lib/plural.js";

/** @param {{ summary?: Record<string, any>, replay?: Record<string, any> }} props */
export function CaptureScope({ summary = {}, replay = {} }) {
  const selectedBytes = Number(summary.capture_file_bytes) || 0;
  const parsedBytes = Number(summary.parsed_traffic_bytes) || 0;
  const parsedPackets = Number(summary.parsed_packet_count) || 0;
  const returnedEvents = Math.max(0, Number(replay.returned_event_count) || 0);
  const sampledEvents = Math.max(0, Number(replay.sampled_event_count) || 0);
  const byteCoverage = String(summary.byte_coverage || "unknown").toLowerCase();
  const replayCoverage = String(replay.coverage || "unavailable").toLowerCase();
  const incomplete = ["partial", "unknown"].includes(byteCoverage) || ["sampled", "unavailable"].includes(replayCoverage) || Boolean(replay.truncated);
  const selectedLabel = selectedBytes ? formatTrafficBytes(selectedBytes) : "Capture file size unavailable";
  const parsedLabel = parsedBytes
    ? formatTrafficBytes(parsedBytes)
    : parsedPackets
      ? `Parsed byte total unavailable · ${groupedPlural(parsedPackets, "parsed packet")}`
      : "No parsed flow traffic";
  const sampleLabel = returnedEvents || sampledEvents
    ? `${groupedPlural(returnedEvents, "returned replay event")} from ${groupedPlural(sampledEvents, "sampled event")}`
    : "No replay sample events";
  const asDate = (value) => new Date(typeof value === "number" ? value * 1000 : value);
  const hasTimeRange = summary.first_seen !== null && summary.first_seen !== undefined && summary.last_seen !== null && summary.last_seen !== undefined;
  const durationSeconds = Number(summary.duration_seconds);
  const timeRange = hasTimeRange ? `${asDate(summary.first_seen).toLocaleString()} – ${asDate(summary.last_seen).toLocaleString()}` : "Time range unavailable";
  // The noun follows the digits shown: 0.95 and 1.04 both display "1". Math.round matches the
  // formatter's half-up rounding here; toFixed would not (0.95 → "0.9").
  const duration = Number.isFinite(durationSeconds)
    ? `${durationSeconds.toLocaleString(undefined, { maximumFractionDigits: 1 })}\u00a0${pluralNoun(Math.round(durationSeconds * 10) / 10, "second")}`
    : "Duration unavailable";

  return (
    <section className="capture-scope panel" aria-label="Current capture scope">
      <div className="capture-scope-head">
        <span className="eyebrow">Current capture scope</span>
        <strong>{incomplete ? "Capture file / parsed flow traffic / replay sample" : "Capture file coverage"}</strong>
        <small>{timeRange} · {duration}</small>
      </div>
      <p>
        <b>Capture file</b> {selectedLabel} <span>·</span> <b>Parsed flow traffic</b> {parsedLabel} <span>·</span> <b>Returned / sampled replay events</b> {sampleLabel}
        {incomplete && <em>Coverage is incomplete</em>} <i>Byte coverage: {byteCoverage}</i>
      </p>
    </section>
  );
}

/** @param {{ summary?: Record<string, any>, fallback?: Record<string, any>, replayScope?: Record<string, any> }} props */
export function CaptureMetricCards({ summary = {}, fallback = {}, replayScope = undefined }) {
  const scoped = replayScope && typeof replayScope === "object";
  const metrics = [
    { label: scoped ? "Replay sample events" : "Packets", value: Number(scoped ? replayScope.event_count : (summary.packet_count ?? fallback.packets ?? 0)).toLocaleString(), icon: Copy },
    { label: scoped ? "Replay sample bytes" : "Parsed traffic", value: formatTrafficBytes(scoped ? replayScope.bytes : (summary.parsed_traffic_bytes ?? 0)), hint: scoped ? "Known returned-event lengths only" : `${String(summary.byte_coverage || "unknown")} coverage`, icon: ChartLine },
    { label: scoped ? "Replay sample flows" : "Flows", value: Number(scoped ? replayScope.flow_count : (summary.flow_count ?? fallback.flows ?? 0)).toLocaleString(), icon: ArrowsLeftRight },
    { label: scoped ? "Replay endpoints" : "IP hosts", value: Number(scoped ? replayScope.endpoint_count : (summary.endpoint_count ?? 0)).toLocaleString(), icon: GlobeHemisphereWest },
  ];
  return (
    <section className="dashboard-summary capture-metric-cards">
      {metrics.map(({ label, value, hint, icon: Icon }) => (
        <article key={label}>
          <span aria-hidden="true"><Icon size={22} weight="duotone" /></span>
          <div>
            <small>{label}</small>
            <strong>{value}</strong>
            {hint && <small>{hint}</small>}
          </div>
        </article>
      ))}
    </section>
  );
}

export function EndpointRanking({ endpoints = [], onOpen, actionLabel, description }) {
  const largest = Math.max(0, ...endpoints.map((row) => Number(row.bytes) || 0));
  const rankedEndpoints = endpoints.slice(0, 10);
  return (
    <section className="endpoint-ranking panel">
      <div className="panel-title compact">
        <div>
          <h2>Endpoint volume ranking</h2>
          <p>{description}</p>
        </div>
        <span className="eyebrow">Bytes</span>
      </div>
      {endpoints.length ? (
        <div className="endpoint-ranking-list" id="endpoint-volume-ranking">
          {rankedEndpoints.map((row) => {
            const bytes = Number(row.bytes) || 0;
            const packets = Number(row.packets) || 0;
            const flows = Number(row.flow_count) || 0;
            const width = largest ? Math.max(2, bytes / largest * 100) : 0;
            return (
              <button type="button" key={row.ip} onClick={() => onOpen(row.ip)}>
                <span className="endpoint-ip">{row.ip}<span className="visually-hidden">,</span></span>{" "}
                <span className="endpoint-bytes">{formatTrafficBytes(bytes)}<span className="visually-hidden">,</span></span>{" "}
                <span className="endpoint-meter" aria-hidden="true"><i style={{ width: `${width}%` }} /></span>
                <small>{packets.toLocaleString()} packet{packets === 1 ? "" : "s"}<span className="visually-hidden">,</span> <span aria-hidden="true">·</span> {flows.toLocaleString()} flow{flows === 1 ? "" : "s"}</small>{" "}
                <span className="visually-hidden">— {actionLabel}</span>
              </button>
            );
          })}
        </div>
      ) : (
        <ChartEmptyState label="No endpoint byte ranking is available for this capture." />
      )}
    </section>
  );
}
