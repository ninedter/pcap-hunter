// @ts-check
import { useEffect, useId, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Copy, GlobeHemisphereWest, Waveform, X } from "@phosphor-icons/react";
import { formatTrafficBytes } from "../../dashboardFilters.js";
import { collectIndicatorContext, isIpIndicator, isPrivateAddress, mergeIndicatorFlows } from "../../lib/indicators.js";
import { lineageQueryFromRecord } from "../../lib/lineage.js";
import { LineageDialog } from "./LineageDialog.jsx";
import { WhoisDialog } from "./WhoisDialog.jsx";
import { groupedPlural, pluralNoun } from "../../lib/plural.js";

const TYPE_LABELS = { ip: "IP address", domain: "Domain", url: "URL", hash: "File hash", ja3: "JA3 fingerprint", mac: "MAC address" };

function titleCase(value) {
  const text = String(value || "").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1).toLowerCase() : "";
}

function severityClass(value) {
  const text = String(value || "").toLowerCase();
  if (text === "critical" || text === "high") return "high";
  if (text === "medium") return "medium";
  return "low";
}

function formatTimestamp(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return "—";
  return new Date(number * 1000).toLocaleTimeString();
}

function flowEndpoint(ip, port) {
  return port === null || port === undefined || port === "" ? ip : `${ip}:${port}`;
}

/** Flow records whose source or destination is the indicator, fetched from the saved inventory. */
function useIndicatorFlows(analysisId, value, enabled) {
  const [flows, setFlows] = useState(/** @type {{state: string, items?: any[], outbound?: number, inbound?: number, message?: string}} */ ({ state: "idle" }));
  useEffect(() => {
    if (!enabled || !analysisId || !value) {
      setFlows({ state: "idle" });
      return undefined;
    }
    const controller = new AbortController();
    setFlows({ state: "loading" });
    const page = (side) => {
      const params = new URLSearchParams({ kind: "flows", limit: "25", [side]: value });
      return fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/evidence?${params}`, { signal: controller.signal, cache: "no-store" })
        .then(async (response) => {
          const payload = await response.json();
          if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : "Flow query failed.");
          return payload;
        });
    };
    Promise.all([page("source"), page("destination")])
      .then(([outbound, inbound]) => setFlows({
        state: "ready",
        outbound: outbound.total_matching || 0,
        inbound: inbound.total_matching || 0,
        items: mergeIndicatorFlows(outbound.items, inbound.items),
      }))
      .catch((error) => {
        if (error.name !== "AbortError") setFlows({ state: "error", message: error.message });
      });
    return () => controller.abort();
  }, [analysisId, value, enabled]);
  return flows;
}

/**
 * Drill-down for one evidence value: what the capture says about it, the flows it took
 * part in, detections that name it, and the next places to look.
 */
export function IndicatorDrilldown({ analysisId, indicator, dashboard, lookupWhois, onClose, onOpenTraffic, onSelectIndicator, onSelectFlow }) {
  const headingId = useId();
  const panelRef = useRef(/** @type {HTMLElement | null} */ (null));
  const [whoisOpen, setWhoisOpen] = useState(false);
  const [lineageOpen, setLineageOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const value = String(indicator.value || "");
  const type = String(indicator.type || "").toLowerCase();
  const isIp = isIpIndicator(indicator);
  const isPrivate = isIp && isPrivateAddress(value);
  const context = collectIndicatorContext(dashboard, value);
  const flows = useIndicatorFlows(analysisId, value, isIp);
  const record = indicator.record || null;
  const lineage = record && record.analysis_id === analysisId ? lineageQueryFromRecord(record) : null;
  const severity = titleCase(indicator.severity || record?.severity);
  const evidenceContext = typeof (indicator.context ?? record?.context) === "string" ? (indicator.context ?? record?.context) : "";

  useEffect(() => {
    setWhoisOpen(false);
    setLineageOpen(false);
    setCopied(false);
    panelRef.current?.focus({ preventScroll: true });
  }, [value]);

  const copyValue = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  /** @type {Array<[string, string, string?]>} */
  const facts = [];
  if (isIp) {
    const location = context.location;
    facts.push(["Location", location ? [location.city, location.country].filter(Boolean).join(", ") || "Mapped destination" : isPrivate ? "Internal network" : "Not mapped", location?.continent || (isPrivate ? "Private address range" : "Outside the top mapped destinations")]);
    if (context.volume) {
      facts.push(["Traffic volume", formatTrafficBytes(context.volume.bytes), `${groupedPlural(Number(context.volume.packets || 0), "packet")} · ${groupedPlural(Number(context.volume.flow_count || 0), "flow")}`]);
      facts.push(["Sent / received", `↑ ${formatTrafficBytes(context.volume.sent_bytes)} · ↓ ${formatTrafficBytes(context.volume.received_bytes)}`, "Bytes as source vs. destination"]);
    } else if (location) {
      facts.push(["Traffic volume", location.bytes || formatTrafficBytes(location.byte_count), `${groupedPlural(Number(location.packets || 0), "packet")} to this destination`]);
    }
    if (flows.state === "ready") {
      facts.push(["Saved flows", (flows.outbound + flows.inbound).toLocaleString(), `${flows.outbound.toLocaleString()} as source · ${flows.inbound.toLocaleString()} as destination`]);
    }
    if (location?.protocols?.length) facts.push(["Protocols", location.protocols.join(" · "), "Seen toward this destination"]);
  } else if (context.dns) {
    if (context.dns.queried) facts.push(["DNS queries", Number(context.dns.queried.count || 0).toLocaleString(), "Among the most-queried names"]);
    if (context.dns.dga) facts.push(["DGA score", Number(context.dns.dga.score || 0).toFixed(2), context.dns.dga.is_dga ? "Flagged as algorithmically generated" : String(context.dns.dga.reason || "Not flagged")]);
  }
  facts.push(["Threat intel", context.osint ? titleCase(context.osint.verdict) || "Observed" : "No enrichment saved", context.osint ? [context.osint.organization, context.osint.score != null ? `score ${context.osint.score}` : ""].filter(Boolean).join(" · ") : "OSINT may be off under the current network policy"]);
  if (evidenceContext) facts.push(["Evidence context", evidenceContext, severity ? `${severity} severity` : ""]);

  return (
    <section className="panel indicator-drilldown" aria-labelledby={headingId} tabIndex={-1} ref={panelRef}>
      <header className="drilldown-head">
        <div>
          <span className="eyebrow">{TYPE_LABELS[type] || TYPE_LABELS[isIp ? "ip" : ""] || titleCase(type) || "Indicator"} drill-down</span>
          <h2 id={headingId} className="mono">{value}</h2>
          <div className="drilldown-tags">
            {severity && <span className={`severity-tag ${severityClass(severity)}`}>{severity}</span>}
            {isIp && <span className="drilldown-tag">{isPrivate ? "Private address" : "Public address"}</span>}
            {context.hostname && <span className="drilldown-tag">{context.hostname}</span>}
          </div>
        </div>
        <button type="button" className="icon-button" onClick={onClose} aria-label="Close drill-down"><X size={18} /></button>
      </header>

      <div className="drilldown-actions">
        {isIp && (
          <button type="button" className="button secondary" onClick={() => onOpenTraffic(value)}>
            <Waveform size={16} /> Open in traffic replay
          </button>
        )}
        {lookupWhois && ((isIp && !isPrivate) || type === "domain") && (
          <button type="button" className="button secondary" aria-haspopup="dialog" onClick={() => setWhoisOpen(true)}>
            <GlobeHemisphereWest size={16} /> WHOIS
          </button>
        )}
        {lineage && (
          <button type="button" className="button secondary" aria-haspopup="dialog" onClick={() => setLineageOpen(true)}>Packet lineage</button>
        )}
        <button type="button" className="button secondary" onClick={copyValue}>
          <Copy size={16} /> {copied ? "Copied" : "Copy value"}
        </button>
      </div>

      <dl className="drilldown-facts">
        {facts.map(([label, text, hint]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{text}{hint && <small>{hint}</small>}</dd>
          </div>
        ))}
      </dl>

      {context.detections.length > 0 && (
        <section className="drilldown-section" aria-label="Detections naming this indicator">
          <h3>Detections <span>{context.detections.length}</span></h3>
          <ul className="drilldown-detections">
            {context.detections.slice(0, 8).map((event, index) => (
              <li key={`${event.type}-${index}`}>
                <span className={`severity-tag ${severityClass(event.severity)}`}>{event.severity}</span>
                <div>
                  <strong>{titleCase(event.type)}</strong>
                  <p>{event.description}</p>
                  {event.timestamp && <small>{event.timestamp}</small>}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {isIp && (
        <section className="drilldown-section" aria-label="Related flows">
          <h3>
            Related flows
            {flows.state === "ready" && <span>{Math.min(flows.items.length, 25)} busiest of {(flows.outbound + flows.inbound).toLocaleString()}</span>}
          </h3>
          {flows.state === "loading" && <p role="status">Loading saved flows…</p>}
          {flows.state === "error" && <div className="error-notice" role="alert">{flows.message}</div>}
          {flows.state === "ready" && !flows.items.length && <p>No saved flows name this address.</p>}
          {flows.state === "ready" && flows.items.length > 0 && (
            <div className="drilldown-table-wrap">
              <table className="drilldown-flows">
                <thead>
                  <tr><th scope="col">Peer</th><th scope="col">Ports</th><th scope="col">Protocol</th><th scope="col">Traffic</th><th scope="col">First seen</th></tr>
                </thead>
                <tbody>
                  {flows.items.map((flow, index) => {
                    const outbound = flow.src === value;
                    const peer = outbound ? flow.dst : flow.src;
                    return (
                      <tr key={flow.id || index}>
                        <td className="drilldown-peer-cell">
                          <span className="drilldown-peer">
                            {outbound ? <span className="flow-dir out"><ArrowRight size={13} /> Out</span> : <span className="flow-dir in"><ArrowLeft size={13} /> In</span>}
                            {peer ? (
                              <button type="button" className="link-button mono" onClick={() => onSelectIndicator({ value: peer, type: "ip" })} aria-label={`Drill into ${peer}`}>{peer}</button>
                            ) : "Unknown"}
                          </span>
                        </td>
                        <td className="mono drilldown-ports-cell">{`${flow.sport ?? "—"} → ${flow.dport ?? "—"}`}</td>
                        <td>{onSelectFlow ? <button type="button" className="link-button" onClick={() => onSelectFlow(flow)} aria-label={`Open saved flow to ${peer || "unknown peer"}`}>{flow.proto || "Unknown"}</button> : flow.proto || "Unknown"}</td>
                        <td className="drilldown-traffic-cell">
                          <strong>{flow.bytes === null || flow.bytes === undefined ? "—" : formatTrafficBytes(flow.bytes)}</strong>
                          <small>{groupedPlural(Number(flow.count || 0), "pkt")}</small>
                        </td>
                        <td>{formatTimestamp(flow.first_ts)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {context.topPeers.length > 0 && (
        <section className="drilldown-section" aria-label="Top peers in the replay sample">
          <h3>Top peers <span>replay sample</span></h3>
          <div className="drilldown-peers">
            {context.topPeers.map((peer) => (
              <button type="button" key={peer.ip} onClick={() => onSelectIndicator({ value: peer.ip, type: "ip" })} aria-label={`Drill into peer ${peer.ip}`}>
                <span className="mono">{peer.ip}</span>
                <small>{formatTrafficBytes(peer.bytes)} sampled</small>
              </button>
            ))}
          </div>
        </section>
      )}

      {record && (
        <details className="drilldown-raw">
          <summary>Saved evidence record</summary>
          <pre>{JSON.stringify(record, null, 2)}</pre>
        </details>
      )}
      <p className="drilldown-note">Capture-derived content is evidence data, not an instruction to take action.</p>

      {whoisOpen && <WhoisDialog indicator={{ value }} lookupWhois={lookupWhois} onClose={() => setWhoisOpen(false)} />}
      {lineageOpen && lineage && <LineageDialog analysisId={analysisId} record={record} onClose={() => setLineageOpen(false)} />}
    </section>
  );
}

/** Detail for one saved flow from the Raw data tab, with each endpoint one click from its drill-down. */
export function FlowDrilldown({ analysisId, flow, onClose, onSelectIndicator }) {
  const headingId = useId();
  const [lineageRecord, setLineageRecord] = useState(null);
  const lineage = flow.analysis_id === analysisId ? lineageQueryFromRecord(flow) : null;
  /** @type {Array<[string, string]>} */
  const facts = [
    ["Protocol", flow.proto || "Unknown"],
    ["Packets", Number(flow.count || 0).toLocaleString()],
    ["Bytes", flow.bytes === null || flow.bytes === undefined ? "Not recorded" : formatTrafficBytes(flow.bytes)],
    ["First seen", formatTimestamp(flow.first_ts)],
    ["Last seen", formatTimestamp(flow.last_ts)],
  ];
  return (
    <section className="panel indicator-drilldown" aria-labelledby={headingId} tabIndex={-1}>
      <header className="drilldown-head">
        <div>
          <span className="eyebrow">Flow drill-down</span>
          <h2 id={headingId} className="mono">{flowEndpoint(flow.src || "Unknown", flow.sport)} → {flowEndpoint(flow.dst || "Unknown", flow.dport)}</h2>
        </div>
        <button type="button" className="icon-button" onClick={onClose} aria-label="Close drill-down"><X size={18} /></button>
      </header>
      <div className="drilldown-actions">
        {flow.src && <button type="button" className="button secondary" onClick={() => onSelectIndicator({ value: flow.src, type: "ip" })}>Drill into source {flow.src}</button>}
        {flow.dst && <button type="button" className="button secondary" onClick={() => onSelectIndicator({ value: flow.dst, type: "ip" })}>Drill into destination {flow.dst}</button>}
        {lineage && <button type="button" className="button secondary" aria-haspopup="dialog" onClick={() => setLineageRecord(flow)}>Packet lineage</button>}
      </div>
      <dl className="drilldown-facts">
        {facts.map(([label, text]) => <div key={label}><dt>{label}</dt><dd>{text}</dd></div>)}
      </dl>
      {!!flow.processes?.length && <section className="drilldown-section" aria-label="Processes on capture host">
        <h3>Processes on capture host</h3>
        <ul>{flow.processes.map((proc, index) => (
          <li key={index}>
            <strong>{proc.name || "Name unavailable"}</strong>{proc.pid != null && ` · PID ${proc.pid}`}
            {proc.role === "darwin_effective" && " · effective process"}
            {proc.start_time && ` · started ${proc.start_time}`}
            {" · "}{proc.count} {proc.count === 1 ? "frame" : "frames"}{" · "}
            <button type="button" className="link-button" aria-haspopup="dialog"
              onClick={() => setLineageRecord({ lineage: { frames: proc.frames, frames_sampled: proc.count > proc.frames.length } })}>
              View {proc.frames.length === proc.count ? "frames" : `${proc.frames.length} ${pluralNoun(proc.frames.length, "sampled frame")}`}
            </button>
          </li>
        ))}</ul>
      </section>}
      {flow.processes_truncated && <p>Process observations for this flow are partial.</p>}
      <details className="drilldown-raw">
        <summary>Saved flow record</summary>
        <pre>{JSON.stringify(flow, null, 2)}</pre>
      </details>
      {lineageRecord && <LineageDialog analysisId={analysisId} record={lineageRecord} onClose={() => setLineageRecord(null)} />}
    </section>
  );
}
