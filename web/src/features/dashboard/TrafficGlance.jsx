// @ts-check
import { useId } from "react";
import { ArrowRight, Broadcast, GlobeHemisphereWest, Stack } from "@phosphor-icons/react";
import { formatTrafficBytes } from "../../dashboardFilters.js";
import { OTHER_PROTOCOLS, summarizeCountries, summarizeHosts, summarizeProtocolMix } from "../../dashboardGlance.js";
import { ChartEmptyState } from "../../components/ChartEmptyState.jsx";
import { pluralNoun } from "../../lib/plural.js";

const percentLabel = (value) => `${value >= 10 ? Math.round(value) : value.toFixed(1)}%`;

/**
 * A compact, map-linked summary for the Dashboard. Unlike the Investigate traffic
 * overview (flow counts, talkers and a timeline), it answers "where did the bytes go":
 * protocol share, destination countries and the busiest hosts' send/receive split.
 */
export function TrafficGlance({ dashboard, activeProtocol = "All", activeQuery = "", onProtocolSelect, onCountrySelect, onOpenHost, onOpenProtocolBreakdown }) {
  const headingId = useId();
  const mix = summarizeProtocolMix(dashboard?.protocol_distribution, dashboard?.protocols);
  const countries = summarizeCountries(dashboard?.map_flows);
  const hosts = summarizeHosts(dashboard?.endpoint_ranking);
  const busiestCountry = Math.max(0, ...countries.map((row) => row.packets));
  const busiestHost = Math.max(0, ...hosts.map((row) => row.bytes));
  const query = activeQuery.trim().toLowerCase();

  return (
    <section className="traffic-glance" aria-labelledby={headingId}>
      <div className="section-heading">
        <div>
          <h2 id={headingId}>Traffic at a glance</h2>
          <p>Where the parsed bytes went. Select a protocol or country to filter the map; open a host to drill into it.</p>
        </div>
      </div>
      <div className="glance-grid">
        <article className="panel glance-card">
          <header>
            <Stack size={18} weight="duotone" aria-hidden="true" />
            <h3>Protocol mix</h3>
            <span>{mix.total ? `${formatTrafficBytes(mix.total)} parsed` : "By parsed bytes"}</span>
          </header>
          {mix.items.length ? (
            <>
              <div className="glance-stack" aria-hidden="true">
                {mix.items.map((item) => (
                  <i key={item.name} style={{ width: `${Math.max(item.percent, 0.8)}%`, background: item.color }} />
                ))}
              </div>
              <ul className="glance-legend" aria-label="Protocol share of parsed bytes">
                {mix.items.map((item) => {
                  const selectable = item.name !== OTHER_PROTOCOLS;
                  const active = activeProtocol === item.name;
                  const content = (
                    <>
                      <span className="legend-dot" style={{ background: item.color }} aria-hidden="true" />
                      <span className="glance-legend-name">{item.name}</span>
                      <b>{percentLabel(item.percent)}</b>
                    </>
                  );
                  return (
                    <li key={item.name}>
                      {selectable ? (
                        <button
                          type="button"
                          className={active ? "active" : ""}
                          aria-pressed={active}
                          title={`${formatTrafficBytes(item.bytes)} · ${active ? "clear the map filter" : `filter the map to ${item.name}`}`}
                          onClick={() => onProtocolSelect(active ? "All" : item.name)}
                        >
                          {content}
                        </button>
                      ) : (
                        <span className="glance-legend-static" title={formatTrafficBytes(item.bytes)}>{content}</span>
                      )}
                    </li>
                  );
                })}
              </ul>
              <button type="button" className="glance-more" onClick={onOpenProtocolBreakdown}>
                All {(dashboard?.protocol_distribution || []).length} {pluralNoun((dashboard?.protocol_distribution || []).length, "protocol")} in Investigate <ArrowRight size={14} aria-hidden="true" />
              </button>
            </>
          ) : (
            <ChartEmptyState label="No parsed protocol bytes for this capture." />
          )}
        </article>

        <article className="panel glance-card">
          <header>
            <GlobeHemisphereWest size={18} weight="duotone" aria-hidden="true" />
            <h3>Destination countries</h3>
            <span>Mapped public destinations</span>
          </header>
          {countries.length ? (
            <ul className="glance-bars">
              {countries.map((row) => {
                const active = query === row.country.toLowerCase();
                return (
                  <li key={row.country}>
                    <button
                      type="button"
                      className={active ? "active" : ""}
                      aria-pressed={active}
                      onClick={() => onCountrySelect(active ? "" : row.country)}
                    >
                      <span className="glance-bar-label">{row.country}</span>{" "}
                      <b>
                        {row.packets.toLocaleString()}{" "}
                        <span className="visually-hidden">packet{row.packets === 1 ? "" : "s"}</span>
                      </b>{" "}
                      <span className="glance-meter" aria-hidden="true">
                        <i style={{ width: `${busiestCountry ? Math.max(3, (row.packets / busiestCountry) * 100) : 0}%` }} />
                      </span>
                      <small>
                        {row.endpoints} endpoint{row.endpoints === 1 ? "" : "s"}
                        <span aria-hidden="true"> ·</span>{" "}
                        {formatTrafficBytes(row.bytes)}{" "}
                        <span className="visually-hidden">— {active ? "clear map filter" : "show on the map"}</span>
                      </small>
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <ChartEmptyState label="No public destinations were mapped." />
          )}
        </article>

        <article className="panel glance-card">
          <header>
            <Broadcast size={18} weight="duotone" aria-hidden="true" />
            <h3>Busiest hosts</h3>
            <span className="glance-split-key">
              <i className="sent" aria-hidden="true" />Sent <i className="received" aria-hidden="true" />Received
            </span>
          </header>
          {hosts.length ? (
            <ul className="glance-bars">
              {hosts.map((row) => (
                <li key={row.ip}>
                  <button
                    type="button"
                    onClick={() => onOpenHost(row.ip)}
                  >
                    <span className="glance-bar-label mono">{row.ip}</span>{" "}
                    <b>{formatTrafficBytes(row.bytes)}</b>{" "}
                    <span
                      className="glance-split"
                      style={{ width: `${busiestHost ? Math.max(4, (row.bytes / busiestHost) * 100) : 0}%` }}
                      aria-hidden="true"
                    >
                      <i className="sent" style={{ width: `${row.sentPercent}%` }} />
                      <i className="received" style={{ width: `${row.receivedPercent}%` }} />
                    </span>
                    <small>
                      <span aria-hidden="true">↑ </span>
                      {formatTrafficBytes(row.sent)}{" "}
                      <span className="visually-hidden">sent,</span>{" "}
                      <span aria-hidden="true">· ↓ </span>
                      {formatTrafficBytes(row.received)}{" "}
                      <span className="visually-hidden">received — open drill-down</span>
                    </small>
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <ChartEmptyState label="No endpoint byte totals for this capture." />
          )}
        </article>
      </div>
    </section>
  );
}
