// @ts-check
import { useState } from "react";
import { CheckCircle, WarningCircle } from "@phosphor-icons/react";
import { WhoisDialog } from "./WhoisDialog.jsx";
import { ScrollableDataTable } from "../../components/ScrollableDataTable.jsx";

function IndicatorValue({ row }) {
  return (
    <strong className="indicator-value">
      <span>{row.hostname || row.value}</span>
      {row.hostname && <small>{row.value} · PTR</small>}
    </strong>
  );
}

export function ThreatIntelWorkspace({ data, config, lookupWhois }) {
  const [domainView, setDomainView] = useState(false);
  const [selected, setSelected] = useState(/** @type {any} */ (null));
  const providerKeys = config.configured_providers || {};
  const providers = [
    ["VirusTotal", "cfg_vt_key"],
    ["AbuseIPDB", "cfg_abuseipdb_key"],
    ["GreyNoise", "cfg_greynoise_key"],
    ["OTX", "cfg_otx_key"],
    ["Shodan", "cfg_shodan_key"],
  ];
  const domainRows = (data.evidence || []).filter((item) => item.type === "Domain");
  const ipRows = data.osint_rows?.length
    ? data.osint_rows
    : (data.evidence || [])
      .filter((item) => item.type === "IP")
      .map((item) => ({ value: item.value, hostname: item.hostname, kind: "IP", verdict: item.status, organization: item.context, score: 0 }));
  const rows = domainView
    ? domainRows.map((item) => ({ value: item.value, kind: "Domain", verdict: item.status, organization: item.context, score: 0 }))
    : ipRows;

  return (
    <div className="workspace-stack">
      <div className="provider-strip">
        {providers.map(([name, key]) => {
          const connected = Boolean(providerKeys[key]);
          return (
            <span className={connected ? "connected" : ""} key={name}>
              {connected ? <CheckCircle size={15} weight="fill" /> : <WarningCircle size={15} />}
              {name}
              <small>{connected ? "Connected" : "Not configured"}</small>
            </span>
          );
        })}
      </div>
      <div className="section-heading">
        <div>
          <h2>IOC triage</h2>
          <p>Provider coverage and verdicts are kept distinct from “no data.” Click any indicator for WHOIS.</p>
        </div>
        <div className="button-group">
          <button type="button" className={`button ${!domainView ? "primary" : "secondary"}`} onClick={() => setDomainView(false)}>IPs</button>
          <button type="button" className={`button ${domainView ? "primary" : "secondary"}`} onClick={() => setDomainView(true)}>Domains</button>
        </div>
      </div>
      <section className="panel table-panel">
        <ScrollableDataTable className="intel-table" label="IOC triage" hasRowButtons={rows.length > 0}>
          <div className="table-row table-head">
            <span>Verdict</span>
            <span>{domainView ? "Domain" : "IP address"}</span>
            <span>{domainView ? "Context" : "ASN / organization"}</span>
            <span>Score</span>
            <span>Coverage</span>
          </div>
          {rows.length ? rows.map((row) => (
            <button
              type="button"
              className="table-row"
              key={row.value}
              onClick={() => setSelected({ ...row, type: row.kind || (domainView ? "Domain" : "IP") })}
            >
              <span>{row.verdict || "Observed"}</span>
              <IndicatorValue row={row} />
              <span>{row.organization || "No enrichment data"}</span>
              <span>{row.score ? Number(row.score).toFixed(2) : "—"}</span>
              <span>{data.osint_rows?.length ? "Enriched" : "Observed only"}</span>
            </button>
          )) : (
            <div className="empty-state-note">
              <WarningCircle size={17} />
              <span>No {domainView ? "domain" : "IP"} indicators are available in the active analysis.</span>
            </div>
          )}
        </ScrollableDataTable>
      </section>
      {selected && <WhoisDialog indicator={selected} lookupWhois={lookupWhois} onClose={() => setSelected(null)} />}
    </div>
  );
}
