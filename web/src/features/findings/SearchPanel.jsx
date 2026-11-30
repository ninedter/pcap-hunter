// @ts-check
import { useMemo } from "react";
import { ArrowRight, Check, Funnel, MagnifyingGlass, X } from "@phosphor-icons/react";
import { summarizeIndicatorCount } from "../../verdict.js";

export function SearchPanel({ query, setQuery, evidenceType, setEvidenceType, items = [], totalCount = 0, onResult }) {
  const scope = summarizeIndicatorCount(items, totalCount);
  const filtered = useMemo(
    () => items.filter((item) => (
      (evidenceType === "All evidence" || item.type === evidenceType)
      && (!query.trim() || `${item.value} ${item.context} ${item.type}`.toLowerCase().includes(query.toLowerCase()))
    )),
    [items, query, evidenceType],
  );
  const active = Boolean(query.trim() || evidenceType !== "All evidence");

  return (
    <div className="search-wrap">
      <div className={`global-search ${active ? "searching" : ""}`}>
        <MagnifyingGlass size={22} aria-hidden="true" />
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search IPs, domains, hashes, JA3…"
          aria-label="Search IPs, domains, hashes, and JA3"
        />
        {query && (
          <button type="button" className="clear-search" onClick={() => setQuery("")} aria-label="Clear search">
            <X size={17} />
          </button>
        )}
        <div className="search-separator" />
        <Funnel size={19} aria-hidden="true" />
        <select value={evidenceType} onChange={(event) => setEvidenceType(event.target.value)} aria-label="Evidence type">
          {["All evidence", "IP", "Domain", "Hash", "JA3"].map((type) => <option key={type}>{type}</option>)}
        </select>
      </div>
      {active && (
        <div className="search-results" role="status">
          <div className="search-results-head">
            <span>
              {filtered.length} matching {filtered.length === 1 ? "item" : "items"}
              {scope.capped ? ` · searched the ${scope.label} indicators loaded here; Investigate → Evidence searches all of them` : ""}
            </span>
            <button type="button" onClick={() => { setQuery(""); setEvidenceType("All evidence"); }}>Clear search</button>
          </div>
          {filtered.map((item) => (
            <button
              type="button"
              className="evidence-result"
              key={item.value}
              onClick={() => onResult?.(item)}
              aria-label={`Open ${item.value} in the evidence workspace`}
            >
              <span className="evidence-type">{item.type}</span>
              <span className="evidence-value">{item.value}</span>
              <span className="evidence-context">{item.context}</span>
              <span className="evidence-status"><Check size={14} /> {item.status}</span>
              <ArrowRight size={17} />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
