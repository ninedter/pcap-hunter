// @ts-check
import { useMemo, useState } from "react";
import { ArrowRight } from "@phosphor-icons/react";
import { Cell, Pie, PieChart, ResponsiveContainer } from "recharts";
import { formatTrafficBytes } from "../dashboardFilters.js";
import { ChartEmptyState } from "./ChartEmptyState.jsx";
import { pluralNoun } from "../lib/plural.js";

export function ProtocolByteDistribution({
  protocols = [],
  activeProtocol = "All",
  onProtocolSelect = undefined,
  description = "Parsed byte volume by protocol.",
  showDonut = false,
  defaultVisibleCount = 10,
  expandByDefault = false,
  onOpenTraffic = undefined,
  title = "Protocol distribution",
  sectionId = undefined,
}) {
  const [showAll, setShowAll] = useState(expandByDefault);
  const rows = useMemo(
    () => (Array.isArray(protocols) ? [...protocols] : []).sort((left, right) => (Number(right.bytes) || 0) - (Number(left.bytes) || 0)),
    [protocols],
  );
  const total = rows.reduce((sum, row) => sum + (Number(row.bytes) || 0), 0);
  const colors = ["#18a9bd", "#5e82c5", "#9b83d1", "#d6a74d"];
  const initialRows = rows.slice(0, defaultVisibleCount);
  const selectedRow = rows.find((row) => row.name === activeProtocol);
  const visibleRows = showAll || rows.length <= initialRows.length
    ? rows
    : selectedRow && !initialRows.some((row) => row.name === selectedRow.name)
      ? [...initialRows, selectedRow]
      : initialRows;
  const remainingRows = rows.slice(initialRows.length);
  const remainingBytes = remainingRows.reduce((sum, row) => sum + (Number(row.bytes) || 0), 0);
  const pieData = [
    ...initialRows.map((row, index) => ({ name: row.name, value: Math.max(0, Number(row.bytes) || 0), color: colors[index % colors.length] })),
    ...(remainingBytes > 0 ? [{ name: "Other protocols", value: remainingBytes, color: "#cbd5e1" }] : []),
  ].filter((row) => row.value > 0);
  const listId = `${sectionId || "protocol-byte-distribution"}-list`;
  const canDisclose = !onOpenTraffic && !expandByDefault && rows.length > initialRows.length;

  return (
    <section className={`protocol-byte-distribution panel ${showDonut ? "with-donut" : ""}`} id={sectionId} tabIndex={sectionId ? -1 : undefined}>
      <div className="panel-title compact">
        <div>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        <strong>{formatTrafficBytes(total)}</strong>
      </div>
      {rows.length ? (
        <div className="protocol-byte-body">
          {showDonut && pieData.length > 0 && (
            <div className="protocol-byte-donut" aria-label={`Protocol byte distribution totaling ${formatTrafficBytes(total)}`}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={pieData} dataKey="value" innerRadius={58} outerRadius={82} paddingAngle={1} stroke="#fff" strokeWidth={1}>
                    {pieData.map((row) => <Cell key={row.name} fill={row.color} />)}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="protocol-byte-donut-total">
                <strong>{formatTrafficBytes(total)}</strong>
                <span>All protocols</span>
              </div>
            </div>
          )}
          <div className="protocol-byte-list-wrap">
            <p className="protocol-byte-summary" aria-live="polite">
              {showAll || rows.length <= initialRows.length
                ? `${rows.length} ${pluralNoun(rows.length, "protocol")} ranked by parsed bytes`
                : `Top ${initialRows.length} ${pluralNoun(initialRows.length, "protocol")} by parsed bytes · ${rows.length - initialRows.length} ${pluralNoun(rows.length - initialRows.length, "smaller protocol")} available`}
            </p>
            <div className="protocol-byte-list" id={listId}>
              {visibleRows.map((row) => {
                const index = rows.findIndex((item) => item.name === row.name);
                const bytes = Number(row.bytes) || 0;
                const percent = Number(row.percent);
                const width = Number.isFinite(percent) ? Math.max(0, Math.min(100, percent)) : (total ? bytes / total * 100 : 0);
                const content = (
                  <>
                    <span style={{ background: colors[index % colors.length] }} />
                    <strong>{row.name}</strong>
                    <i><b style={{ width: `${width}%`, background: colors[index % colors.length] }} /></i>
                    <em>{formatTrafficBytes(bytes)} <small>{width.toFixed(1)}%</small></em>
                  </>
                );
                return onProtocolSelect ? (
                  <button
                    key={row.name}
                    type="button"
                    className={activeProtocol === row.name ? "active" : ""}
                    onClick={() => onProtocolSelect(activeProtocol === row.name ? "All" : row.name)}
                    aria-pressed={activeProtocol === row.name}
                  >
                    {content}
                  </button>
                ) : (
                  <div key={row.name}>{content}</div>
                );
              })}
            </div>
            {canDisclose && (
              <button
                type="button"
                className="protocol-disclosure"
                onClick={() => setShowAll((current) => !current)}
                aria-expanded={showAll}
                aria-controls={listId}
              >
                {showAll ? "Show fewer protocols" : `Show all ${rows.length} protocols`}
              </button>
            )}
            {onOpenTraffic && (
              <div className="protocol-detail-action">
                <span>Dashboard values use parsed all-capture bytes.</span>
                <button type="button" className="text-button" onClick={onOpenTraffic}>
                  Open all-capture detail in Traffic <ArrowRight size={15} aria-hidden="true" />
                </button>
              </div>
            )}
          </div>
        </div>
      ) : (
        <ChartEmptyState label="No protocol byte distribution is available for this capture." />
      )}
    </section>
  );
}
