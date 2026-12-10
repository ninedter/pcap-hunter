// @ts-check
import { useId } from "react";
import { useMediaQuery } from "../../lib/useMediaQuery.js";
import { HEATMAP_COLUMNS, HEATMAP_NARROW_QUERY, heatmapRows, heatmapSpanSeconds } from "./heatmapRows.js";

/**
 * Consecutive time buckets wrapped into rows. Each row is labelled with the span of the capture it
 * covers, and each cell names its own span, so positions read correctly at every row width.
 */
export function TrafficHeatmap({ data }) {
  const id = useId();
  const profileHeat = data?.heatmap || [];
  const narrow = useMediaQuery(HEATMAP_NARROW_QUERY);
  const columns = narrow ? HEATMAP_COLUMNS.narrow : HEATMAP_COLUMNS.wide;
  const duration = data?.capture_summary?.duration_seconds;
  const rows = heatmapRows(profileHeat, columns, duration);
  const reading = heatmapSpanSeconds(duration) === null
    ? `Rows run left to right through ${profileHeat.length} equal time buckets of the sampled packets.`
    : "Rows run left to right from capture start, each labelled with the time span it covers.";
  const gridStyle = /** @type {import("react").CSSProperties} */ (/** @type {unknown} */ ({ "--heatmap-columns": columns }));
  return (
    <section className="panel visualization-panel dashboard-view-target" id="traffic-heatmap" tabIndex={-1} aria-labelledby={`${id}-heatmap-title`}>
      <div className="chart-heading roomy">
        <strong id={`${id}-heatmap-title`}>Traffic timeline heatmap · sampled packet activity</strong>
        <span id={`${id}-heatmap-description`}>{profileHeat.length
          ? `${reading} Brighter cells indicate more sampled packets in that interval.`
          : "No packet samples are available."}</span>
      </div>
      {rows.length > 0 && (
        <div
          className="traffic-heatmap"
          role="table"
          data-layout={narrow ? "narrow" : "wide"}
          style={gridStyle}
          aria-labelledby={`${id}-heatmap-title`}
          aria-describedby={`${id}-heatmap-description`}
        >
          {rows.map((row) => (
            <div className="heatmap-row" role="row" key={row.cells[0].index}>
              <span className="heatmap-row-label" role="rowheader">{row.label}</span>
              {row.cells.map((cell) => (
                <span key={cell.index} className="heatmap-cell" role="cell" data-level={cell.level} title={cell.label} />
              ))}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export default TrafficHeatmap;
