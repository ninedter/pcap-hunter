// @ts-check

/** Below this width the heatmap wraps 8 buckets per row instead of 12. */
export const HEATMAP_NARROW_QUERY = "(max-width: 560px)";
export const HEATMAP_COLUMNS = { wide: 12, narrow: 8 };

/**
 * @typedef {{ index: number, level: number, label: string }} HeatmapCell
 * @typedef {{ label: string, cells: HeatmapCell[] }} HeatmapRow
 */

/**
 * Seconds the buckets cover, or null when the capture duration is unknown. packet_sample_charts
 * (app/contracts/bootstrap.py) spreads its buckets evenly over max(1 s, sampled span); the capture
 * duration stands in for that span.
 *
 * @param {unknown} durationSeconds
 */
export function heatmapSpanSeconds(durationSeconds) {
  if (typeof durationSeconds !== "number" || !Number.isFinite(durationSeconds) || durationSeconds < 0) return null;
  return Math.max(1, durationSeconds);
}

/** Fraction digits that keep neighbouring bucket boundaries distinct: at most 3. @param {number} step */
function fractionDigits(step) {
  let digits = 0;
  while (digits < 3 && step * 10 ** digits < 1) digits += 1;
  return digits;
}

/**
 * An offset from capture start as m:ss, or h:mm:ss, with optional fraction digits.
 *
 * @param {number} seconds
 * @param {number} digits
 * @param {boolean} withHours
 */
function formatOffset(seconds, digits, withHours) {
  const scale = 10 ** digits;
  const ticks = Math.round(seconds * scale);
  const whole = Math.floor(ticks / scale);
  const fraction = digits ? `.${String(ticks - whole * scale).padStart(digits, "0")}` : "";
  const secs = `${String(whole % 60).padStart(2, "0")}${fraction}`;
  if (!withHours) return `${Math.floor(whole / 60)}:${secs}`;
  return `${Math.floor(whole / 3600)}:${String(Math.floor(whole / 60) % 60).padStart(2, "0")}:${secs}`;
}

/** @param {number} level */
function describeLevel(level) {
  return level > 0 ? `activity ${level} of 5` : "no sampled packets";
}

/**
 * Wrap consecutive time buckets into rows of `columns`, labelling each row and cell with the span it covers.
 *
 * @param {number[]} levels activity level (0–5) per bucket, in time order
 * @param {number} columns buckets per row
 * @param {unknown} durationSeconds capture duration, from capture_summary.duration_seconds
 * @returns {HeatmapRow[]}
 */
export function heatmapRows(levels, columns, durationSeconds) {
  const count = levels.length;
  const span = heatmapSpanSeconds(durationSeconds);
  const step = span === null || !count ? 0 : span / count;
  const digits = fractionDigits(step);
  const withHours = span !== null && Math.round(span * 10 ** digits) / 10 ** digits >= 3600;
  const at = (/** @type {number} */ bucket) => formatOffset(bucket * step, digits, withHours);
  const cellSpan = (/** @type {number} */ index) => (span === null ? `Bucket ${index + 1} of ${count}` : `${at(index)}–${at(index + 1)}`);
  const rowSpan = (/** @type {number} */ start, /** @type {number} */ end) => {
    if (span !== null) return `${at(start)}–${at(end)}`;
    return end - start > 1 ? `Buckets ${start + 1}–${end}` : `Bucket ${end}`;
  };

  /** @type {HeatmapRow[]} */
  const rows = [];
  for (let start = 0; start < count; start += columns) {
    const end = Math.min(count, start + columns);
    rows.push({
      label: rowSpan(start, end),
      cells: levels.slice(start, end).map((level, offset) => ({
        index: start + offset,
        level,
        label: `${cellSpan(start + offset)} · ${describeLevel(level)}`,
      })),
    });
  }
  return rows;
}
