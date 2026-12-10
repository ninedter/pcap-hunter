// @ts-check

/** Below this width the heatmap wraps 8 buckets per row instead of 12. */
export const HEATMAP_NARROW_QUERY = "(max-width: 560px)";
export const HEATMAP_COLUMNS = { wide: 12, narrow: 8 };

/**
 * @typedef {{ index: number, level: number, label: string }} HeatmapCell
 * @typedef {{ label: string, cells: HeatmapCell[] }} HeatmapRow
 * @typedef {{ start: number, span: number }} HeatmapWindow
 */

/** @param {unknown} value */
function finiteNonNegative(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

/**
 * The time the buckets cover, as seconds from capture start, or null when the payload does not say.
 * packet_sample_charts (app/contracts/bootstrap.py) spreads its buckets over the sampled packets, which
 * stop at MAX_FLOW_SAMPLES per flow, so this window can end long before the capture does. Older
 * payloads carry no window: their buckets get neutral labels, never capture-duration times.
 *
 * @param {unknown} value dashboard.heatmap_window
 * @returns {HeatmapWindow | null}
 */
export function heatmapWindow(value) {
  if (!value || typeof value !== "object") return null;
  const { start_offset_seconds: start, span_seconds: span } = /** @type {Record<string, unknown>} */ (value);
  if (!finiteNonNegative(start) || !finiteNonNegative(span) || span <= 0) return null;
  return { start, span };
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

/**
 * A formatter for offsets up to `latest` seconds, precise enough to tell buckets of `step` seconds apart.
 *
 * @param {number} step
 * @param {number} latest
 */
function offsetFormatter(step, latest) {
  const digits = fractionDigits(step);
  const withHours = Math.round(latest * 10 ** digits) / 10 ** digits >= 3600;
  return (/** @type {number} */ seconds) => formatOffset(seconds, digits, withHours);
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
 * @param {unknown} sampledWindow dashboard.heatmap_window: the sampled start and span the buckets cover
 * @returns {HeatmapRow[]}
 */
export function heatmapRows(levels, columns, sampledWindow) {
  const count = levels.length;
  const sampled = count ? heatmapWindow(sampledWindow) : null;
  const step = sampled === null ? 0 : sampled.span / count;
  const format = offsetFormatter(step, sampled === null ? 0 : sampled.start + sampled.span);
  const at = (/** @type {number} */ bucket) => format((sampled?.start ?? 0) + bucket * step);
  const cellSpan = (/** @type {number} */ index) => (sampled === null ? `Bucket ${index + 1} of ${count}` : `${at(index)}–${at(index + 1)}`);
  const rowSpan = (/** @type {number} */ start, /** @type {number} */ end) => {
    if (sampled !== null) return `${at(start)}–${at(end)}`;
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

/**
 * One line saying how much of the capture the buckets cover, or null when they cover all of it (or
 * either side is unknown). The comparison uses the labels' own precision, so the note appears exactly
 * when the row labels visibly start after capture start or stop before capture end.
 *
 * @param {unknown} sampledWindow dashboard.heatmap_window
 * @param {number} count number of buckets
 * @param {unknown} durationSeconds capture_summary.duration_seconds
 */
export function heatmapCoverage(sampledWindow, count, durationSeconds) {
  const sampled = count ? heatmapWindow(sampledWindow) : null;
  if (sampled === null || !finiteNonNegative(durationSeconds)) return null;
  const duration = /** @type {number} */ (durationSeconds);
  const end = sampled.start + sampled.span;
  const format = offsetFormatter(sampled.span / count, Math.max(end, duration));
  const lateStart = format(sampled.start) !== format(0);
  const earlyEnd = end < duration && format(end) !== format(duration);
  if (!lateStart && !earlyEnd) return null;
  const covered = lateStart ? `${format(sampled.start)}–${format(end)}` : `the first ${format(end)}`;
  return `Covers ${covered} of ${format(duration)} (sampled packets).`;
}
