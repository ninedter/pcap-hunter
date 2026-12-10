// @ts-check
import { pluralNoun } from "./plural.js";

/** Shortest axis span, so a lone event at the capture start still sits on a readable scale. */
const MIN_SPAN_SECONDS = 10;
/** Aim for about five intervals: few enough to label at phone width. */
const TARGET_INTERVALS = 5;

/**
 * Same thresholds as formatCaptureDuration, so the axis unit matches the heading's capture window.
 * @param {number} spanSeconds
 * @returns {{ unit: "s" | "min" | "h" | "days", seconds: number }}
 */
function unitFor(spanSeconds) {
  if (spanSeconds < 120) return { unit: "s", seconds: 1 };
  if (spanSeconds < 7200) return { unit: "min", seconds: 60 };
  if (spanSeconds < 48 * 3600) return { unit: "h", seconds: 3600 };
  return { unit: "days", seconds: 86400 };
}

/** Drop binary floating-point noise (0.30000000000000004) from computed values. */
const clean = (value) => Number(value.toPrecision(12));

/** The 1–2–5 step that splits `span` into at most about TARGET_INTERVALS intervals. */
function niceStep(span) {
  const raw = span / TARGET_INTERVALS;
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  const normalized = raw / magnitude;
  const factor = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
  return clean(factor * magnitude);
}

/**
 * The attack timeline's time axis: it starts at the capture start and covers the capture window,
 * or the events when they run later or no window is known, in seconds, minutes, hours or days.
 *
 * @param {Array<{ time?: unknown }> | null | undefined} rows Timeline rows; `time` is minutes from capture start.
 * @param {number | null | undefined} durationSeconds `capture_summary.duration_seconds`.
 * @returns {{ unit: "s" | "min" | "h" | "days", domain: [number, number], ticks: number[], points: Array<Record<string, unknown> & { x: number }> }}
 */
export function timelineAxis(rows, durationSeconds) {
  const plotted = (rows || []).filter((row) => Number.isFinite(row?.time));
  const latestEventSeconds = Math.max(0, ...plotted.map((row) => Number(row.time) * 60));
  const windowSeconds = Number.isFinite(durationSeconds) ? Math.max(0, Number(durationSeconds)) : 0;
  const spanSeconds = Math.max(windowSeconds, latestEventSeconds, MIN_SPAN_SECONDS);
  const { unit, seconds } = unitFor(spanSeconds);
  const span = spanSeconds / seconds;
  const step = niceStep(span);
  const intervals = Math.ceil(clean(span / step));
  const ticks = Array.from({ length: intervals + 1 }, (_, index) => clean(index * step));
  return {
    unit,
    domain: [0, ticks[ticks.length - 1]],
    ticks,
    points: plotted.map((row) => ({ ...row, x: clean((Number(row.time) * 60) / seconds) })),
  };
}

/**
 * A position on the timeline axis as text, for tick labels and the tooltip. Hours and days show at
 * most two decimals ("1.04 days", "1.67 h"), trailing zeros trimmed; only the text is rounded, so
 * nearby events keep distinct plotted positions.
 *
 * @param {number} value Position in axis units.
 * @param {"s" | "min" | "h" | "days"} unit
 * @returns {string}
 */
export function formatTimelineTime(value, unit) {
  const shown = unit === "h" || unit === "days" ? Number(Number(value).toFixed(2)) : value;
  return `${shown} ${unit === "days" ? pluralNoun(shown, "day") : unit}`;
}
