// Fit chart axis labels (IP addresses, mostly) into the room an axis gives them, without measuring
// the DOM. Glyph widths are upper bounds, in em, for the sans-serif fonts the workbench can fall
// back to (Inter, SF Pro, Segoe UI, and DejaVu Sans, the widest), so a label that is estimated to
// fit never runs past its room and is never clipped mid-character.

export const ELLIPSIS = "…";

const NARROW = new Set([".", ":", ",", ";", "'", "!", "|", " "]);
const SLIM = new Set(["[", "]", "(", ")", "-", "/"]);
const WIDE = new Set(["m", "w", "M", "W", "@", "%", ELLIPSIS]);

function glyphEm(char) {
  if (NARROW.has(char)) return 0.34;
  if (SLIM.has(char)) return 0.4;
  if (WIDE.has(char) || char > "~") return 1;
  if (char >= "A" && char <= "Z") return 0.8;
  return 0.64;
}

/** Estimated rendered width of `text`, in px, at `fontSize` px; never less than the real width. */
export function estimateLabelWidth(text, fontSize) {
  let em = 0;
  for (const char of String(text)) em += glyphEm(char);
  return em * fontSize;
}

/**
 * `text` as-is when it fits `room` px, otherwise its start and end around a middle ellipsis, so an
 * address keeps both its network prefix and its host part. Returns "" when not even the ellipsis fits.
 */
export function fitLabel(text, room, fontSize) {
  const value = String(text);
  if (estimateLabelWidth(value, fontSize) <= room) return value;
  const chars = Array.from(value);
  for (let kept = chars.length - 1; kept >= 0; kept -= 1) {
    const head = chars.slice(0, Math.ceil(kept / 2)).join("");
    const tail = chars.slice(chars.length - Math.floor(kept / 2)).join("");
    const shown = `${head}${ELLIPSIS}${tail}`;
    if (estimateLabelWidth(shown, fontSize) <= room) return shown;
  }
  return "";
}

/**
 * Width for a category axis: `min` px while every label fits it (less the `gap` between label and
 * plot), wider for longer labels, but never more than `share` of the chart, so the plot keeps room.
 */
export function labelAxisWidth(labels, chartWidth, { min, fontSize, gap = 8, share = 0.5 }) {
  const widest = Math.max(0, ...labels.map((label) => estimateLabelWidth(label, fontSize)));
  const cap = Math.max(min, Math.floor((chartWidth || 0) * share));
  return Math.min(cap, Math.max(min, Math.ceil(widest) + gap));
}
