import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const css = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/trafficReplay.css"), "utf8");

// Each lane in the "Compressed chronological timeline" is a title (<strong>) above a track. The
// track's top border is the line the event dots sit on. walk-b P3: dots and their glow painted over
// the titles, because the track sat 8 px under the title and a dot reaches 9 px above it.
const WIDTHS = [1440, 390];

/** Flatten the stylesheet into rules, each tagged with the max-width of its @media block (Infinity outside one). */
function parseRules(source) {
  const text = source.replace(/\/\*[\s\S]*?\*\//g, "");
  const rules = [];
  const preludes = [];
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === "{") {
      preludes.push(text.slice(start, index).trim());
      start = index + 1;
    } else if (text[index] === "}") {
      const prelude = preludes.pop();
      if (prelude && !prelude.startsWith("@")) {
        const media = preludes.find((entry) => entry.startsWith("@media"));
        const maxWidth = media ? Number(/max-width:\s*(\d+)px/.exec(media)?.[1]) : Infinity;
        rules.push({ selectors: prelude.split(",").map((entry) => entry.trim()), body: text.slice(start, index), maxWidth });
      }
      start = index + 1;
    }
  }
  return rules;
}

const RULES = parseRules(css);

/** The value `property` resolves to for exactly `selector` at a viewport `width`: !important first, then source order. */
function declared(selector, property, width) {
  let value = null;
  let important = false;
  for (const rule of RULES) {
    if (!rule.selectors.includes(selector) || width > rule.maxWidth) continue;
    for (const declaration of rule.body.split(";")) {
      const colon = declaration.indexOf(":");
      if (colon < 0 || declaration.slice(0, colon).trim() !== property) continue;
      const raw = declaration.slice(colon + 1).trim();
      const isImportant = /!\s*important$/.test(raw);
      if (important && !isImportant) continue;
      value = raw.replace(/!\s*important$/, "").trim();
      important = isImportant;
    }
  }
  return value;
}

function px(value) {
  const match = /^(-?\d+(?:\.\d+)?)px$/.exec(value ?? "");
  assert.ok(match, `expected a px length, got ${value}`);
  return Number(match[1]);
}

function marginTop(width) {
  const longhand = declared(".traffic-replay__track", "margin-top", width);
  if (longhand !== null) return px(longhand);
  const shorthand = declared(".traffic-replay__track", "margin", width);
  return shorthand === null ? 0 : px(shorthand.split(/\s+/)[0]);
}

function borderTop(width) {
  const value = declared(".traffic-replay__track", "border-top", width);
  return value === null ? 0 : px(value.split(/\s+/).find((token) => /px$/.test(token)));
}

/** How far a box-shadow list paints above its box: blur + spread - y-offset, for the widest shadow. */
function shadowReach(value) {
  if (!value || value === "none") return 0;
  return Math.max(0, ...value.split(/,(?![^(]*\))/).map((shadow) => {
    const lengths = shadow.replace(/rgba?\([^)]*\)/g, "").match(/-?\d+(?:\.\d+)?px|\b0\b/g).map((entry) => parseFloat(entry));
    const [, y = 0, blur = 0, spread = 0] = lengths;
    return blur + spread - y;
  }));
}

/** How far an outline paints outside its box. */
function outlineReach(selector, width) {
  const outline = declared(selector, "outline", width);
  if (!outline) return 0;
  const offset = declared(selector, "outline-offset", width);
  return px(outline.split(/\s+/)[0]) + (offset ? px(offset) : 0);
}

for (const width of WIDTHS) {
  test(`at ${width} px a timeline dot and its glow stay below the lane title`, () => {
    const top = px(declared(".traffic-replay__event", "top", width));
    // `top` is measured from the track's padding box, below its top border.
    const dotAboveTrack = -(borderTop(width) + top);
    const glow = Math.max(
      shadowReach(declared(".traffic-replay__event", "box-shadow", width)),
      shadowReach(declared(".traffic-replay__event.is-selected", "box-shadow", width)),
      outlineReach(".traffic-replay__event:focus-visible", width),
    );
    const reach = dotAboveTrack + glow;
    // The title's line box ends at or below the title's own box, so the margin is a lower bound on the gap.
    assert.ok(marginTop(width) >= reach, `the track sits ${marginTop(width)} px under the lane title, but a dot and its glow reach ${reach} px above the track (${dotAboveTrack} px dot + ${glow} px glow)`);
  });

  test(`at ${width} px a timeline dot stays on its track line`, () => {
    const border = borderTop(width);
    const height = px(declared(".traffic-replay__event", "height", width));
    const dotTop = border + px(declared(".traffic-replay__event", "top", width));
    const centre = dotTop + height / 2;
    assert.ok(border > 0, "the track draws its line with a top border");
    assert.ok(Math.abs(centre - border / 2) <= 3, `a dot's centre is ${centre} px below the track's top edge; its line is at ${border / 2} px`);
    assert.ok(dotTop + height <= px(declared(".traffic-replay__track", "height", width)), "a dot fits inside its track's height");
  });
}
