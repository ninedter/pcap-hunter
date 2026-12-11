import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// Resolves the cascade of web/src/styles.css for a few settings labels, as the components mark
// them up. The e2e smoke measures the same layout in Chromium; this catches it without a browser.

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");
const css = fs.readFileSync(path.join(SRC, "styles.css"), "utf8");

/** Split `text` wherever `isSeparator(char)` holds outside parentheses. */
function splitTopLevel(text, isSeparator) {
  const pieces = [];
  let depth = 0;
  let current = "";
  for (const char of text) {
    if (char === "(") depth += 1;
    if (char === ")") depth -= 1;
    if (depth === 0 && isSeparator(char)) {
      pieces.push(current);
      current = "";
    } else {
      current += char;
    }
  }
  pieces.push(current);
  return pieces;
}

/** Flatten the stylesheet into rules in source order, each tagged with the max-width of its @media block (Infinity outside one). */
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
        // Only width queries are modelled; other media blocks (reduced motion) never set these properties.
        const maxWidth = media ? Number(/max-width:\s*(\d+)px/.exec(media)?.[1] ?? NaN) : Infinity;
        const selectors = splitTopLevel(prelude, (char) => char === ",").map((entry) => entry.trim());
        rules.push({ selectors, body: text.slice(start, index), maxWidth });
      }
      start = index + 1;
    }
  }
  return rules;
}

/** A compound selector's tag, ids and classes outside any pseudo-class; anything else marks it unsupported. */
function parseCompound(source, combinator) {
  let outer = source;
  while (/\([^()]*\)/.test(outer)) outer = outer.replace(/\([^()]*\)/g, "");
  const tag = /^([a-z][a-z0-9-]*|\*)/i.exec(outer)?.[1];
  const rest = outer.slice(tag?.length ?? 0);
  return {
    combinator,
    tag: tag === "*" ? undefined : tag,
    ids: [...rest.matchAll(/#([\w-]+)/g)].map((match) => match[1]),
    classes: [...rest.matchAll(/\.([\w-]+)/g)].map((match) => match[1]),
    pseudoElement: /::|:(before|after|first-line|first-letter)\b/.test(rest),
    unsupported: rest.replace(/[#.][\w-]+/g, "") !== "" || combinator === "+" || combinator === "~",
  };
}

/** Split a selector into compounds, each with the combinator that joins it to the one before (null for the first). */
function parseSelector(selector) {
  const parts = [];
  let depth = 0;
  let current = "";
  let combinator = null;
  const flush = () => {
    if (!current) return;
    parts.push(parseCompound(current, parts.length ? combinator ?? " " : null));
    current = "";
    combinator = null;
  };
  for (const char of selector.trim()) {
    if (char === "(") depth += 1;
    if (char === ")") depth -= 1;
    if (depth === 0 && /\s/.test(char)) flush();
    else if (depth === 0 && /[>+~]/.test(char)) {
      flush();
      combinator = char;
    } else current += char;
  }
  flush();
  return parts;
}

function compoundMatches(part, node) {
  return (!part.tag || part.tag === node.tag)
    && part.ids.every((id) => node.id === id)
    && part.classes.every((name) => node.classes.includes(name));
}

/** Does `selector` match the last node of `chain` (root first)? `undefined` when it cannot be decided here. */
function selectorMatches(selector, chain) {
  const parts = parseSelector(selector);
  const last = parts.at(-1);
  // Pseudo-classes only narrow a match, so failing the rest of the compound rules it out.
  if (last.pseudoElement || !compoundMatches(last, chain.at(-1))) return false;
  if (parts.some((part) => part.unsupported)) return undefined;
  const matchFrom = (partIndex, nodeIndex) => {
    if (!compoundMatches(parts[partIndex], chain[nodeIndex])) return false;
    if (partIndex === 0) return true;
    if (parts[partIndex].combinator === ">") return nodeIndex > 0 && matchFrom(partIndex - 1, nodeIndex - 1);
    for (let index = nodeIndex - 1; index >= 0; index -= 1) if (matchFrom(partIndex - 1, index)) return true;
    return false;
  };
  return matchFrom(parts.length - 1, chain.length - 1);
}

function specificity(selector) {
  return parseSelector(selector).reduce(
    ([ids, classes, tags], part) => [ids + part.ids.length, classes + part.classes.length, tags + (part.tag ? 1 : 0)],
    [0, 0, 0],
  );
}

/** Does declaration `a` win over `b`? Importance, then specificity, then source order. */
function beats(a, b) {
  if (a.important !== b.important) return a.important;
  const bySpecificity = a.specificity[0] - b.specificity[0] || a.specificity[1] - b.specificity[1] || a.specificity[2] - b.specificity[2];
  return bySpecificity !== 0 ? bySpecificity > 0 : a.order > b.order;
}

/** The winning declaration of `property` on the last node of `chain` at `width`, or undefined when no rule sets it. */
function cascaded(chain, property, width) {
  const declaration = new RegExp(`(?:^|;)\\s*${property}\\s*:\\s*([^;!]+?)\\s*(!important)?\\s*(?:;|$)`);
  let winner;
  parseRules(css).forEach((rule, order) => {
    if (Number.isNaN(rule.maxWidth) || width > rule.maxWidth) return;
    const found = declaration.exec(rule.body);
    if (!found) return;
    for (const selector of rule.selectors) {
      const matched = selectorMatches(selector, chain);
      // A pseudo-class or sibling rule that may reach one of these labels must be judged by hand, not skipped.
      assert.notEqual(matched, undefined, `cannot decide whether "${selector}" sets ${property} here`);
      if (!matched) continue;
      const candidate = { value: found[1], important: Boolean(found[2]), specificity: specificity(selector), order, selector };
      if (!winner || beats(candidate, winner)) winner = candidate;
    }
  });
  return winner;
}

const node = (tag, ...classes) => ({ tag, classes });

// Ancestors as the components render them: AgentsSettings.jsx, IntelSettings.jsx with
// EgressControls.jsx, AnalyzeScreen.jsx and Toggle.jsx.
const AGENT_CHOICE = [node("div", "settings-stack", "agent-settings"), node("form", "settings-card"), node("fieldset"), node("label", "agent-choice")];
const SETTINGS_EGRESS_CHOICE = [node("div", "settings-stack"), node("section", "settings-card"), node("fieldset", "egress-choice"), node("label")];
const ANALYZE_EGRESS_CHOICE = [node("aside", "analysis-setup"), node("section", "panel"), node("fieldset", "egress-choice"), node("label")];
const AGENT_NAME_FIELD = [node("div", "settings-stack", "agent-settings"), node("form", "settings-card"), node("label")];
const OSINT_TOP_IPS_FIELD = [node("div", "settings-stack"), node("section", "settings-card"), node("div", "form-grid", "two"), node("label")];
const SETTINGS_TOGGLE = [node("div", "settings-stack"), node("section", "settings-card"), node("label", "toggle-row")];

function layout(chain, width) {
  const direction = cascaded(chain, "flex-direction", width);
  return {
    display: cascaded(chain, "display", width)?.value,
    direction: direction?.value ?? "row",
    winner: direction?.selector ?? "(initial value)",
  };
}

for (const width of [1440, 390]) {
  test(`checkbox and radio choice labels lay out as a row inside settings cards at ${width} px`, () => {
    for (const [name, chain] of [
      ["Agent access permission", AGENT_CHOICE],
      ["Threat intelligence egress policy", SETTINGS_EGRESS_CHOICE],
      ["Analyze run egress policy", ANALYZE_EGRESS_CHOICE],
    ]) {
      const { display, direction, winner } = layout(chain, width);
      assert.match(display ?? "", /^flex\b/, `${name} label display`);
      assert.equal(direction, "row", `${name} label flex-direction, won by "${winner}"`);
    }
  });

  test(`plain settings fields still stack their label above the input at ${width} px`, () => {
    for (const [name, chain] of [["Agent name", AGENT_NAME_FIELD], ["Top public IPs to enrich", OSINT_TOP_IPS_FIELD]]) {
      const { display, direction } = layout(chain, width);
      assert.match(display ?? "", /^flex\b/, `${name} label display`);
      assert.equal(direction, "column", `${name} label flex-direction`);
    }
    assert.equal(layout(SETTINGS_TOGGLE, width).direction, "row", "settings toggle rows keep their row layout");
  });

  test(`settings checkboxes and radios keep their own size, not the text box height, at ${width} px`, () => {
    for (const [name, chain] of [["Agent access permission", AGENT_CHOICE], ["Threat intelligence egress policy", SETTINGS_EGRESS_CHOICE]]) {
      const control = [...chain, node("input")];
      for (const property of ["min-height", "padding"]) {
        const winner = cascaded(control, property, width);
        assert.equal(winner?.value ?? "0", "0", `${name} control ${property}, won by "${winner?.selector}"`);
      }
    }
    for (const [name, chain] of [["Agent name", AGENT_NAME_FIELD], ["Top public IPs to enrich", OSINT_TOP_IPS_FIELD]]) {
      assert.equal(cascaded([...chain, node("input")], "min-height", width)?.value, "39px", `${name} input min-height`);
    }
  });
}
