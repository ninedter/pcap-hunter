import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const css = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/styles.css"), "utf8");

const PHONE = 390;
const DESKTOP = 1440;
const ROW = ".retention-windows > div";
const VALUE_LABEL = ".retention-windows > div > span";
const CARD_ICON = ".retention-card > svg";

/**
 * The declarations that `selector` (matched exactly within a selector list) gets at a viewport
 * `width`, in source order so later rules win. Rules in a `max-width` media block apply when the
 * width fits it; other media blocks (motion, print) are left out.
 */
function declarationsAt(selector, width) {
  const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const preludes = [];
  const declarations = {};
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === "{") {
      preludes.push(text.slice(start, index).trim());
      start = index + 1;
    } else if (text[index] === "}") {
      const prelude = preludes.pop();
      if (prelude && !prelude.startsWith("@") && prelude.split(",").map((entry) => entry.trim()).includes(selector)) {
        const media = preludes.filter((entry) => entry.startsWith("@"));
        const applies = media.every((entry) => {
          const maxWidth = /^@media\s*\(max-width:\s*(\d+)px\)$/.exec(entry)?.[1];
          return maxWidth !== undefined && width <= Number(maxWidth);
        });
        if (applies) {
          for (const declaration of text.slice(start, index).split(";")) {
            const colon = declaration.indexOf(":");
            if (colon > 0) declarations[declaration.slice(0, colon).trim()] = declaration.slice(colon + 1).trim();
          }
        }
      }
      start = index + 1;
    }
  }
  return declarations;
}

/** The flex-shrink a set of declarations resolves to (CSS initial value 1). */
function flexShrink(declarations) {
  if (declarations["flex-shrink"] !== undefined) return Number(declarations["flex-shrink"]);
  const flex = declarations.flex;
  if (flex === undefined || flex === "initial") return 1;
  if (flex === "none") return 0;
  if (flex === "auto") return 1;
  const numbers = flex.split(/\s+/).filter((part) => /^\d+(\.\d+)?$/.test(part));
  return numbers.length >= 2 ? Number(numbers[1]) : 1;
}

test("retention value labels stack under their description and can wrap at phone width", () => {
  const row = declarationsAt(ROW, PHONE);
  assert.equal(row["flex-direction"], "column", "the label moves below its description instead of beside it");
  const label = declarationsAt(VALUE_LABEL, PHONE);
  assert.notEqual(label["white-space"], "nowrap", "a long label wraps inside its card instead of running past it");
});

test("retention value labels stay on one line beside their description on desktop", () => {
  const row = declarationsAt(ROW, DESKTOP);
  assert.equal(row.display, "flex");
  assert.ok(row["flex-direction"] === undefined || row["flex-direction"] === "row");
  const label = declarationsAt(VALUE_LABEL, DESKTOP);
  assert.equal(label["white-space"], "nowrap");
  assert.equal(flexShrink(label), 0);
});

test("the retention card icon keeps its size instead of shrinking with the text beside it", () => {
  for (const width of [PHONE, DESKTOP]) {
    assert.equal(flexShrink(declarationsAt(CARD_ICON, width)), 0, `${width} px: the icon must not flex-shrink`);
  }
});
