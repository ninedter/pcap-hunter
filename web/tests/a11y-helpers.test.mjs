import assert from "node:assert/strict";
import test from "node:test";

import { getNextTabIndex } from "../src/lib/tabs.js";
import { getScrollBehavior, prefersReducedMotion } from "../src/lib/motion.js";

test("horizontal tab navigation wraps with ArrowLeft/ArrowRight and jumps on Home/End", () => {
  assert.equal(getNextTabIndex(0, "ArrowRight", 3), 1);
  assert.equal(getNextTabIndex(2, "ArrowRight", 3), 0);
  assert.equal(getNextTabIndex(0, "ArrowLeft", 3), 2);
  assert.equal(getNextTabIndex(1, "ArrowLeft", 3), 0);
  assert.equal(getNextTabIndex(2, "Home", 3), 0);
  assert.equal(getNextTabIndex(0, "End", 3), 2);
  assert.equal(getNextTabIndex(1, "ArrowDown", 3), null);
  assert.equal(getNextTabIndex(1, "Enter", 3), null);
});

test("vertical tab navigation uses ArrowDown/ArrowUp and guards empty counts", () => {
  assert.equal(getNextTabIndex(0, "ArrowDown", 4, "vertical"), 1);
  assert.equal(getNextTabIndex(0, "ArrowUp", 4, "vertical"), 3);
  assert.equal(getNextTabIndex(0, "ArrowRight", 4, "vertical"), null);
  assert.equal(getNextTabIndex(0, "ArrowRight", 0), null);
  assert.equal(getNextTabIndex(-1, "ArrowRight", 3), 1);
});

test("motion helpers honour prefers-reduced-motion and degrade safely", () => {
  assert.equal(prefersReducedMotion(() => ({ matches: true })), true);
  assert.equal(prefersReducedMotion(() => ({ matches: false })), false);
  assert.equal(prefersReducedMotion(undefined), false);
  assert.equal(prefersReducedMotion(() => { throw new Error("unsupported"); }), false);

  assert.equal(getScrollBehavior(() => ({ matches: true })), "auto");
  assert.equal(getScrollBehavior(() => ({ matches: false })), "smooth");
  assert.equal(getScrollBehavior(undefined), "smooth");
});
