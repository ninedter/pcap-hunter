import { cleanup } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, vi } from "vitest";

class ResizeObserverPolyfill {
  constructor(callback) {
    this.callback = callback;
  }

  observe(target) {
    this.callback([
      {
        target,
        contentRect: {
          width: 800,
          height: 600,
          top: 0,
          left: 0,
          bottom: 600,
          right: 800,
          x: 0,
          y: 0,
        },
      },
    ]);
  }

  unobserve() {}

  disconnect() {}
}

globalThis.ResizeObserver = ResizeObserverPolyfill;

Object.defineProperty(window, "matchMedia", {
  writable: true,
  configurable: true,
  value: (query) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
    dispatchEvent() {
      return false;
    },
  }),
});

// React Flow reads the viewport zoom from the computed transform; m22 is the y scale.
if (!window.DOMMatrixReadOnly) {
  window.DOMMatrixReadOnly = class DOMMatrixReadOnly {
    constructor(transform = "") {
      const scale = /scale\(([-\d.e]+)/.exec(String(transform));
      this.m22 = scale ? Number(scale[1]) : 1;
    }
  };
}

// React Flow sizes edge label backgrounds from the SVG text box.
if (!SVGElement.prototype.getBBox) {
  SVGElement.prototype.getBBox = () => ({ x: 0, y: 0, width: 0, height: 0 });
}

// user-event builds mouse events without a view, and d3 drag/zoom (React Flow node dragging and
// panning) read event.view.document on mousedown. Keep those synthetic presses away from d3;
// drag tests dispatch events with the jsdom window as their view.
document.addEventListener(
  "mousedown",
  (event) => {
    if (!event.view && event.target instanceof Element && event.target.closest(".react-flow"))
      event.stopPropagation();
  },
  true,
);

if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {};
}

for (const [property, size, side] of [
  ["offsetWidth", 800, "width"],
  ["offsetHeight", 600, "height"],
  ["clientWidth", 800, "width"],
  ["clientHeight", 600, "height"],
]) {
  Object.defineProperty(HTMLElement.prototype, property, {
    configurable: true,
    get() {
      // React Flow nodes carry their pixel size inline; report it so map viewport culling matches a browser.
      const inline = this.classList.contains("react-flow__node") && /^([\d.]+)px$/.exec(this.style[side]);
      return inline ? Number(inline[1]) : size;
    },
  });
}

URL.createObjectURL = () => "blob:unit-test";
URL.revokeObjectURL = () => {};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  window.history.replaceState(null, "", "/");
});
