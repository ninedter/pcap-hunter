import { describe, expect, it } from "vitest";

import { allowlistedContrastNode, contrastException } from "../e2e/axe-allowlist.js";

const violation = { id: "color-contrast", impact: "serious" };
const reviewCoverage = {
  target: [".primary"],
  any: [{
    data: {
      fgColor: "#ffffff",
      bgColor: "#ff2d35",
      contrastRatio: 3.69,
      fontSize: "9.8pt (13px)",
      fontWeight: "bold",
    },
  }],
};
const page = { evaluate: (callback, args) => callback(args) };
const reviewCoverageEntry = contrastException({
  screens: ["findings"],
  selector: ".findings-screen .recommended-list > .recommended-row:first-child > button.primary",
  texts: ["Review coverage"],
  fgColor: "#ffffff",
  bgColor: "#ff2d35",
  contrastRatio: 3.69,
  fontSize: "9.8pt (13px)",
  fontWeight: "bold",
  reason: "Retired white-on-red Review coverage button, used only to test matcher scoping.",
});
const retiredExceptions = [reviewCoverageEntry];

describe("axe contrast exceptions", () => {
  it("limits the existing red button exception to Review coverage on Findings", async () => {
    const screen = document.createElement("div");
    screen.className = "findings-screen";
    screen.innerHTML = `
      <div class="recommended-list">
        <article class="recommended-row"><button class="primary">Review coverage</button></article>
        <article class="recommended-row"><button>Open evidence</button></article>
      </div>
    `;
    document.body.replaceChildren(screen);
    const [coverage, unrelated] = screen.querySelectorAll("button");
    expect(await allowlistedContrastNode(violation, reviewCoverage, "findings", page, retiredExceptions)).toBe(true);
    expect(await allowlistedContrastNode(violation, reviewCoverage, "investigate", page, retiredExceptions)).toBe(false);

    coverage.classList.remove("primary");
    unrelated.classList.add("primary");
    expect(await allowlistedContrastNode(violation, reviewCoverage, "findings", page, retiredExceptions)).toBe(false);

    unrelated.classList.remove("primary");
    coverage.classList.add("primary");
    coverage.textContent = "Open evidence";
    expect(await allowlistedContrastNode(violation, reviewCoverage, "findings", page, retiredExceptions)).toBe(false);
  });

  it("rejects changed contrast on the original control", async () => {
    document.body.innerHTML = `
      <div class="findings-screen">
        <div class="recommended-list">
          <article class="recommended-row"><button class="primary">Review coverage</button></article>
        </div>
      </div>`;
    const changed = structuredClone(reviewCoverage);
    changed.any[0].data.bgColor = "#ff7777";
    expect(await allowlistedContrastNode(violation, changed, "findings", page, retiredExceptions)).toBe(false);
  });

  it("rejects the retired red button on the empty production list", async () => {
    document.body.innerHTML = `
      <div class="findings-screen">
        <div class="recommended-list">
          <article class="recommended-row"><button class="primary">Review coverage</button></article>
        </div>
      </div>`;
    expect(await allowlistedContrastNode(violation, reviewCoverage, "findings", page)).toBe(false);
  });
});
