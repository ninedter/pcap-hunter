import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { completedAnalysis } from "./fixtures/bootstrap.js";
import { SNAPSHOT_ID, evidencePage, evidenceRecord, flowRecord } from "./fixtures/evidence.js";
import { jsonResponse } from "./fetch.js";
import { renderWorkbench } from "./render.jsx";

const FIRST = evidenceRecord({ id: "ev-1", value: "203.0.113.10" });
const SECOND = evidenceRecord({ id: "ev-2", value: "c2.example.test", type: "domain", severity: "medium" });
const FLOW = flowRecord();

describe("evidence pagination and export", () => {
  it("pages the saved inventory and downloads the complete evidence and flow export", async () => {
    const blobs = [];
    const originalCreate = URL.createObjectURL;
    const originalRevoke = URL.revokeObjectURL;
    URL.createObjectURL = (blob) => {
      blobs.push(blob);
      return "blob:evidence";
    };
    URL.revokeObjectURL = () => {};
    HTMLAnchorElement.prototype.click = () => {};

    try {
      const { user, calls } = await renderWorkbench(completedAnalysis(), (call) => {
        if (call.method !== "GET" || !call.url.includes("/evidence")) return undefined;
        const parsed = new URL(call.url, "http://127.0.0.1");
        const kind = parsed.searchParams.get("kind");
        const limit = parsed.searchParams.get("limit");
        const cursor = parsed.searchParams.get("cursor");
        if (kind === "evidence" && limit === "100") {
          if (cursor === "page-2") return jsonResponse(evidencePage({ items: [SECOND] }));
          return jsonResponse(evidencePage({ items: [FIRST], nextCursor: "page-2", totalMatching: 2 }));
        }
        if (kind === "evidence" && limit === "200") {
          return jsonResponse(evidencePage({ items: [FIRST, SECOND], totalMatching: 2 }));
        }
        if (kind === "flows" && limit === "200") {
          expect(parsed.searchParams.get("snapshot_id")).toBe(SNAPSHOT_ID);
          return jsonResponse(evidencePage({ items: [FLOW], totalMatching: 1 }));
        }
        return undefined;
      });

      await user.click(screen.getByRole("button", { name: "Investigate" }));
      expect(await screen.findByRole("heading", { name: "Complete saved evidence inventory" })).toBeVisible();
      expect(await screen.findByText("2 matching records · 1 on this page")).toBeVisible();
      expect(screen.getByText("203.0.113.10")).toBeVisible();
      const previous = screen.getByRole("button", { name: "Previous page" });
      const next = screen.getByRole("button", { name: "Next page" });
      expect(previous).toBeDisabled();
      expect(next).toBeEnabled();

      await user.click(next);
      expect(await screen.findByText("c2.example.test")).toBeVisible();
      expect(screen.queryByText("203.0.113.10")).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();

      await user.click(screen.getByRole("button", { name: "Reports" }));
      await user.click(await screen.findByRole("tab", { name: "Exports" }));
      const heading = screen.getByRole("heading", { name: "Analysis evidence · JSON" });
      const card = heading.closest("article, section");
      await user.click(within(card).getByRole("button", { name: /Download/ }));

      await waitFor(() => expect(blobs).toHaveLength(1));
      const payload = JSON.parse(await blobs[0].text());
      expect(payload.items.map((item) => item.value)).toEqual(["203.0.113.10", "c2.example.test"]);
      expect(payload.raw_flows).toEqual([expect.objectContaining({ src: "10.0.0.8", dst: "203.0.113.10" })]);
      expect(calls.some((call) => call.url.includes("kind=flows") && call.url.includes("limit=200") && call.url.includes(`snapshot_id=${SNAPSHOT_ID}`))).toBe(true);
      expect(calls.some((call) => call.url.includes("kind=evidence") && call.url.includes("limit=100") && call.url.includes("cursor=page-2"))).toBe(true);
    } finally {
      URL.createObjectURL = originalCreate;
      URL.revokeObjectURL = originalRevoke;
    }
  });
});
