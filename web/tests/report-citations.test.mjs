import assert from "node:assert/strict";
import test from "node:test";

import { loadCitedEvidence } from "../src/features/reports/citedEvidence.js";

const record = {
  schema_version: 1,
  analysis_id: "capture/one",
  snapshot_id: "snapshot/a",
  id: "record?one",
  value: "198.51.100.7",
  type: "ip",
  severity: "high",
  context: "Observed in saved capture",
};

test("a citation requests the exact evidence record in its saved snapshot", async (t) => {
  const controller = new AbortController();
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(record));
  const result = await loadCitedEvidence(record.analysis_id, record.snapshot_id, record.id, controller.signal);

  assert.deepEqual(result, record);
  assert.deepEqual(fetch.mock.calls[0].arguments, [
    "/api/ui/analyses/capture%2Fone/evidence/record%3Fone?snapshot_id=snapshot%2Fa",
    { cache: "no-store", signal: controller.signal },
  ]);
});

test("missing citations surface an error without falling back to a different snapshot", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "snapshot_not_found" }, { status: 404 }));
  await assert.rejects(loadCitedEvidence(record.analysis_id, record.snapshot_id, record.id), /could not be loaded/);
  assert.equal(fetch.mock.callCount(), 1);
});

test("a response from a different snapshot cannot be shown as the cited evidence", async (t) => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ ...record, snapshot_id: "other" }));
  await assert.rejects(loadCitedEvidence(record.analysis_id, record.snapshot_id, record.id), /could not be loaded/);
});

test("React renders citation controls and hides claim details in privacy view", async (t) => {
  const { createServer } = await import("vite");
  const { createElement } = await import("react");
  const { renderToStaticMarkup } = await import("react-dom/server");
  const vite = await createServer({
    configFile: false,
    cacheDir: "dist/.vite-report-tests",
    server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true, include: [] },
    esbuild: { jsx: "automatic" },
    appType: "custom",
  });
  t.after(() => vite.close());
  const { ReportClaims } = await vite.ssrLoadModule("/src/features/reports/ReportClaims.jsx");
  const report = {
    schema_version: 1,
    snapshot_id: record.snapshot_id,
    outcome: "resolved",
    prompted_evidence_count: 1,
    dropped_claims: 0,
    summary: "Observed traffic",
    claims: [{
      statement: "Traffic includes 198.51.100.7.",
      severity: "high",
      confidence: "medium",
      techniques: ["T1071"],
      evidence_ids: [record.id],
      evidence: [{ id: record.id, value: record.value, type: record.type, investigate_url: "/investigate" }],
    }],
  };
  const render = (props) => renderToStaticMarkup(createElement(ReportClaims, {
    report, analysisId: record.analysis_id, privacyMode: false, ...props,
  }));

  assert.match(render(), /<button type="button"[^>]*>.*record\?one/);
  assert.match(render(), /Severity high.*Confidence medium/);
  assert.doesNotMatch(render(), /198\.51\.100\.7/);
  assert.doesNotMatch(render({ privacyMode: true }), /record\?one|<button/);
  assert.match(render({ report: { ...report, outcome: "insufficient_evidence", claims: [] } }), /Insufficient evidence/);
});
