// @ts-check
import { lazy, Suspense, useEffect, useId, useState } from "react";
import {
  ArrowClockwise,
  ArrowSquareOut,
  Brain,
  CheckCircle,
  ClockCounterClockwise,
  DownloadSimple,
  FileArrowDown,
  FileText,
  Sparkle,
  WarningCircle,
} from "@phosphor-icons/react";
import {
  COVERAGE_STATUS_LABELS,
  buildEvidenceCoverage,
  describeEgressSkippedStages,
  summarizeIndicatorCount,
} from "../../verdict.js";
import { buildIocCsv } from "../../uiActions.js";
import { getLlmFieldKeys } from "../../workbench.js";
import { downloadText } from "../../lib/download.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { SegmentedTabs, TabPanel } from "../../components/SegmentedTabs.jsx";
import { EgressReceipt } from "../../components/EgressControls.jsx";

import { isPrivacyMode } from "../../privacy.js";
import { ReportClaims } from "./ReportClaims.jsx";

const ReportMarkdown = lazy(() => import("../../ReportMarkdown.jsx"));

/**
 * The PDF's content as a page in the workbench. The server sends the document with a
 * script-free, sandboxed policy; the frame adds sandbox="" so it also gets no permissions here.
 */
function FullReportView({ reportUrl, hasAnalysis, privacyMode, onDownloadPdf }) {
  const [revision, setRevision] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const src = reportUrl ? reportUrl + (revision ? `&render=${revision}` : "") : "";
  useEffect(() => { setLoaded(false); }, [src]);

  let body;
  if (!hasAnalysis) {
    body = <p className="report-frame-empty">Analyze a capture to generate the full report.</p>;
  } else if (privacyMode) {
    body = <p className="report-frame-empty">The full report shows capture IPs, hostnames and case details, so it is hidden in privacy view.</p>;
  } else {
    body = (
      <div className="report-frame-wrap" aria-busy={!loaded}>
        {!loaded && <div className="report-frame-loading" role="status">Rendering report…</div>}
        <iframe key={src} title="Full analysis report" src={src} sandbox="" referrerPolicy="same-origin" className="report-frame" onLoad={() => setLoaded(true)} />
      </div>
    );
  }
  const ready = Boolean(reportUrl && hasAnalysis && !privacyMode);

  return (
    <section className="panel full-report">
      <div className="report-head">
        <div>
          <span className="eyebrow">Same content as the PDF</span>
          <h2>Full analysis report</h2>
          <p>The selected capture’s narrative, cited claims, charts, indicators, OSINT, DNS, TLS, YARA, beacons and flows.</p>
        </div>
        <div className="report-actions">
          <button type="button" className="button secondary" disabled={!ready} onClick={() => setRevision((value) => value + 1)}>
            <ArrowClockwise size={17} /> Re-render
          </button>
          {ready ? (
            <a className="button secondary" href={src} target="_blank" rel="noopener noreferrer">
              <ArrowSquareOut size={17} /> Open in new tab
            </a>
          ) : (
            <button type="button" className="button secondary" disabled><ArrowSquareOut size={17} /> Open in new tab</button>
          )}
          <button type="button" className="button primary" disabled={!ready} onClick={onDownloadPdf}>
            <FileArrowDown size={17} /> Download PDF
          </button>
        </div>
      </div>
      {body}
    </section>
  );
}

export function ReportsScreen({ workbench }) {
  const tabsId = useId();
  const [exportError, setExportError] = useState("");
  const [exportBusy, setExportBusy] = useState(false);
  const [tab, setTab] = useState("full");

  const exportSaved = async (format) => {
    setExportError("");
    setExportBusy(true);
    try {
      const payload = await workbench.exportEvidence();
      if (format === "json") {
        downloadText("pcap-hunter-evidence.json", JSON.stringify(payload, null, 2), "application/json");
      } else {
        downloadText(
          "pcap-hunter-iocs.csv",
          buildIocCsv(payload.items.map((item) => ({
            value: item.value,
            type: item.type,
            context: typeof item.context === "string" ? item.context : JSON.stringify(item.context),
            status: item.severity,
            source: item.source_artifact_sha256 || "Unknown",
          }))),
          "text/csv",
        );
      }
    } catch (error) {
      setExportError(error instanceof Error ? error.message : String(error));
    } finally {
      setExportBusy(false);
    }
  };

  const dashboard = workbench.dashboard;
  const analysisId = workbench.activeResourceId?.();
  const config = workbench.config || {};
  const provider = config.cfg_llm_provider || "Not configured";
  const llmKeys = getLlmFieldKeys(config);
  const model = llmKeys.usesSubscription
    ? config[llmKeys.modelKey] || "CLI default"
    : provider === "openai"
      ? config.cfg_openai_model
      : provider === "anthropic"
        ? config.cfg_anthropic_model
        : config.cfg_llm_model;
  const providerText = llmKeys.usesSubscription ? `${provider} · subscription` : provider;
  const indicators = summarizeIndicatorCount(dashboard.evidence, dashboard.evidence_total);
  const coverage = buildEvidenceCoverage(dashboard);
  const skippedByPolicy = describeEgressSkippedStages(dashboard);
  const report = dashboard.report
    || skippedByPolicy.find((item) => item.startsWith("Cloud AI report"))
    || "No AI narrative has been generated for the active analysis. Deterministic findings and exports remain available.";

  const privacyMode = isPrivacyMode(window.location.search);
  const reportUrl = (format) => !privacyMode && workbench.active_case_id && analysisId
    ? `/api/ui/cases/${encodeURIComponent(workbench.active_case_id)}/report.${format}?analysis_id=${encodeURIComponent(analysisId)}`
    : "";
  const pdfUrl = reportUrl("pdf");
  const downloadPdf = () => {
    if (!pdfUrl) return;
    const link = document.createElement("a");
    link.href = pdfUrl;
    link.download = `pcap-hunter-${analysisId}.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const exportItems = [
    /** @type {const} */ (["PDF report with dashboard", "Download a polished report with the narrative, KPIs, protocol charts, OSINT, and detector summaries.", downloadPdf]),
    /** @type {const} */ (["Markdown investigation report", "Download the saved narrative exactly as generated.", () => downloadText("pcap-hunter-report.md", report, "text/markdown")]),
    /** @type {const} */ (["Analysis evidence · JSON", "Export dashboard metrics, evidence, flows, and detector summaries.", () => exportSaved("json")]),
    /** @type {const} */ (["IOC inventory · CSV", "Export the active evidence inventory for triage and handoff.", () => exportSaved("csv")]),
  ];

  return (
    <div className="screen">
      {exportError && <div className="error-notice" role="alert">{exportError}</div>}
      {exportBusy && <div role="status">Preparing the complete saved evidence export…</div>}
      <PageHeading
        title="Reports"
        description="Turn deterministic evidence into a narrative or machine-readable handoff."
        actions={(
          <span className="provider-summary">
            <Sparkle size={17} /> {providerText} · {model || "default model"} · {config.cfg_llm_language || "US English"}
          </span>
        )}
      />
      <SegmentedTabs
        items={[
          { id: "full", label: "Full report", icon: FileText },
          { id: "report", label: "AI threat report", icon: Brain },
          { id: "exports", label: "Exports", icon: DownloadSimple },
        ]}
        active={tab}
        onChange={setTab}
        label="Report workspace"
        idPrefix={tabsId}
      />
      <TabPanel idPrefix={tabsId} id={tab}>
      {tab === "full" && (
        <FullReportView
          reportUrl={reportUrl("html")}
          hasAnalysis={Boolean(workbench.analysis_complete || workbench.active_analysis_id)}
          privacyMode={privacyMode}
          onDownloadPdf={downloadPdf}
        />
      )}
      {tab === "report" && (
        <div className="report-layout">
          <article className="panel report-document">
            <div className="report-head">
              <div>
                <span className="eyebrow">Saved with the active analysis</span>
                <h2>PCAP analysis report</h2>
                <p>
                  {workbench.active_capture_name || "Selected capture"} · {dashboard.packets} packets · {dashboard.flows} flows · {indicators.total.toLocaleString()} indicators
                  {indicators.capped ? ` (${indicators.loaded.toLocaleString()} loaded in the workbench)` : ""}
                </p>
              </div>
              <div className="report-actions">
                <button type="button" className="button secondary" onClick={workbench.refresh}>
                  <ClockCounterClockwise size={17} /> Refresh
                </button>
                <button type="button" className="button primary" disabled={!pdfUrl} onClick={downloadPdf}>
                  <FileArrowDown size={17} /> Download PDF
                </button>
              </div>
            </div>
            <div className="report-body actual-report">
              {skippedByPolicy.length > 0 && (
                <div className="egress-skip-note" role="status">
                  <strong>Stages skipped by network policy</strong>
                  <ul>{skippedByPolicy.map((item) => <li key={item}>{item}</li>)}</ul>
                </div>
              )}
              <Suspense fallback={<div role="status">Rendering report…</div>}>
                <ReportMarkdown>{report}</ReportMarkdown>
              </Suspense>
              {dashboard.llm_report && (
                <ReportClaims
                  key={JSON.stringify([analysisId, dashboard.llm_report.snapshot_id, dashboard.llm_report.claims])}
                  report={dashboard.llm_report}
                  analysisId={analysisId}
                  privacyMode={privacyMode}
                />
              )}
            </div>
          </article>
          <aside className="report-sidebar">
            <section className="panel">
              <h2>Evidence coverage</h2>
              <div className="coverage-list">
                {coverage.map(({ label, status, note }) => (
                  <div key={label}>
                    <span>{status === "included" ? <CheckCircle size={16} weight="fill" /> : <WarningCircle size={16} />}{label}</span>
                    <strong>{COVERAGE_STATUS_LABELS[status]}{note ? ` · ${note}` : ""}</strong>
                  </div>
                ))}
              </div>
            </section>
            <section className="panel">
              <h2>Network egress</h2>
              <EgressReceipt egress={dashboard.egress} />
            </section>
            {dashboard.report_egress && (
              <section className="panel">
                <h2>Report regeneration egress</h2>
                <EgressReceipt egress={dashboard.report_egress} />
              </section>
            )}
            <section className="panel">
              <h2>Report configuration</h2>
              <div className="setup-summary">
                <div><span>Provider</span><strong>{providerText}</strong></div>
                <div><span>Model</span><strong>{model || "Default"}</strong></div>
                <div><span>Language</span><strong>{config.cfg_llm_language || "US English"}</strong></div>
                <div><span>Context</span><strong>{config.cfg_llm_unlimited_context ? "Unlimited" : `${config.cfg_llm_context_window || 32000} tokens`}</strong></div>
              </div>
            </section>
          </aside>
        </div>
      )}
      {tab === "exports" && (
        <div className="export-grid">
          {exportItems.map(([title, copy, action]) => (
            <article className="panel export-card" key={title}>
              <span><FileArrowDown size={25} weight="duotone" /></span>
              <div><h2>{title}</h2><p>{copy}</p></div>
              <button type="button" className="button secondary" disabled={action === downloadPdf && !pdfUrl} onClick={action}>Download<DownloadSimple size={16} /></button>
            </article>
          ))}
        </div>
      )}
      </TabPanel>
    </div>
  );
}

export default ReportsScreen;
