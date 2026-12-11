// @ts-check
import { useState } from "react";
import {
  ArrowLeft,
  ArrowsLeftRight,
  Bell,
  ChartPieSlice,
  CheckCircle,
  Copy,
  FileText,
  GlobeHemisphereWest,
  Pulse,
  ShieldCheck,
  ShieldWarning,
  Warning,
  WarningCircle,
} from "@phosphor-icons/react";
import { PIPELINE_STAGES as pipelineStages, summarizeStageCoverage } from "../../progress.js";
import { deriveFindingsVerdict, describeEgressSkippedStages, summarizeIndicatorCount } from "../../verdict.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { DetectorFindings } from "./DetectorFindings.jsx";
import { SearchPanel } from "./SearchPanel.jsx";
import { groupedPlural, pluralNoun } from "../../lib/plural.js";

const verdictIcons = { high: ShieldWarning, medium: Warning, low: CheckCircle, neutral: Pulse, error: WarningCircle };

export function FindingsScreen({ onNavigate, workbench }) {
  const [query, setQuery] = useState("");
  const [evidenceType, setEvidenceType] = useState("All evidence");
  const dashboard = workbench.dashboard;
  const analysisId = workbench.activeResourceId();
  const evidenceRows = dashboard.evidence || [];
  const indicators = summarizeIndicatorCount(evidenceRows, dashboard.evidence_total);
  const verdict = deriveFindingsVerdict({
    loading: workbench.loading,
    loaded: workbench.loaded,
    error: workbench.error,
    hasAnalysis: Boolean(workbench.analysis_complete || workbench.active_analysis_id),
    dashboard,
  });
  const skippedByPolicy = describeEgressSkippedStages(dashboard);
  const VerdictIcon = verdictIcons[verdict.tone] || Pulse;
  const summaryMetrics = [
    { label: "Packets", value: dashboard.packets, icon: Copy },
    { label: "Flows", value: dashboard.flows, icon: ArrowsLeftRight },
    { label: indicators.capped ? `Indicators · first ${indicators.loaded.toLocaleString()} loaded here` : "Indicators", value: indicators.total, icon: ShieldCheck },
    { label: "Alerts", value: dashboard.alerts, icon: Bell },
  ];

  return (
    <div className="screen findings-screen">
      <button type="button" className="back-button upper-layer-back" onClick={() => onNavigate("dashboard")}>
        <ArrowLeft size={16} /> Back to Dashboard
      </button>
      <PageHeading
        title="Findings"
        description={`${workbench.active_capture_name ? `${workbench.active_capture_name} · ` : ""}${workbench.analysis_complete ? "Analysis complete" : "Waiting for analysis"} · ${summarizeStageCoverage(dashboard.stages).available} ${pluralNoun(summarizeStageCoverage(dashboard.stages).available, "stage")} recorded`}
        actions={(
          <button type="button" className="button secondary" onClick={() => onNavigate("reports")}>
            <FileText size={17} /> Open report
          </button>
        )}
      />
      <SearchPanel
        query={query}
        setQuery={setQuery}
        evidenceType={evidenceType}
        setEvidenceType={setEvidenceType}
        items={evidenceRows}
        totalCount={dashboard.evidence_total}
        onResult={(item) => onNavigate("investigate/evidence", { evidenceQuery: item.value })}
      />
      <section className={`risk-summary tone-${verdict.tone}`} aria-live="polite" aria-busy={verdict.state === "loading"}>
        <VerdictIcon size={51} aria-hidden="true" />
        <div>
          <h2>{verdict.title}</h2>
          <p>{verdict.detail}</p>
          {verdict.state === "verdict" && (
            <button type="button" className="text-button" onClick={() => onNavigate("investigate/evidence")}>Why this verdict?</button>
          )}
          {verdict.state === "empty" && (
            <button type="button" className="text-button" onClick={() => onNavigate("analyze/upload")}>Analyze a capture</button>
          )}
          {verdict.state === "error" && (
            <button type="button" className="text-button" onClick={workbench.refresh}>Retry loading</button>
          )}
        </div>
        {verdict.state === "verdict" && (
          <span className="coverage-badge">{summarizeStageCoverage(dashboard.stages).available}/{pipelineStages.length} stages recorded</span>
        )}
      </section>
      {skippedByPolicy.length > 0 && (
        <section className="panel egress-skip-note" role="status">
          <h2>Stages skipped by network policy</h2>
          <ul>{skippedByPolicy.map((item) => <li key={item}>{item}</li>)}</ul>
        </section>
      )}
      <section className="metric-grid">
        {summaryMetrics.map(({ label, value, icon: Icon }) => (
          <article className="metric" key={label}>
            <span className="metric-icon"><Icon size={29} weight="duotone" /></span>
            <span className="metric-value">{value}</span>
            <span className="metric-label">{label}</span>
          </article>
        ))}
      </section>
      {analysisId && <DetectorFindings key={analysisId} analysisId={analysisId} onDisposition={workbench.refresh}
        onOpenMap={mapProcess => onNavigate("dashboard", { mapProcess })} />}
      <section className="recommended-section">
        <h2>Recommended next steps</h2>
        <div className="recommended-list">
          <article className="recommended-row">
            <span className="step-icon"><ChartPieSlice size={23} /></span>
            <div className="step-copy">
              <h3>Review capture coverage</h3>
              <p>Confirm the batch covers the expected time range and endpoints.</p>
            </div>
            <button type="button" className="button primary" onClick={() => onNavigate("investigate/mitre-attack", { mitreView: "coverage" })}>
              Review coverage
            </button>
          </article>
          <article className="recommended-row">
            <span className="step-icon"><GlobeHemisphereWest size={23} /></span>
            <div className="step-copy">
              <h3>Enrich the {groupedPlural(indicators.total, "observed indicator")}</h3>
              <p>
                Configured providers and missing coverage stay visibly distinct.
                {indicators.capped ? ` Threat intel lists the first ${indicators.loaded.toLocaleString()} loaded here.` : ""}
              </p>
            </div>
            <button type="button" className="button secondary" onClick={() => onNavigate("investigate/threat-intel")}>
              Open threat intel
            </button>
          </article>
          <article className="recommended-row">
            <span className="step-icon"><ArrowsLeftRight size={23} /></span>
            <div className="step-copy">
              <h3>Inspect traffic</h3>
              <p>Replay flows and compare protocols, endpoints, and timing for the active analysis.</p>
            </div>
            <button type="button" className="button secondary" onClick={() => onNavigate("investigate/traffic")}>
              Explore traffic
            </button>
          </article>
        </div>
      </section>
    </div>
  );
}

export default FindingsScreen;
