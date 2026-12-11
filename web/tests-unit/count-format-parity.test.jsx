// Parity for the count-wording fix: at every call site it touched, the visible text for
// counts 0, 1, 2 and 1234 is what c3a9188 rendered, except that a count of one takes the
// singular noun. Each row's `before` is that call site's c3a9188 template, with its
// original number formatting: raw digits (`${n}`) or grouped digits (`g(n)`, from
// toLocaleString). `one` is the text expected now for a count of one. Run against
// c3a9188, every count passes except 1, which differs only in the noun.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import AgentsSettings from "../src/AgentsSettings.jsx";
import { TrafficReplay } from "../src/TrafficReplay.jsx";
import { CaptureScope } from "../src/components/CaptureMetrics.jsx";
import { ProtocolByteDistribution } from "../src/components/ProtocolByteDistribution.jsx";
import { ChartTooltip, TrafficOverview } from "../src/components/TrafficOverview.jsx";
import { AnalyzeScreen } from "../src/features/analyze/AnalyzeScreen.jsx";
import { CaseDetail } from "../src/features/cases/CaseDetail.jsx";
import { CasesScreen } from "../src/features/cases/CasesScreen.jsx";
import { DashboardScreen } from "../src/features/dashboard/DashboardScreen.jsx";
import { FlowDestinationTree } from "../src/features/dashboard/FlowDestinationTree.jsx";
import { ProcessConnections } from "../src/features/dashboard/ProcessConnections.jsx";
import { WorldFlowMap } from "../src/features/dashboard/WorldFlowMap.jsx";
import { DetectorFindings } from "../src/features/findings/DetectorFindings.jsx";
import { FindingsScreen } from "../src/features/findings/FindingsScreen.jsx";
import { FlowDrilldown, IndicatorDrilldown } from "../src/features/investigate/IndicatorDrilldown.jsx";
import { TrafficWorkspace } from "../src/features/investigate/TrafficWorkspace.jsx";
import { ReportClaims } from "../src/features/reports/ReportClaims.jsx";
import { ReportsScreen } from "../src/features/reports/ReportsScreen.jsx";
import { LlmSettings } from "../src/features/settings/LlmSettings.jsx";
import { LogsSettings } from "../src/features/settings/LogsSettings.jsx";
import { NetworkGraph } from "../src/features/visualizations/NetworkGraph.jsx";
import { getTrafficReplayCoverage } from "../src/trafficReplay.js";
import { validateCaptureFiles } from "../src/uploads.js";
import { deriveFindingsVerdict, describeRunSetup } from "../src/verdict.js";
import { buildBootstrap, completedAnalysis, emptySettings } from "./fixtures/bootstrap.js";
import { evidencePage, flowRecord } from "./fixtures/evidence.js";
import { installWorkbenchFetch, jsonResponse } from "./fetch.js";
import { fileOf, renderScreen, renderWorkbench } from "./render.jsx";

const COUNTS = [0, 1, 2, 1234];
/** Grouped digits, as the call sites that used toLocaleString() printed them. */
const g = (n) => n.toLocaleString();
const UPDATED = "2026-12-09T00:00:00Z";
const ANALYZED = new Date(UPDATED).toLocaleString();

// Collapse layout whitespace only; U+202F / U+00A0 are numeric separators in some locales.
const text = (el) => (el ? el.textContent.replace(/[ \t\r\n\f\v]+/g, " ").replace(/^ | $/g, "") : null);
const all = (selector) => [...document.querySelectorAll(selector)];
const firstStartingWith = (selector, prefix) => text(all(selector).find((el) => text(el).startsWith(prefix)));
const range = (n, make) => Array.from({ length: n }, (_, i) => make(i));
const ip = (i) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
const paris = (address, packets) => ({
  ip: address, city: "Paris", country: "France", continent: "Europe", coordinates: [2.35, 48.85],
  packets, byte_count: 512, bytes: "512 B", protocols: ["TCP"], traffic_slices: [],
});
const protocolRows = (n) => range(n, (i) => ({ name: `P${i}`, bytes: 100_000 - i, packets: 1, flow_count: 1, percent: 1 }));

/**
 * One rendered state per count. `rows` name the call site (file:line at the fix), read the
 * visible text, and give the c3a9188 template. `counts` narrows a row to the counts it can
 * show; the reason is in a comment beside it.
 */
const CASES = [
  {
    name: "verdict.js run summary and run setup",
    setup: () => {},
    rows: [
      { at: "verdict.js:77 verdict scope", read: (n) => /^.*? were analyzed\./.exec(deriveFindingsVerdict({ loaded: true, hasAnalysis: true,
        dashboard: { risk: "LOW", packets: n, flows: n, alerts: 0, beacons: 0, yara_issues: 0, cert_issues: 0, warnings: [] } }).detail)?.[0] ?? null,
        before: (n) => `${g(n)} packets and ${g(n)} flows were analyzed.`, one: "1 packet and 1 flow were analyzed." },
      { at: "verdict.js:260 profile", read: (n) => describeRunSetup({ cfg_egress_policy: "full", cfg_pyshark_limit: n }).rows.find((row) => row.label === "Profile").value,
        before: (n) => (n === 0 ? "Deep inspection · no packet limit" : `Fast triage · first ${g(n)} packets`), one: "Fast triage · first 1 packet" },
      { at: "verdict.js:269 OSINT", read: (n) => describeRunSetup({ cfg_egress_policy: "full", cfg_osint_top_ips: n }).rows.find((row) => row.label === "OSINT").value,
        before: (n) => (n === 0 ? "All public IPs" : `Top ${g(n)} public IPs`), one: "Top 1 public IP" },
    ],
  },
  {
    name: "uploads.js batch limit",
    setup: () => {},
    rows: [{
      at: "uploads.js:70 batch already holds",
      read: (n) => /the batch already holds ([^)]*)\)/.exec(validateCaptureFiles(range(n + 1, (i) => ({ name: `c${i}.pcap`, size: 16 })), [], { maxFiles: n }).message)?.[1] ?? null,
      before: (n) => `${n} files`, one: "1 file",
    }],
  },
  {
    name: "trafficReplay.js replay coverage",
    setup: () => {},
    rows: [
      { at: "trafficReplay.js:175 truncated", read: (n) => getTrafficReplayCoverage({ truncated: true, returned_event_count: n, sampled_event_count: n, represented_packet_count: n, total_packet_count: n, sampled_flow_count: n, total_flow_count: n }),
        before: (n) => `${g(n)} returned replay events from ${g(n)} sampled events; results are truncated; ${g(n)} of ${g(n)} parsed packets belong to sampled flows; ${g(n)} of ${g(n)} flows sampled`,
        one: "1 returned replay event from 1 sampled event; results are truncated; 1 of 1 parsed packet belongs to sampled flows; 1 of 1 flow sampled" },
      { at: "trafficReplay.js:176 sampled", read: (n) => getTrafficReplayCoverage({ coverage: "sampled", returned_event_count: n, sampled_event_count: n, represented_packet_count: n, sampled_flow_count: n }),
        before: (n) => `Sampled replay coverage: ${g(n)} returned events from ${g(n)} sampled events; ${g(n)} parsed packets belong to sampled flows; ${g(n)} sampled flows`,
        one: "Sampled replay coverage: 1 returned event from 1 sampled event; 1 parsed packet belongs to sampled flows; 1 sampled flow" },
      { at: "trafficReplay.js:177 complete", read: (n) => getTrafficReplayCoverage({ coverage: "complete", returned_event_count: n, total_packet_count: n, sampled_flow_count: n, total_flow_count: n }),
        before: (n) => `Complete replay coverage: ${g(n)} replay events; ${g(n)} parsed packets total; ${g(n)} of ${g(n)} flows represented`,
        one: "Complete replay coverage: 1 replay event; 1 parsed packet total; 1 of 1 flow represented" },
      { at: "trafficReplay.js:178 unavailable", read: (n) => getTrafficReplayCoverage({ coverage: "unavailable", returned_event_count: n, total_flow_count: n }),
        before: (n) => `Replay coverage unavailable; ${g(n)} replay events shown; ${g(n)} total flows`,
        one: "Replay coverage unavailable; 1 replay event shown; 1 total flow" },
      { at: "trafficReplay.js:179 represented of total", read: (n) => getTrafficReplayCoverage({ returned_event_count: n, represented_packet_count: n, total_packet_count: n }),
        before: (n) => `${g(n)} replay events shown; ${g(n)} of ${g(n)} parsed packets belong to sampled flows`,
        one: "1 replay event shown; 1 of 1 parsed packet belongs to sampled flows" },
      { at: "trafficReplay.js:179 total only", read: (n) => getTrafficReplayCoverage({ returned_event_count: n, total_packet_count: n }),
        before: (n) => `${g(n)} replay events shown; ${g(n)} parsed packets total`, one: "1 replay event shown; 1 parsed packet total" },
      { at: "trafficReplay.js:174 active filters", read: (n) => getTrafficReplayCoverage({ coverage: "sampled", returned_event_count: n + 10, sampled_event_count: n + 10 }, n),
        before: (n) => `${g(n)} match active filters; Sampled replay coverage: ${g(n + 10)} returned events from ${g(n + 10)} sampled events`,
        one: "1 matches active filters; Sampled replay coverage: 11 returned events from 11 sampled events" },
      // Already singular at c3a9188; rewritten onto the helper, so it is checked too.
      { at: "trafficReplay.js:179 events only", read: (n) => getTrafficReplayCoverage({ returned_event_count: n }),
        before: (n) => `${g(n)} replay events shown`, one: "1 replay event shown" },
    ],
  },
  {
    name: "CaptureMetrics.jsx capture scope",
    setup: (n) => render(<CaptureScope
      summary={{ parsed_traffic_bytes: 0, parsed_packet_count: n, duration_seconds: n, first_seen: null, last_seen: null, byte_coverage: "complete" }}
      replay={{ returned_event_count: n, sampled_event_count: n, coverage: "complete" }} />),
    rows: [
      // fix-small-text joins the number and its unit with a non-breaking space (U+00A0).
      { at: "CaptureMetrics.jsx:30 duration", read: () => text(document.querySelector(".capture-scope-head small")),
        before: (n) => `Time range unavailable · ${n.toLocaleString(undefined, { maximumFractionDigits: 1 })}\u00a0seconds`, one: "Time range unavailable · 1\u00a0second" },
      { at: "CaptureMetrics.jsx:21 parsed packets", read: () => /Parsed flow traffic (.*) · Returned \/ sampled replay events/.exec(text(document.querySelector(".capture-scope p")))?.[1] ?? null,
        before: (n) => (n ? `Parsed byte total unavailable · ${g(n)} parsed packets` : "No parsed flow traffic"), one: "Parsed byte total unavailable · 1 parsed packet" },
      { at: "CaptureMetrics.jsx:24 replay sample", read: () => /Returned \/ sampled replay events (.*) Byte coverage:/.exec(text(document.querySelector(".capture-scope p")))?.[1] ?? null,
        before: (n) => (n ? `${g(n)} returned replay events from ${g(n)} sampled events` : "No replay sample events"), one: "1 returned replay event from 1 sampled event" },
    ],
  },
  {
    name: "ProtocolByteDistribution.jsx all protocols shown",
    setup: (n) => render(<ProtocolByteDistribution protocols={protocolRows(n)} expandByDefault />),
    rows: [{ at: "ProtocolByteDistribution.jsx:73 ranked", read: () => text(document.querySelector(".protocol-byte-summary")),
      // No rows: the panel shows its empty state instead of the summary.
      before: (n) => (n ? `${n} protocols ranked by parsed bytes` : null), one: "1 protocol ranked by parsed bytes" }],
  },
  {
    name: "ProtocolByteDistribution.jsx top protocols",
    setup: (n) => render(<ProtocolByteDistribution protocols={protocolRows(2 * n)} defaultVisibleCount={n} />),
    rows: [{ at: "ProtocolByteDistribution.jsx:74 top and smaller", read: () => text(document.querySelector(".protocol-byte-summary")),
      before: (n) => (n ? `Top ${n} protocols by parsed bytes · ${n} smaller protocols available` : null),
      one: "Top 1 protocol by parsed bytes · 1 smaller protocol available" }],
  },
  {
    name: "TrafficOverview.jsx legend and tooltip",
    setup: (n) => render(<>
      <TrafficOverview data={{ protocols: [{ name: "TCP", value: n }], top_talkers: [], traffic: [] }} />
      <ChartTooltip active payload={[{ value: n }]} label="12:00" />
    </>),
    rows: [
      { at: "TrafficOverview.jsx:158 legend title", read: () => document.querySelector('[title^="TCP: "]')?.getAttribute("title") ?? null,
        before: (n) => `TCP: ${n} flows`, one: "TCP: 1 flow" },
      { at: "TrafficOverview.jsx:28 tooltip", read: () => text(document.querySelector(".chart-tooltip span")), before: (n) => `${n} flows`, one: "1 flow" },
    ],
  },
  {
    name: "AnalyzeScreen.jsx batch limit",
    setup: (n) => renderScreen(AnalyzeScreen, { subPage: "upload" }, buildBootstrap({ upload_limits: { maxFiles: n, maxFileBytes: 2048, maxTotalBytes: 3000 } })),
    rows: [{ at: "AnalyzeScreen.jsx:116 up to", read: () => text(document.querySelector(".drop-zone small")),
      // The server limit must be a positive integer; 0 falls back to the 50-file default.
      // fix-small-text joins each file size and its unit with a non-breaking space (U+00A0).
      before: (n) => `Up to ${n > 0 ? n : 50} files · 2.0\u00a0KB each · 2.9\u00a0KB total`, one: "Up to 1 file · 2.0\u00a0KB each · 2.9\u00a0KB total" }],
  },
  {
    name: "AnalyzeScreen.jsx queued captures",
    setup: async (n) => {
      const { user } = await renderScreen(AnalyzeScreen, { subPage: "upload" }, buildBootstrap({ upload_limits: { maxFiles: 2000, maxFileBytes: 2048, maxTotalBytes: 100_000_000 } }));
      if (n) await user.upload(document.querySelector("input[type=file]"), range(n, (i) => fileOf(`c${i}.pcap`, 16)));
    },
    rows: [{ at: "AnalyzeScreen.jsx:110 count pill", read: () => text(document.querySelector(".count-pill")), before: (n) => `${n} files`, one: "1 file" }],
  },
  {
    name: "CaseDetail.jsx and CasesScreen.jsx",
    setup: (n) => {
      const item = {
        id: "case-1", title: "Sample case", status: "open", severity: "low", description: "", tags: [], notes: [],
        analysis_count: n, ioc_count: n, note_count: n, created_at: UPDATED, updated_at: UPDATED,
        analyses: [{ id: "analysis-1", name: "sample.pcap", analyzed_at: UPDATED, flow_count: n, packet_count: n, ioc_count: n }],
      };
      render(<>
        <CasesScreen workbench={{ cases: [item] }} onNavigate={vi.fn()} />
        <CaseDetail item={item} workbench={completedAnalysis()} onBack={vi.fn()} />
      </>);
    },
    rows: [
      { at: "CasesScreen.jsx:106 card", read: () => text(screen.getByRole("heading", { name: "Sample case", level: 2 }).parentElement.querySelector("p")),
        before: (n) => `${n} captures · ${n} IOCs`, one: "1 capture · 1 IOC" },
      { at: "CaseDetail.jsx:55 captures", read: () => text(document.querySelector(".case-meta > span:nth-child(1)")), before: (n) => `${n} captures`, one: "1 capture" },
      { at: "CaseDetail.jsx:56 IOCs", read: () => text(document.querySelector(".case-meta > span:nth-child(2)")), before: (n) => `${n} IOCs`, one: "1 IOC" },
      { at: "CaseDetail.jsx:57 notes", read: () => text(document.querySelector(".case-meta > span:nth-child(3)")), before: (n) => `${n} notes`, one: "1 note" },
      { at: "CaseDetail.jsx:81 analysis", read: () => text(document.querySelector(".analysis-row > div > span")),
        before: (n) => `${n} packets · ${n} flows · analyzed ${ANALYZED}`, one: `1 packet · 1 flow · analyzed ${ANALYZED}` },
      { at: "CaseDetail.jsx:83 analysis IOCs", read: () => text(document.querySelector(".analysis-row > span")), before: (n) => `${n} IOCs`, one: "1 IOC" },
    ],
  },
  {
    name: "DashboardScreen.jsx detection status and protocol glance",
    setup: (n) => {
      installWorkbenchFetch();
      const data = completedAnalysis({ dashboard: { alerts: n, beacons: n, yara_issues: n, cert_issues: 0, protocol_distribution: protocolRows(n), map_flows: [] } });
      render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "analysis-1" }} onNavigate={vi.fn()} />);
    },
    rows: [
      { at: "DashboardScreen.jsx:165 alerts", read: () => text(statusSpan(1)),
        before: (n) => `${n} alerts`, one: "1 alert" },
      { at: "DashboardScreen.jsx:166 beacons", read: () => text(statusSpan(2)),
        before: (n) => `${n} beacons`, one: "1 beacon" },
      { at: "DashboardScreen.jsx:167 issues", read: () => text(statusSpan(3)),
        before: (n) => `${n} YARA / certificate issues`, one: "1 YARA / certificate issue" },
      { at: "TrafficGlance.jsx:78 all protocols", read: () => text(document.querySelector(".glance-more")),
        // No protocols: the card shows its empty state instead of the link.
        before: (n) => (n ? `All ${n} protocols in Investigate` : null), one: "All 1 protocol in Investigate" },
    ],
  },
  {
    name: "DashboardScreen.jsx process-scoped endpoint count",
    setup: async (n) => {
      window.history.replaceState({ mapProcess: { analysisId: "run", instanceKey: "a".repeat(32), snapshotId: "b".repeat(64),
        name: "worker", pid: 4, section: 1, interface: 0, start_time: "2026-01-01T00:00:00Z" } }, "", "/dashboard");
      let answered = false;
      installWorkbenchFetch({}, ({ url }) => {
        if (!url.includes("/process-destinations?")) return undefined;
        answered = true;
        return jsonResponse({ snapshot_id: "b".repeat(64), mapped: [],
          endpoints: range(n, (i) => ({ ip: ip(i), flow_count: 1, packets: 1, byte_count: 64, protocols: ["TCP"], candidate_count: 0 })) });
      });
      const data = completedAnalysis({ dashboard: { map_flows: [] } });
      render(<DashboardScreen workbench={{ ...data, activeResourceId: () => "run" }} onNavigate={vi.fn()} />);
      await waitFor(() => expect(answered).toBe(true));
      // Before the response the count reads "· 0 other"; wait for the loaded list (or, for none, the empty note).
      await waitFor(() => expect(n ? !/· 0 other/.test(text(document.querySelector(".filter-count"))) : screen.queryByText(/No matching endpoints for this process/)).toBeTruthy(), { timeout: 5000 });
    },
    rows: [{ at: "DashboardScreen.jsx:132 other endpoints", read: () => text(document.querySelector(".filter-count")),
      before: (n) => `0 mapped · ${n} other flow endpoints`, one: "0 mapped · 1 other flow endpoint" }],
  },
  {
    name: "FlowDestinationTree.jsx city member",
    setup: (n) => {
      const flows = [paris("198.51.100.7", n), paris("198.51.100.8", 3)];
      render(<FlowDestinationTree flows={flows} selected={flows[0]} onSelect={vi.fn()} />);
    },
    rows: [{ at: "FlowDestinationTree.jsx:96 member", read: () => text(all(".flow-tree-endpoint").find((el) => el.querySelector("strong")?.textContent === "198.51.100.7")?.querySelector("small")),
      before: (n) => `${g(n)} packets`, one: "1 packet" }],
  },
  {
    name: "WorldFlowMap.jsx destination count",
    setup: (n) => { installWorkbenchFetch(); render(<WorldFlowMap flows={range(n, (i) => paris(ip(i), 5))} />); },
    rows: [{ at: "WorldFlowMap.jsx:79 map label",
      read: () => { const label = document.querySelector(".world-map-canvas").getAttribute("aria-label"); return label.slice(0, label.lastIndexOf(", ")); },
      before: (n) => `World map showing network flow paths from Home to ${n} public destinations`, one: "World map showing network flow paths from Home to 1 public destination" }],
  },
  {
    name: "WorldFlowMap.jsx marker packets",
    setup: (n) => { installWorkbenchFetch(); render(<WorldFlowMap flows={[paris("198.51.100.7", n)]} />); },
    rows: [{ at: "WorldFlowMap.jsx:132 marker", read: () => { const parts = document.querySelector(".map-marker").getAttribute("aria-label").split(", "); return parts[parts.length - 2]; },
      before: (n) => `${g(n)} packets`, one: "1 packet" }],
  },
  {
    name: "ProcessConnections.jsx metrics",
    setup: (n) => renderPairs({ total: n, matched: n, rows: n ? [pairRow(0, 5, 5)] : [] }),
    rows: [
      { at: "ProcessConnections.jsx:233 socket pairs", read: () => text(document.querySelector(".pair-metrics > span:nth-child(1)")), before: (n) => `${n} socket pairs`, one: "1 socket pair" },
      { at: "ProcessConnections.jsx:239 matching packets", read: () => text(document.querySelector(".pair-metrics > span:nth-child(3)")),
        before: (n) => `${n} unique matching packets`, one: "1 unique matching packet" },
    ],
  },
  {
    name: "ProcessConnections.jsx busiest pairs",
    setup: (n) => renderPairs({ total: n + 1, matched: 5, rows: range(n, (i) => pairRow(i, 5, 5)) }),
    rows: [{ at: "ProcessConnections.jsx:243 busiest", read: () => firstStartingWith("p", "Showing the "),
      before: (n) => `Showing the ${n} busiest socket pairs.`, one: "Showing the 1 busiest socket pair." }],
  },
  {
    name: "ProcessConnections.jsx clock window",
    setup: (n) => renderPairs({ total: 0, matched: 0, rows: [], clock_window_seconds: n }),
    rows: [{ at: "ProcessConnections.jsx:246 clock window", read: () => firstStartingWith("p", "No unique matching"),
      before: (n) => `No unique matching TCP or UDP packets within ${n} seconds. Check the capture windows, link types and saved frame coverage.`,
      one: "No unique matching TCP or UDP packets within 1 second. Check the capture windows, link types and saved frame coverage." }],
  },
  {
    name: "ProcessConnections.jsx selected pair",
    setup: (n) => renderPairs({ total: 1, matched: n, rows: [pairRow(0, n, n)] }),
    rows: [{ at: "ProcessConnections.jsx:336 selected", read: () => text(document.querySelector(".pair-detail > p:not(.pair-address)")),
      // The verb agrees with the paired count, which is also n here.
      before: (n) => `${n} of ${n} matching packets carry a PID in both captures.`, one: "1 of 1 matching packet carries a PID in both captures." }],
  },
  {
    // No findings: there is no chart to filter, so the note cannot show.
    name: "DetectorFindings.jsx filter note", counts: [1, 2, 1234],
    setup: async (n) => {
      const findings = range(n, (i) => finding(i, i === 0 ? "high" : "low", "beacon"));
      const user = await renderFindings(findings);
      await user.click(within(screen.getByRole("list", { name: "Filter findings by severity" })).getByRole("button", { name: /high/ }));
    },
    rows: [{ at: "DetectorFindings.jsx:242 showing", read: () => text(document.querySelector(".findings-filter-note")),
      before: (n) => `Showing 1 of ${n} findings · high severity Clear chart filters`, one: "Showing 1 of 1 finding · high severity Clear chart filters" }],
  },
  {
    name: "DetectorFindings.jsx more detectors",
    setup: (n) => renderFindings(range(n + 6, (i) => finding(i, "low", `detector-${i}`))),
    rows: [{ at: "DetectorFindings.jsx:233 more detectors", read: () => all(".findings-overview-note").map(text).find((t) => t.endsWith(" in the list below.")) ?? null,
      // Six or fewer detectors all fit in the chart, so the note is absent.
      before: (n) => (n ? `${n} more detectors in the list below.` : null), one: "1 more detector in the list below." }],
  },
  {
    name: "FindingsScreen.jsx stages and indicators",
    setup: (n) => renderScreen(FindingsScreen, {}, completedAnalysis({
      dashboard: { stages: ["pcap_count", "pyshark_pass", "zeek"].slice(0, Math.min(n, 3)), evidence_total: n, evidence: [] },
    })),
    rows: [
      { at: "FindingsScreen.jsx:57 stages recorded", counts: [0, 1, 2], // at most the 10 pipeline stages
        read: () => { const t = text(screen.getByRole("heading", { level: 1 }).parentElement.querySelector("p")); return t.slice(t.lastIndexOf(" · ") + 3); },
        before: (n) => `${n} stages recorded`, one: "1 stage recorded" },
      { at: "FindingsScreen.jsx:125 enrich", read: () => firstStartingWith("h3", "Enrich the "), before: (n) => `Enrich the ${g(n)} observed indicators`, one: "Enrich the 1 observed indicator" },
    ],
  },
  {
    name: "IndicatorDrilldown.jsx traffic volume and related flows",
    setup: async (n) => {
      const value = "203.0.113.10";
      installWorkbenchFetch({}, (call) => (call.url.includes("/evidence")
        ? jsonResponse(evidencePage({ items: call.url.includes("source=") ? [flowRecord({ src: value, dst: "198.51.100.9", count: n })] : [] }))
        : undefined));
      render(<IndicatorDrilldown analysisId="analysis-1" indicator={{ value, type: "ip" }}
        dashboard={{ endpoint_ranking: [{ ip: value, bytes: 512, packets: n, flow_count: n, sent_bytes: 0, received_bytes: 512 }] }}
        lookupWhois={vi.fn()} onClose={vi.fn()} onOpenTraffic={vi.fn()} onSelectIndicator={vi.fn()} onSelectFlow={vi.fn()} />);
      await waitFor(() => expect(document.querySelector(".drilldown-traffic-cell small")).not.toBeNull());
    },
    rows: [
      { at: "IndicatorDrilldown.jsx:112 volume", read: () => text(factHint("Traffic volume")), before: (n) => `${g(n)} packets · ${g(n)} flows`, one: "1 packet · 1 flow" },
      { at: "IndicatorDrilldown.jsx:223 related flow", read: () => text(document.querySelector(".drilldown-traffic-cell small")), before: (n) => `${g(n)} pkts`, one: "1 pkt" },
    ],
  },
  {
    name: "IndicatorDrilldown.jsx mapped destination",
    setup: (n) => {
      const value = "203.0.113.10";
      installWorkbenchFetch({}, (call) => (call.url.includes("/evidence") ? jsonResponse(evidencePage({ items: [] })) : undefined));
      render(<IndicatorDrilldown analysisId="analysis-1" indicator={{ value, type: "ip" }} dashboard={{ map_flows: [paris(value, n)] }}
        lookupWhois={vi.fn()} onClose={vi.fn()} onOpenTraffic={vi.fn()} onSelectIndicator={vi.fn()} onSelectFlow={vi.fn()} />);
    },
    rows: [{ at: "IndicatorDrilldown.jsx:115 destination", read: () => text(factHint("Traffic volume")), before: (n) => `${g(n)} packets to this destination`, one: "1 packet to this destination" }],
  },
  {
    name: "IndicatorDrilldown.jsx sampled frames",
    setup: (n) => {
      installWorkbenchFetch();
      const flow = flowRecord({ processes: [{ pid: 20, name: "receiver", count: n + 3, frames: range(n, (i) => i + 1), role: "native", section: 1, interface: 0, start_time: null }] });
      render(<FlowDrilldown analysisId="analysis-1" flow={flow} onClose={vi.fn()} onSelectIndicator={vi.fn()} />);
    },
    rows: [{ at: "IndicatorDrilldown.jsx:303 sampled frames", read: () => firstStartingWith("button", "View "), before: (n) => `View ${n} sampled frames`, one: "View 1 sampled frame" }],
  },
  {
    name: "TrafficWorkspace.jsx replay filter count",
    setup: async (n) => {
      const user = userEvent.setup();
      const { dashboard } = completedAnalysis({ dashboard: { traffic_replay: {
        events: ringEvents(n), coverage: "complete", returned_event_count: n, sampled_event_count: n, max_events: 2000, truncated: false,
      } } });
      render(<TrafficWorkspace data={dashboard} onOpenTrafficView={vi.fn()} onChangeTab={vi.fn()} />);
      await user.click(screen.getByRole("button", { name: "Protocol" }));
    },
    rows: [{ at: "TrafficWorkspace.jsx:161 events and endpoints", read: () => text(all(".traffic-filter-controls > span").at(-1)),
      before: (n) => `${n} replay events · ${n} endpoints`, one: "1 replay event · 1 endpoint" }],
  },
  {
    name: "TrafficReplay.jsx timeline label",
    setup: (n) => render(<TrafficReplay replay={{ events: ringEvents(n) }} />),
    rows: [{ at: "TrafficReplay.jsx:73 timeline", read: () => document.querySelector(".traffic-replay__stage")?.getAttribute("aria-label").split(". ")[0] ?? null,
      // No events: the replay shows its empty status instead of the timeline.
      before: (n) => (n ? `${n} chronological communication events` : null), one: "1 chronological communication event" }],
  },
  {
    name: "ReportsScreen.jsx AI report header",
    setup: (n) => renderScreen(ReportsScreen, { subPage: "ai-report" }, completedAnalysis({ dashboard: { packets: n, flows: n, evidence_total: n, evidence: range(n, (i) => indicator(i)) } })),
    rows: [{ at: "ReportsScreen.jsx:195 header", read: () => { const t = text(screen.getByRole("heading", { name: "PCAP analysis report" }).nextElementSibling); return t.slice(t.indexOf(" · ") + 3); },
      before: (n) => `${n} packets · ${n} flows · ${g(n)} indicators`, one: "1 packet · 1 flow · 1 indicator" }],
  },
  {
    name: "ReportClaims.jsx dropped claims",
    setup: (n) => render(<ReportClaims report={{ outcome: "resolved", dropped_claims: n, claims: [] }} analysisId="analysis-1" privacyMode={false} />),
    rows: [{ at: "ReportClaims.jsx:62 omitted", read: () => text(document.querySelector(".report-claims > p")),
      before: (n) => (n > 0 ? `Evidence citations resolved · ${n} claims omitted due to unknown citations` : "Evidence citations resolved"),
      one: "Evidence citations resolved · 1 claim omitted due to unknown citations" }],
  },
  {
    name: "LlmSettings.jsx discovered models",
    setup: async (n) => {
      installWorkbenchFetch();
      const user = userEvent.setup();
      render(<LlmSettings config={emptySettings()} onChange={vi.fn()} discoverModels={async () => range(n, (i) => `model-${i}`)} checkSubscription={vi.fn()} discoveryReset={0} />);
      await user.click(screen.getByRole("button", { name: "Load model list" }));
      await waitFor(() => expect(screen.getByRole("button", { name: "Load model list" })).not.toHaveAttribute("aria-busy", "true"));
    },
    rows: [{ at: "LlmSettings.jsx:251 choose one of", read: () => text(document.querySelector("#llm-model-discovery-status")),
      before: (n) => (n ? `Model list loaded from LM Studio. Choose one of ${n} available models or enter a custom model name.`
        : "The provider responded but did not return any models. Enter a model name manually."),
      one: "Model list loaded from LM Studio. Choose one of 1 available model or enter a custom model name." }],
  },
  {
    name: "LogsSettings.jsx queue entries",
    setup: (n) => render(<LogsSettings jobs={range(n, (i) => ({ submitted_at: UPDATED, status: "done", name: `c${i}.pcap`, stage: "complete" }))} />),
    // The log lists the 50 most recent jobs.
    rows: [{ at: "LogsSettings.jsx:17 showing", read: () => text(document.querySelector(".log-toolbar span")),
      before: (n) => `Showing ${Math.min(n, 50)} recent queue entries`, one: "Showing 1 recent queue entry" }],
  },
  {
    name: "NetworkGraph.jsx weighted connections",
    setup: (n) => render(<NetworkGraph data={{ network: [{ name: "10.0.0.2", size: n, private: true, x: 1, y: 1 }] }} />),
    rows: [{ at: "NetworkGraph.jsx:41 node", read: () => text(all("strong").find((el) => el.textContent === "10.0.0.2")?.parentElement.querySelector("small")), before: (n) => `${n} weighted connections`, one: "1 weighted connection" }],
  },
  {
    name: "AgentsSettings.jsx case grants",
    setup: async (n) => {
      installWorkbenchFetch({}, ({ url }) => (url.endsWith("/api/ui/agents") ? jsonResponse({ items: [{
        id: "agent-1", name: "Hunting agent", case_ids: range(n, (i) => `case-${i}`), permissions: ["cases:read"], expires_at: UPDATED, revoked: false,
      }] }) : undefined));
      render(<AgentsSettings cases={[]} />);
      await waitFor(() => expect(document.querySelector(".agent-entry p")).not.toBeNull());
    },
    rows: [{ at: "AgentsSettings.jsx:62 grants", read: () => text(document.querySelector(".agent-entry p")), before: (n) => `${n} case grants · cases:read`, one: "1 case grant · cases:read" }],
  },
  {
    name: "EvidenceExplorer.jsx raw data",
    setup: async (n) => {
      window.history.replaceState(null, "", "/investigate/raw-data");
      await renderWorkbench(completedAnalysis(), (call) => {
        if (call.method !== "GET" || !call.url.includes("kind=flows")) return undefined;
        const page = evidencePage({ items: [flowRecord({ count: n })], totalMatching: n });
        return jsonResponse({ ...page, coverage: { ...page.coverage, process_info: { reader: "pcapng", marked: n, examined: n, partial: false } } });
      });
      await waitFor(() => expect(document.querySelector(".evidence-record")).not.toBeNull(), { timeout: 5000 });
    },
    rows: [
      { at: "EvidenceExplorer.jsx:137 inventory", read: () => text(document.querySelector(".evidence-inventory .panel-title p")),
        before: (n) => `${g(n)} matching records · 1 on this page`, one: "1 matching record · 1 on this page" },
      { at: "EvidenceExplorer.jsx:149 process metadata", read: () => firstStartingWith(".evidence-coverage", "Process metadata on"),
        before: (n) => `Process metadata on ${g(n)} of ${g(n)} examined frames.`, one: "Process metadata on 1 of 1 examined frame." },
      { at: "EvidenceExplorer.jsx:160 flow row", read: () => text(document.querySelector(".evidence-record span")), before: (n) => `TCP · ${n} packets`, one: "TCP · 1 packet" },
    ],
  },
];

function statusSpan(index) {
  return screen.getByRole("region", { name: "Detection status" }).querySelectorAll(":scope > span")[index] ?? null;
}

function factHint(label) {
  return all(".drilldown-facts dt").find((dt) => dt.textContent === label)?.parentElement.querySelector("small") ?? null;
}

const owner = (pid, name) => ({ pid, name, start_time: "2026-12-09T00:00:01.500Z", section: 1, interface: 0 });

function pairRow(i, matched, paired) {
  return {
    transport: "TCP", endpoints: [{ ip: "192.0.2.1", port: 1000 + i }, { ip: "192.0.2.2", port: 443 }],
    left_local: 0, local_basis: "direction", matched, paired, examples_total: 1,
    examples: [{ left: owner(12, "client"), right: owner(19, "server"), left_frame: 1, right_frame: 101, left_uncertain: false, right_uncertain: false }],
  };
}

async function renderPairs(overrides) {
  vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({
    left_sha256: "a".repeat(64), right_sha256: "b".repeat(64), clock_window_seconds: 2, paired_total: 0, partial: false, ...overrides,
  })));
  render(<ProcessConnections item={{ id: "case-1", analyses: [{ id: "mac", name: "left.pcapng" }, { id: "mini", name: "right.pcapng" }] }} />);
  await waitFor(() => expect(document.querySelector(".pair-metrics")).not.toBeNull());
}

function indicator(i) {
  return { type: "IP", value: ip(i), hostname: null, context: "Observed endpoint", status: "Observed", source: "Flow analysis" };
}

function finding(i, severity, detector) {
  return { id: `f${i}`, title: `Finding ${i}`, detector, severity, summary: "Detector evidence", suppressed: false };
}

async function renderFindings(findings) {
  installWorkbenchFetch({}, ({ url }) => (url.includes("/findings") ? jsonResponse({ findings }) : undefined));
  const user = userEvent.setup();
  render(<DetectorFindings analysisId="analysis-1" />);
  await waitFor(() => expect(document.querySelector(".detector-finding") || screen.queryByText("No detector findings.")).toBeTruthy(), { timeout: 5000 });
  return user;
}

/** n replay events in a ring, so the events touch exactly n endpoints (one event loops back to itself). */
function ringEvents(n) {
  return range(n, (i) => ({
    timestamp: 1796803200 + i, offset_seconds: i, flow_id: `flow-${i}`, src: ip(i), sport: 52000, src_scope: "private",
    dst: ip((i + 1) % n), dport: 443, dst_scope: "private", protocol: "TCP", sampled_length: 100,
  }));
}

describe.each(CASES)("$name", ({ setup, rows, counts = COUNTS }) => {
  it.each(counts)("count %i reads as at c3a9188, with the singular noun for one", async (n) => {
    await setup(n);
    const actual = {};
    const wanted = {};
    for (const row of rows) {
      if (row.counts && !row.counts.includes(n)) continue;
      actual[row.at] = await row.read(n);
      wanted[row.at] = n === 1 ? row.one : row.before(n);
    }
    expect(actual).toEqual(wanted);
  });
});
