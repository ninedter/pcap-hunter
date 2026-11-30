// @ts-check
import { lazy, Suspense, useState } from "react";
import { Database, GlobeHemisphereWest, MagnifyingGlass, Target, Waveform } from "@phosphor-icons/react";
import { PageHeading } from "../../components/PageHeading.jsx";
import { SegmentedTabs } from "../../components/SegmentedTabs.jsx";
import { MitreWorkspace } from "./MitreWorkspace.jsx";
import { ThreatIntelWorkspace } from "./ThreatIntelWorkspace.jsx";

const EvidenceExplorer = lazy(() => import("../../EvidenceExplorer.jsx"));
const AnalysisScope = lazy(() => import("../../EvidenceExplorer.jsx").then((module) => ({ default: module.AnalysisScope })));
const TrafficWorkspace = lazy(() => import("./TrafficWorkspace.jsx"));

const investigateTabs = [
  { id: "evidence", label: "Evidence", icon: MagnifyingGlass },
  { id: "traffic", label: "Traffic", icon: Waveform },
  { id: "mitre", label: "MITRE ATT&CK", icon: Target },
  { id: "intel", label: "Threat intel", icon: GlobeHemisphereWest },
  { id: "raw", label: "Raw data", icon: Database },
];

export function InvestigateScreen({ workbench, onOpenTrafficView }) {
  const requestedTab = window.history.state?.investigateTab;
  const [tab, setTab] = useState(investigateTabs.some((item) => item.id === requestedTab) ? requestedTab : "evidence");

  return (
    <div className="screen">
      <PageHeading title="Investigate" description="Move from the verdict into traffic, behaviors, enrichment, and underlying evidence." />
      <Suspense fallback={null}>
        <AnalysisScope workbench={workbench} />
      </Suspense>
      <SegmentedTabs items={investigateTabs} active={tab} onChange={setTab} label="Investigation workspace" />
      <Suspense fallback={<div className="panel" role="status">Loading workspace…</div>}>
        {tab === "evidence" && <EvidenceExplorer workbench={workbench} />}
        {tab === "traffic" && <TrafficWorkspace data={workbench.dashboard} onOpenTrafficView={onOpenTrafficView} onChangeTab={setTab} />}
        {tab === "mitre" && <MitreWorkspace data={workbench.dashboard} initialView={window.history.state?.mitreView || "findings"} />}
        {tab === "intel" && <ThreatIntelWorkspace data={workbench.dashboard} config={workbench.config} lookupWhois={workbench.lookupWhois} />}
        {tab === "raw" && <EvidenceExplorer workbench={workbench} kind="flows" />}
      </Suspense>
    </div>
  );
}

export default InvestigateScreen;
