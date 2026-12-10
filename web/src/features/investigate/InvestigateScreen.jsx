// @ts-check
import { lazy, Suspense, useId, useState } from "react";
import { Database, GlobeHemisphereWest, MagnifyingGlass, Target, Waveform } from "@phosphor-icons/react";
import EvidenceExplorer, { AnalysisScope } from "../../EvidenceExplorer.jsx";
import { ChunkErrorBoundary } from "../../components/ChunkErrorBoundary.jsx";
import { PageHeading } from "../../components/PageHeading.jsx";
import { SegmentedTabs, TabPanel } from "../../components/SegmentedTabs.jsx";
import { MitreWorkspace } from "./MitreWorkspace.jsx";
import { ThreatIntelWorkspace } from "./ThreatIntelWorkspace.jsx";

const loadTrafficWorkspace = () => import("./TrafficWorkspace.jsx");

const investigateTabs = [
  { id: "evidence", label: "Evidence", icon: MagnifyingGlass },
  { id: "traffic", label: "Traffic", icon: Waveform },
  { id: "mitre", label: "MITRE ATT&CK", icon: Target },
  { id: "intel", label: "Threat intel", icon: GlobeHemisphereWest },
  { id: "raw", label: "Raw data", icon: Database },
];

// Bridge until Investigate renders from `subPage`: the route's sub-page picks the opening tab.
const TAB_FOR_SUBPAGE = { evidence: "evidence", traffic: "traffic", "mitre-attack": "mitre", "threat-intel": "intel", "raw-data": "raw" };

export function InvestigateScreen({ workbench, onOpenTrafficView, onNavigate = undefined, subPage = null }) {
  const [tab, setTab] = useState(Object.hasOwn(TAB_FOR_SUBPAGE, subPage) ? TAB_FOR_SUBPAGE[subPage] : "evidence");
  const [TrafficWorkspaceComponent, setTrafficWorkspaceComponent] = useState(() => lazy(loadTrafficWorkspace));
  const [trafficIp, setTrafficIp] = useState("");
  const tabsId = useId();
  const changeTab = (next) => { setTrafficIp(""); setTab(next); };
  const openTraffic = (ip) => { setTrafficIp(ip); setTab("traffic"); };

  return (
    <div className="screen">
      <PageHeading title="Investigate" description="Move from the verdict into traffic, behaviors, enrichment, and underlying evidence." />
      <AnalysisScope workbench={workbench} />
      <SegmentedTabs items={investigateTabs} active={tab} onChange={changeTab} label="Investigation workspace" idPrefix={tabsId} />
      <TabPanel idPrefix={tabsId} id={tab}>
        {tab === "evidence" && <EvidenceExplorer workbench={workbench} onOpenTraffic={openTraffic} />}
        {tab === "traffic" && (
          <ChunkErrorBoundary
            resetKey={tab}
            title="Traffic workspace could not be loaded"
            description="The traffic replay module failed to load, which can happen after a deployment update. Other investigation tabs remain usable."
            onRetry={() => setTrafficWorkspaceComponent(() => lazy(loadTrafficWorkspace))}
          >
            <Suspense fallback={<div className="panel" role="status">Loading traffic workspace…</div>}>
              <TrafficWorkspaceComponent key={trafficIp} data={workbench.dashboard} onOpenTrafficView={onOpenTrafficView} onChangeTab={changeTab} initialIp={trafficIp} />
            </Suspense>
          </ChunkErrorBoundary>
        )}
        {tab === "mitre" && <MitreWorkspace data={workbench.dashboard} initialView={window.history.state?.mitreView || "findings"} />}
        {tab === "intel" && <ThreatIntelWorkspace data={workbench.dashboard} config={workbench.config} lookupWhois={workbench.lookupWhois} />}
        {tab === "raw" && <EvidenceExplorer workbench={workbench} onNavigate={onNavigate} kind="flows" onOpenTraffic={openTraffic} />}
      </TabPanel>
    </div>
  );
}

export default InvestigateScreen;
