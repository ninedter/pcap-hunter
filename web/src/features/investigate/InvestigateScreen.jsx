// @ts-check
import { lazy, Suspense, useState } from "react";
import EvidenceExplorer, { AnalysisScope } from "../../EvidenceExplorer.jsx";
import { ChunkErrorBoundary } from "../../components/ChunkErrorBoundary.jsx";
import { PageHeading } from "../../components/PageHeading.jsx";
import { getSection } from "../../routes.js";
import { MitreWorkspace } from "./MitreWorkspace.jsx";
import { ThreatIntelWorkspace } from "./ThreatIntelWorkspace.jsx";

const loadTrafficWorkspace = () => import("./TrafficWorkspace.jsx");

const investigatePages = getSection("investigate")?.subPages || [];

/**
 * Investigate section. The route names the sub-page; section-level state (the lazy Traffic
 * module and the pending traffic IP) survives a sub-page switch because the screen stays mounted.
 * `onFlowScopeCleared` tells the app shell that Raw data's map-flow scope was cleared in place.
 * @param {{ workbench: any, subPage?: string | null, onNavigate?: (target: string, state?: object) => void, onOpenTrafficView: (target: string) => void, onFlowScopeCleared?: () => void }} props
 */
export function InvestigateScreen({ workbench, subPage = null, onNavigate = undefined, onOpenTrafficView, onFlowScopeCleared = undefined }) {
  const page = investigatePages.find((item) => item.id === subPage) || investigatePages[0];
  const [TrafficWorkspaceComponent, setTrafficWorkspaceComponent] = useState(() => lazy(loadTrafficWorkspace));
  const [trafficIp, setTrafficIp] = useState("");
  // The pending IP is for the Traffic page it was opened for. Once Traffic has shown it, leaving
  // Traffic by any route (menu, picker, Back) drops it, as the old tab change did, so a filter the
  // analyst cleared does not come back. The Evidence → Traffic pivot itself keeps it.
  const [shownPage, setShownPage] = useState(page.id);
  if (shownPage !== page.id) {
    setShownPage(page.id);
    if (shownPage === "traffic") setTrafficIp("");
  }
  const changeTab = (next) => { setTrafficIp(""); onNavigate?.(`investigate/${next}`); };
  const openTraffic = (ip) => { setTrafficIp(ip); onNavigate?.("investigate/traffic"); };

  return (
    <div className="screen">
      <PageHeading section="Investigate" title={page.label} description="Move from the verdict into traffic, behaviors, enrichment, and underlying evidence." />
      <AnalysisScope workbench={workbench} />
      {page.id === "evidence" && <EvidenceExplorer workbench={workbench} onOpenTraffic={openTraffic} />}
      {page.id === "traffic" && (
        <ChunkErrorBoundary
          resetKey={page.id}
          title="Traffic workspace could not be loaded"
          description="The traffic replay module failed to load, which can happen after a deployment update. Other investigation pages remain usable."
          onRetry={() => setTrafficWorkspaceComponent(() => lazy(loadTrafficWorkspace))}
        >
          <Suspense fallback={<div className="panel" role="status">Loading traffic workspace…</div>}>
            <TrafficWorkspaceComponent key={trafficIp} data={workbench.dashboard} onOpenTrafficView={onOpenTrafficView} onChangeTab={changeTab} initialIp={trafficIp} />
          </Suspense>
        </ChunkErrorBoundary>
      )}
      {page.id === "mitre-attack" && <MitreWorkspace data={workbench.dashboard} initialView={window.history.state?.mitreView || "findings"} />}
      {page.id === "threat-intel" && <ThreatIntelWorkspace data={workbench.dashboard} config={workbench.config} lookupWhois={workbench.lookupWhois} />}
      {page.id === "raw-data" && <EvidenceExplorer workbench={workbench} onNavigate={onNavigate} kind="flows" onOpenTraffic={openTraffic} onScopeCleared={onFlowScopeCleared} />}
    </div>
  );
}

export default InvestigateScreen;
