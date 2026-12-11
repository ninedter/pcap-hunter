// @ts-check
import { DownloadSimple } from "@phosphor-icons/react";
import { getSection } from "../../routes.js";
import { getVisualizationExport } from "../../uiActions.js";
import { downloadText } from "../../lib/download.js";
import { isPrivacyMode } from "../../privacy.js";
import { describeCaptureWindow } from "../../dashboardGlance.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { ProcessConnections } from "../dashboard/ProcessConnections.jsx";
import { AttackTimeline } from "./AttackTimeline.jsx";
import { InterArrivalTimes } from "./InterArrivalTimes.jsx";
import { NetworkGraph } from "./NetworkGraph.jsx";
import { PacketSizes } from "./PacketSizes.jsx";
import { SankeyFlow } from "./SankeyFlow.jsx";
import { TrafficHeatmap } from "./TrafficHeatmap.jsx";
import "./visualizations.css";

/** Chart component per visualization sub-page. Process connections brings its own controls. */
const CHARTS = {
  "sankey-flow": SankeyFlow,
  "network-graph": NetworkGraph,
  "packet-sizes": PacketSizes,
  "inter-arrival-times": InterArrivalTimes,
  "traffic-heatmap": TrafficHeatmap,
  "attack-timeline": AttackTimeline,
};

const PAGES = getSection("visualizations")?.subPages || [];

/**
 * One visualization per page, at full content width.
 *
 * @param {{ workbench: any, subPage: string | null, onNavigate?: (target: string, state?: object) => void }} props
 */
export function VisualizationsScreen({ workbench, subPage }) {
  const page = PAGES.find((item) => item.id === subPage) || PAGES[0];
  const dashboard = workbench.dashboard;
  const Chart = Object.hasOwn(CHARTS, page.id) ? CHARTS[page.id] : null;
  const exportChart = () => {
    const chartExport = getVisualizationExport(page.id, dashboard);
    downloadText(chartExport.filename, chartExport.content, "application/json");
  };
  const captureWindow = describeCaptureWindow(dashboard.capture_summary || {});

  return (
    <div className="screen visualizations-screen">
      <PageHeading
        section="Visualizations"
        title={page.label}
        description={[workbench.active_case_title !== workbench.active_capture_name && workbench.active_case_title, workbench.active_capture_name, captureWindow].filter(Boolean).join(" · ")}
        actions={Chart && (
          <button type="button" className="button secondary" onClick={exportChart}>
            <DownloadSimple size={17} /> Export current chart
          </button>
        )}
      />
      {Chart ? <Chart data={dashboard} /> : (
        <ProcessConnections
          item={workbench.cases?.find((item) => item.id === workbench.active_case_id)}
          privateView={isPrivacyMode(window.location.search)}
        />
      )}
    </div>
  );
}

export default VisualizationsScreen;
