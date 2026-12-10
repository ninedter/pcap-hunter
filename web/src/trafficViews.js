// @ts-check
// `route` is a navigate target: "dashboard" or "visualizations/<sub-page>".
/** @type {Array<{ label: string, target: string, route: string }>} */
export const trafficViewTools = [
  { label: "World map", target: "world-flow-map", route: "dashboard" },
  { label: "Top 10 IPs & domains", target: "top-10-analysis", route: "dashboard" },
  { label: "Sankey flow", target: "sankey-flow", route: "visualizations/sankey-flow" },
  { label: "Process connections", target: "process-connections", route: "visualizations/process-connections" },
  { label: "Network graph", target: "network-graph", route: "visualizations/network-graph" },
  { label: "Attack timeline", target: "attack-timeline", route: "visualizations/attack-timeline" },
  { label: "Packet size histogram", target: "packet-size-histogram", route: "visualizations/packet-sizes" },
  { label: "Inter-arrival histogram", target: "inter-arrival-histogram", route: "visualizations/inter-arrival-times" },
  { label: "Traffic heatmap", target: "traffic-heatmap", route: "visualizations/traffic-heatmap" },
];

/** @param {string} target */
export function getTrafficViewTool(target) {
  return trafficViewTools.find((tool) => tool.target === target) || null;
}

// Temporary: removed with FamiliarVisualizations in a later task.
const LEGACY_DASHBOARD_VIEWS = {
  "sankey-flow": "paths",
  "process-connections": "processes",
  "network-graph": "network",
  "attack-timeline": "timeline",
  "packet-size-histogram": "profile",
  "inter-arrival-histogram": "profile",
  "traffic-heatmap": "profile",
};

/** @param {string} target */
export function getDashboardViewForTarget(target) {
  return Object.hasOwn(LEGACY_DASHBOARD_VIEWS, target) ? LEGACY_DASHBOARD_VIEWS[target] : "paths";
}
