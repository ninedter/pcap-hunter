// @ts-check
import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, GlobeHemisphereWest } from "@phosphor-icons/react";
import {
  ComposableMap,
  Geographies,
  Geography,
  Line as MapLine,
  Marker,
  ZoomableGroup,
  createCoordinates,
} from "@vnedyalk0v/react19-simple-maps";
import worldGeography from "world-atlas/countries-110m.json";
import {
  aggregateMapFlows,
  getFlowAssessment,
  getMapAggregationLabel,
  getMapAggregationLevel,
  getNextMapZoom,
} from "../../mapAggregation.js";
import { getScrollBehavior } from "../../lib/motion.js";
import { DestinationProcesses } from "./DestinationProcesses.jsx";
import { FlowDestinationTree } from "./FlowDestinationTree.jsx";
import { groupedPlural, pluralNoun } from "../../lib/plural.js";

/**
 * In privacy view (`privateView`) the caller has already placed `flows` on continent points and
 * passes destinations it could not place as `unplottedFlows`; the map then stays at continent
 * detail and draws no home anchor or arcs, so no position finer than a continent is shown.
 */
export function WorldFlowMap({ flows, home = { lat: 0, lon: 0, city: "Home" }, onOpenFlows, onOpenFinding, analysisId = "", protocol = "", initialIp = "", autoFocus = false, otherEndpoints = [], unplottedFlows = [], privateView = false, processScope = null, processMap = null, onClearProcess = undefined }) {
  const sectionRef = useRef(/** @type {HTMLElement | null} */ (null));
  const [selectedIp, setSelectedIp] = useState(initialIp || flows[0]?.ip || "");
  const [position, setPosition] = useState({ coordinates: createCoordinates(0, 8), zoom: 1 });
  const destinations = useMemo(() => flows.concat(otherEndpoints, unplottedFlows), [flows, otherEndpoints, unplottedFlows]);
  const selected = destinations.find((flow) => flow.ip === selectedIp) || destinations[0];
  const homePoint = privateView ? null : createCoordinates(home.lon || 0, home.lat || 0);
  const aggregationLevel = privateView ? "continent" : getMapAggregationLevel(position.zoom);
  const visibleMapItems = useMemo(() => aggregateMapFlows(flows, aggregationLevel), [flows, aggregationLevel]);
  const activeMapItem = visibleMapItems.find((item) => item.members.some((flow) => flow.ip === selected?.ip));

  const selectMapItem = (item) => {
    const primaryFlow = item.primaryFlow || item.members[0];
    if (primaryFlow) setSelectedIp(primaryFlow.ip);
    // Privacy view never drills below continents, so selecting a marker leaves the view where it is.
    if (!privateView && aggregationLevel !== "city") {
      setPosition({ coordinates: createCoordinates(item.coordinates[0], item.coordinates[1]), zoom: getNextMapZoom(aggregationLevel) });
    }
  };

  useEffect(() => {
    if (selected && selected.ip !== selectedIp) setSelectedIp(selected.ip);
  }, [selected, selectedIp]);

  useEffect(() => {
    if (!autoFocus || !sectionRef.current) return undefined;
    const frame = window.requestAnimationFrame(() => {
      sectionRef.current?.scrollIntoView({ behavior: getScrollBehavior(), block: "start" });
      sectionRef.current?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [autoFocus]);

  return (
    <section className="panel world-map-panel dashboard-view-target" id="world-flow-map" tabIndex={-1} ref={sectionRef}>
      <div className="panel-title compact map-title">
        <div>
          <h2>Global traffic origins & connectivity</h2>
          {processScope ? <>
            <p><strong>{processScope.name || "Process"} · PID {processScope.pid}</strong> · started {processScope.start_time}
              {" · section "}{processScope.section}{" · interface "}{processScope.interface}</p>
            <p>Endpoints observed in either direction. Traffic totals cover the matching flows.</p>
          </> : privateView ? <p>Public destinations by continent · exact positions and the home anchor are hidden in privacy view</p>
            : <p>{home.city || "Home"} → public destinations · zoom reveals continent, country, then city detail</p>}
        </div>
        <div className="map-actions">
          {processScope && <button type="button" className="button secondary" onClick={onClearProcess}>Clear process filter</button>}
          <button type="button" className="button secondary" onClick={() => setPosition({ coordinates: createCoordinates(0, 8), zoom: 1 })}>
            Reset map
          </button>
        </div>
      </div>
      <div className="world-map-layout">
        <div
          className="world-map-canvas"
          aria-label={privateView
            ? `World map showing ${flows.length} ${pluralNoun(flows.length, "public destination")}, ${getMapAggregationLabel(aggregationLevel).toLowerCase()}; the home location is hidden in privacy view`
            : `World map showing network flow paths from ${home.city || "the home location"} to ${flows.length} ${pluralNoun(flows.length, "public destination")}, ${getMapAggregationLabel(aggregationLevel).toLowerCase()}`}
        >
          <ComposableMap projection="geoEqualEarth" projectionConfig={{ scale: 180, center: createCoordinates(0, 1) }} width={960} height={560}>
            <ZoomableGroup center={position.coordinates} zoom={position.zoom} minZoom={1} maxZoom={4} onMoveEnd={setPosition}>
              <Geographies geography={worldGeography}>
                {({ geographies }) => geographies.map((geo) => (
                  <Geography
                    key={geo.rsmKey}
                    geography={geo}
                    tabIndex={-1}
                    style={{
                      default: { fill: "#132c49", stroke: "#35506c", strokeWidth: 0.45, outline: "none" },
                      hover: { fill: "#193b60", stroke: "#4c6c8d", strokeWidth: 0.6, outline: "none" },
                      pressed: { fill: "#193b60", outline: "none" },
                    }}
                  />
                ))}
              </Geographies>
              {homePoint && visibleMapItems.map((item) => (
                <MapLine
                  key={`line-${item.key}`}
                  from={homePoint}
                  to={createCoordinates(item.coordinates[0], item.coordinates[1])}
                  stroke={item.assessment === "Review" ? "#ffbd59" : item.assessment === "Expected" ? "#4da7f7" : "#8b96aa"}
                  strokeWidth={Math.min(6, Math.max(1.4, item.packets / 300)) / position.zoom}
                  strokeLinecap="round"
                  fill="transparent"
                  className={activeMapItem?.key === item.key ? "map-flow active" : "map-flow"}
                />
              ))}
              {homePoint && (
                <Marker coordinates={homePoint}>
                  <circle r={7 / position.zoom} fill="#ff3942" stroke="#ffffff" strokeWidth={2.5 / position.zoom} />
                  <text y={-13 / position.zoom} textAnchor="middle" className="map-label home" style={{ fontSize: `${10 / position.zoom}px`, strokeWidth: 3 / position.zoom }}>
                    {home.city || "Home"}
                  </text>
                </Marker>
              )}
              {visibleMapItems.map((item) => {
                const isActive = activeMapItem?.key === item.key;
                const baseRadius = item.endpointCount > 1 ? Math.min(11, 7 + Math.log2(item.endpointCount)) : 5;
                const showLabel = aggregationLevel === "continent" || isActive || item.endpointCount > 1;
                return (
                  <Marker
                    key={item.key}
                    coordinates={createCoordinates(item.coordinates[0], item.coordinates[1])}
                    onClick={() => selectMapItem(item)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        selectMapItem(item);
                      }
                    }}
                    role="button"
                    tabIndex={0}
                    aria-label={`${item.label}, ${item.endpointCount} ${item.endpointCount === 1 ? "endpoint" : "endpoints"}, ${groupedPlural(item.packets, "packet")}, ${item.assessment}`}
                    className={isActive ? "map-marker selected" : "map-marker"}
                  >
                    <circle r={(isActive ? baseRadius + 1.5 : baseRadius) / position.zoom} fill={item.color} stroke="#ffffff" strokeWidth={2 / position.zoom} />
                    {item.endpointCount > 1 && (
                      <text y={2.6 / position.zoom} textAnchor="middle" className="map-cluster-count" style={{ fontSize: `${7.5 / position.zoom}px` }}>
                        {item.endpointCount}
                      </text>
                    )}
                    {showLabel && (
                      <text y={-(baseRadius + 7) / position.zoom} textAnchor="middle" className="map-label" style={{ fontSize: `${10 / position.zoom}px`, strokeWidth: 3 / position.zoom }}>
                        {item.label}
                      </text>
                    )}
                  </Marker>
                );
              })}
            </ZoomableGroup>
          </ComposableMap>
          <div className="map-legend">
            <strong className="map-detail-label">{getMapAggregationLabel(aggregationLevel)}</strong>
            <span><i className="map-key blue" /> Expected flow</span>
            <span title="No reputation provider answered for these destinations, or only for some in the group"><i className="map-key grey" /> Not assessed</span>
            <span><i className="map-key amber" /> Review</span>
            <span>Drag to pan · scroll to zoom</span>
          </div>
        </div>
        <aside className="flow-inspector">
          <div className="flow-inspector-head">
            <div className="flow-inspector-kicker">
              <span className="eyebrow">Selected destination</span>
              {selected && (
                <span
                  className={`flow-assessment ${{ Review: "review", Expected: "expected" }[getFlowAssessment(selected)] || "unassessed"}`}
                  title={getFlowAssessment(selected) === "Not assessed" ? "No reputation provider answered for this destination" : undefined}
                >
                  {getFlowAssessment(selected)}
                </span>
              )}
            </div>
            <strong>{selected?.city || selected?.ip || "No match"}</strong>
            <small>{selected ? (selected.country ? `${selected.country} · ${selected.ip}` : "Outside the mapped destinations") : "Adjust the dashboard filters"}</small>
          </div>
          {selected ? (
            <>
              <div className="flow-stats">
                <div><span>Packets</span><strong>{selected.packets.toLocaleString()}</strong></div>
                <div><span>Traffic</span><strong>{selected.bytes}</strong></div>
                <div className="protocol-stat"><span>Protocols</span><strong>{selected.protocols.join(" · ")}</strong></div>
              </div>
              {processScope ? <>
                {selected.candidate_count > 0 && <p className="process-map-note">{selected.flow_count === 1
                  ? "This flow has no frame attributed exclusively to this process."
                  : `${selected.candidate_count} of ${selected.flow_count} flows ${selected.candidate_count === 1 ? "has" : "have"} no frame attributed exclusively to this process.`}</p>}
                <button type="button" className="button secondary full" onClick={() => onOpenFlows({
                  endpoint: selected.ip, protocol, snapshotId: processMap.data.snapshot_id,
                  instanceKey: processScope.instanceKey, name: `${processScope.name || "Process"} · PID ${processScope.pid}`,
                  startTime: processScope.start_time, section: processScope.section, interface: processScope.interface,
                })}>Open {selected.flow_count} matching {selected.flow_count === 1 ? "flow" : "flows"} <ArrowRight size={16} /></button>
              </> : analysisId ? <DestinationProcesses key={JSON.stringify([analysisId, selected.ip, protocol])}
                analysisId={analysisId} endpoint={selected.ip} protocol={protocol} onFlows={onOpenFlows}
                onFinding={id => onOpenFinding(selected.ip, id)} /> :
              <button type="button" className="button secondary full" onClick={() => onOpenFlows?.({ endpoint: selected.ip, protocol })}>
                Open matching flows <ArrowRight size={16} />
              </button>}
            </>
          ) : (
            <div className="map-empty-copy">
              <GlobeHemisphereWest size={30} weight="duotone" />
              {processScope ? processMap.error ? <div role="alert">Could not load process destinations. <button type="button" className="button secondary" onClick={processMap.retry}>Retry</button></div>
                : <span role="status">{processMap.data ? "No matching endpoints for this process and these filters." : "Loading process destinations…"}</span>
                : <><strong>No public GeoIP matches</strong><span>The global canvas stays available; public destinations appear here when resolved.</span></>}
            </div>
          )}
          <FlowDestinationTree flows={flows} otherEndpoints={otherEndpoints} unplotted={unplottedFlows} selected={selected} onSelect={setSelectedIp} />
          {processScope && processMap.data?.partial && <p className="process-map-note">Retained process coverage is partial.</p>}
        </aside>
      </div>
    </section>
  );
}

export default WorldFlowMap;
