// @ts-check
import { useEffect, useMemo, useState } from "react";
import { CaretDown } from "@phosphor-icons/react";
import { buildMapFlowHierarchy, getFlowAssessment, getFlowAssessmentColor } from "../../mapAggregation.js";
import { groupedPlural } from "../../lib/plural.js";

function packetCountLabel(value, withUnit = false) {
  const count = Number(value ?? NaN);
  if (!Number.isFinite(count)) return withUnit ? "Packet count unavailable" : "—";
  return withUnit ? groupedPlural(count, "packet") : count.toLocaleString();
}

export function FlowDestinationTree({ flows, selected, onSelect, otherEndpoints = [], unplotted = [] }) {
  const hierarchy = useMemo(() => buildMapFlowHierarchy(flows), [flows]);
  const [expandedGroups, setExpandedGroups] = useState(() => /** @type {Set<string>} */ (new Set()));
  const [otherLimit, setOtherLimit] = useState(8);
  const [unplottedLimit, setUnplottedLimit] = useState(8);
  const selectedPath = useMemo(() => {
    if (!selected) return null;
    for (const continent of hierarchy) {
      for (const country of continent.countries) {
        for (const city of country.cities) {
          if (city.members.some((flow) => flow.ip === selected.ip)) return { continent, country, city };
        }
      }
    }
    return null;
  }, [hierarchy, selected]);

  useEffect(() => {
    if (!selectedPath) return;
    setExpandedGroups((current) => {
      const next = new Set(current);
      next.add(selectedPath.continent.key);
      next.add(selectedPath.country.key);
      if (selectedPath.city.endpointCount > 1) next.add(selectedPath.city.key);
      return next.size === current.size ? current : next;
    });
  }, [selectedPath]);

  const toggleGroup = (key) => {
    setExpandedGroups((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const groupButton = (group, depth, childLabel, children) => {
    const open = expandedGroups.has(group.key);
    const depthStyle = /** @type {import("react").CSSProperties} */ ({ "--flow-depth": depth });
    return (
      <div className="flow-tree-group" key={group.key}>
        <button
          type="button"
          className={`flow-tree-row flow-tree-group-row ${open ? "open" : ""}`}
          style={depthStyle}
          onClick={() => toggleGroup(group.key)}
          aria-expanded={open}
        >
          <CaretDown className="flow-tree-caret" size={13} weight="bold" aria-hidden="true" />
          <span className="flow-tree-dot" style={{ background: group.color }} title={group.assessment} />
          <div>
            <strong>{group.label}</strong>
            <small>{group.endpointCount} {group.endpointCount === 1 ? "endpoint" : "endpoints"} · {childLabel}</small>
          </div>
          <b>{group.packets.toLocaleString()}</b>
        </button>
        {open && <div className="flow-tree-children">{children}</div>}
      </div>
    );
  };

  const endpointButton = (flow, depth, label = flow.ip, context = flow.city) => {
    const depthStyle = /** @type {import("react").CSSProperties} */ ({ "--flow-depth": depth });
    return (
      <button
        type="button"
        className={`flow-tree-row flow-tree-endpoint ${selected?.ip === flow.ip ? "active" : ""}`}
        style={depthStyle}
        key={flow.ip}
        aria-pressed={selected?.ip === flow.ip}
        onClick={() => onSelect(flow.ip)}
      >
        <span className="flow-tree-spacer" />
        <span className="flow-tree-dot" style={{ background: getFlowAssessmentColor(flow) }} title={getFlowAssessment(flow)} />
        <div><strong>{label}</strong><small>{context}</small></div>
        <b>{packetCountLabel(flow.packets)}</b>
      </button>
    );
  };

  const cityRows = (country) => country.cities.map((city) => {
    if (city.endpointCount === 1) {
      const flow = city.members[0];
      return endpointButton(flow, 2, city.label, flow.ip);
    }
    return groupButton(
      city,
      2,
      `${city.protocols.length} ${city.protocols.length === 1 ? "protocol" : "protocols"}`,
      city.members.map((flow) => endpointButton(flow, 3, flow.ip, groupedPlural(flow.packets, "packet"))),
    );
  });

  const countryRows = (continent) => continent.countries.map((country) => groupButton(
    country,
    1,
    `${country.cities.length} ${country.cities.length === 1 ? "city" : "cities"}`,
    cityRows(country),
  ));

  // A flat endpoint list outside the region hierarchy, shown a page at a time.
  const endpointSection = (title, rows, limit, setLimit, context) => rows.length > 0 && <>
    <div className="flow-list-title"><span>{title}</span><b>{rows.length}</b></div>
    {rows.slice(0, limit).map(row => endpointButton(row, 0, row.ip, context(row)))}
    {rows.length > limit && <button type="button" className="button secondary"
      onClick={() => setLimit(n => n + 24)}>Show more endpoints</button>}
  </>;

  return (
    <div className="flow-destination-list">
      <div className="flow-list-title"><span>Destinations by region</span><b>{flows.length}</b></div>
      {hierarchy.map((continent) => groupButton(
        continent,
        0,
        `${continent.countries.length} ${continent.countries.length === 1 ? "country" : "countries"}`,
        countryRows(continent),
      ))}
      {endpointSection("Other flow endpoints", otherEndpoints, otherLimit, setOtherLimit,
        row => `${row.flow_count} matching ${row.flow_count === 1 ? "flow" : "flows"}`)}
      {endpointSection("Not plotted · continent unknown", unplotted, unplottedLimit, setUnplottedLimit,
        row => packetCountLabel(row.packets, true))}
    </div>
  );
}
