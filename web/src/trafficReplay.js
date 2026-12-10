export const getReplayLane = (scope) => {
  const value = String(scope || "").toLowerCase();
  if (/(multicast|broadcast|special|group)/.test(value)) return "special";
  if (/(external|public|internet|remote)/.test(value)) return "external";
  if (/(internal|private|local)/.test(value)) return "internal";
  return "special";
};

const dateValue = (value) => {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "number" && Number.isFinite(value)) return value * 1000;
  if (typeof value === "string" && /^\d+(?:\.\d+)?$/.test(value.trim())) return Number(value) * 1000;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
};

export function normalizeTrafficReplayEvents(events = []) {
  return (Array.isArray(events) ? events : []).map((event, index) => {
    const timestampMs = dateValue(event?.timestamp);
    const offsetSeconds = Number(event?.offset_seconds);
    const source = event?.src ?? event?.source_address ?? "Unknown source";
    const destination = event?.dst ?? event?.destination_address ?? "Unknown destination";
    const protocol = event?.protocol ?? event?.transport ?? "Unknown";
    const rawLength = Object.hasOwn(event || {}, "sampled_length") ? event.sampled_length : event?.bytes;
    const parsedLength = rawLength === null || rawLength === undefined || rawLength === "" ? null : Number(rawLength);
    const parsedPackets = Number(event?.packets);
    return {
      id: event?.id ?? `${event?.flow_id || "flow"}-${index}`,
      timestamp: event?.timestamp ?? null,
      timestampMs,
      offsetSeconds: Number.isFinite(offsetSeconds) ? offsetSeconds : null,
      source_address: String(source), source_port: event?.sport ?? event?.source_port ?? null,
      destination_address: String(destination), destination_port: event?.dport ?? event?.destination_port ?? null,
      protocol: String(protocol), transport: event?.transport ?? event?.protocol ?? null,
      bytes: Number.isFinite(parsedLength) ? Math.max(0, parsedLength) : null,
      packets: Number.isFinite(parsedPackets) ? Math.max(0, parsedPackets) : 1,
      source_scope: event?.src_scope ?? event?.source_scope ?? "unknown",
      destination_scope: event?.dst_scope ?? event?.destination_scope ?? "unknown",
      flow_id: event?.flow_id ?? "Unavailable",
      sourceLane: getReplayLane(event?.src_scope ?? event?.source_scope),
      destinationLane: getReplayLane(event?.dst_scope ?? event?.destination_scope),
      lane: getReplayLane(event?.dst_scope ?? event?.destination_scope ?? event?.src_scope ?? event?.source_scope),
      _index: index,
    };
  }).sort((a, b) => {
    // Do not compare a capture offset with a wall-clock timestamp: it would invent chronology.
    if (a.timestampMs !== null && b.timestampMs !== null) return a.timestampMs - b.timestampMs || a._index - b._index;
    if (a.timestampMs !== null) return -1;
    if (b.timestampMs !== null) return 1;
    return (a.offsetSeconds ?? Number.POSITIVE_INFINITY) - (b.offsetSeconds ?? Number.POSITIVE_INFINITY) || a._index - b._index;
  });
}

export function filterTrafficReplayEvents(events = [], filters = {}) {
  const ip = String(filters.ip || filters.query || "").trim().toLowerCase();
  const protocol = String(filters.protocol || "").trim().toLowerCase();
  const from = dateValue(filters.from || filters.start);
  const to = dateValue(filters.to || filters.end);
  const hasExactEndpoint = Boolean(ip) && events.some((event) => event.source_address.toLowerCase() === ip || event.destination_address.toLowerCase() === ip);
  return events.filter((event) => {
    const endpointMatch = !ip || (hasExactEndpoint ? event.source_address.toLowerCase() === ip || event.destination_address.toLowerCase() === ip : event.source_address.toLowerCase().includes(ip) || event.destination_address.toLowerCase().includes(ip));
    const protocolMatch = !protocol || protocol === "all" || event.protocol.toLowerCase() === protocol;
    const afterStart = from === null || (event.timestampMs !== null && event.timestampMs >= from);
    const beforeEnd = to === null || (event.timestampMs !== null && event.timestampMs <= to);
    const publicOnly = !filters.excludePrivate || (event.sourceLane !== "internal" && event.destinationLane !== "internal");
    return endpointMatch && protocolMatch && afterStart && beforeEnd && publicOnly;
  });
}

export function getReplayTimelinePosition(event, events = []) {
  return getReplayTimelinePositions(events)[events.indexOf(event)] ?? 50;
}

const getReplayEventTime = (event) => event?.timestampMs ?? (event?.offsetSeconds === null || event?.offsetSeconds === undefined ? null : event.offsetSeconds * 1000);

export function getReplayTimelinePositions(events = []) {
  const hasWallClock = events.some((event) => event.timestampMs !== null);
  const hasOffsetOnly = events.some((event) => event.timestampMs === null && event.offsetSeconds !== null);
  if ((hasWallClock && hasOffsetOnly) || (!hasWallClock && !hasOffsetOnly)) {
    return events.map((_, index) => events.length < 2 ? 50 : (index / (events.length - 1)) * 100);
  }
  const values = events.map(getReplayEventTime).filter(Number.isFinite);
  if (values.length < 2) return events.map(() => 50);
  const earliest = Math.min(...values);
  const latest = Math.max(...values);
  return events.map((event) => {
    const value = getReplayEventTime(event);
    if (!Number.isFinite(value) || latest === earliest) return 50;
    return Math.max(0, Math.min(100, ((value - earliest) / (latest - earliest)) * 100));
  });
}

export function getReplayPlaybackPlan(eventCount, speed = 1) {
  const cadenceMs = 50;
  const targetDurationMs = 18000 / Math.max(0.5, speed);
  const stepSize = Math.max(1, Math.ceil((Math.max(1, eventCount) * cadenceMs) / targetDurationMs));
  return { cadenceMs, stepSize };
}

export function getReplayPlaybackInterval(eventCount, speed = 1) {
  return getReplayPlaybackPlan(eventCount, speed).cadenceMs;
}

export function getTrafficReplayControlState({ visibleEventCount = 0, protocolCount = 0, cursor = 0, playing = false, speed = 1, zoom = 1, grid = true } = {}) {
  const hasVisibleEvents = visibleEventCount > 0;
  return {
    hasVisibleEvents,
    canChangeProtocol: protocolCount > 0,
    canChangeSpeed: hasVisibleEvents,
    canZoomOut: hasVisibleEvents && zoom > 0.75,
    canZoomIn: hasVisibleEvents && zoom < 2,
    canFit: hasVisibleEvents && zoom !== 1,
    canToggleGrid: hasVisibleEvents,
    canRestart: hasVisibleEvents && (cursor !== 0 || playing || speed !== 1 || zoom !== 1 || grid !== true),
  };
}

export function getReplayMarkerIndexes(eventCount, cursor = 0, cap = 240) {
  if (!eventCount) return [];
  const last = eventCount - 1;
  const selected = Math.max(0, Math.min(last, cursor));
  if (eventCount <= cap) return Array.from({ length: eventCount }, (_, index) => index);
  const indexes = new Set([0, selected, last]);
  const slots = Math.max(0, cap - indexes.size);
  for (let step = 1; step <= slots; step += 1) indexes.add(Math.round((step * last) / (slots + 1)));
  return [...indexes].sort((a, b) => a - b);
}

const REPLAY_LANES = ["internal", "external", "special"];
// The desktop drawing is 1000 units wide. Below this width its 14-unit lane text would render under 11 px.
export const REPLAY_PATH_COMPACT_BELOW = 800;

/**
 * Geometry for the selected-communication drawing.
 * Desktop: a fixed 1000×250 drawing with horizontal lanes; each address label sits above its dot.
 * Compact (a measured card narrower than REPLAY_PATH_COMPACT_BELOW): one user unit per CSS pixel, so the
 * 14–15 px text renders at that size. Lanes become columns; the source label sits above its dot and the
 * destination label below its dot, each on its own row. `labelLengths` holds each address label's
 * measured text length: a label is centred on its dot but kept inside the card, and a label longer than
 * the card is fitted to it (`fit`). Unmeasured labels are anchored to their column's side of the card.
 */
export function getReplayPathLayout(sourceLane, destinationLane, width = 0, labelLengths = {}) {
  const sourceIndex = Math.max(REPLAY_LANES.indexOf(sourceLane), 0);
  const destinationIndex = Math.max(REPLAY_LANES.indexOf(destinationLane), 0);
  const radius = 15;
  if (!(width > 0 && width < REPLAY_PATH_COMPACT_BELOW)) {
    const laneY = (index) => 40 + index * 82;
    const ys = laneY(sourceIndex);
    const yd = laneY(destinationIndex);
    // Baseline 25 units above the lane clears the r=15 dot and its stroke with room for descenders.
    const endpoint = (x, y) => ({ x, y, label: { x, y: y - 25, anchor: "middle" } });
    return {
      compact: false, width: 1000, height: 250, viewBox: "0 0 1000 250", radius,
      lanes: REPLAY_LANES.map((lane, index) => ({ lane, x: 35, y: laneY(index) + 5, anchor: "start", line: { x1: 155, y1: laneY(index), x2: 960, y2: laneY(index) } })),
      source: endpoint(220, ys), destination: endpoint(820, yd),
      connector: `M220 ${ys} C 450 ${ys}, 590 ${yd}, 820 ${yd}`,
      motion: `M0 0 C 230 0, 370 ${yd - ys}, 600 ${yd - ys}`,
      protocol: { x: 520, y: 232 },
      labelWidth: null,
    };
  }
  const w = Math.round(width);
  const height = 240;
  const pad = 4;
  const labelWidth = w - 2 * pad;
  const columnX = (index) => Math.round((w * (2 * index + 1)) / 6);
  const labelAt = (index, y, length) => {
    if (!(length > 0)) return [{ x: pad, y, anchor: "start" }, { x: w / 2, y, anchor: "middle" }, { x: w - pad, y, anchor: "end" }][index];
    if (length > labelWidth) return { x: w / 2, y, anchor: "middle", fit: labelWidth };
    return { x: Math.min(Math.max(columnX(index), pad + length / 2), w - pad - length / 2), y, anchor: "middle" };
  };
  const ys = 84;
  const yd = 146;
  const xs = columnX(sourceIndex);
  const xd = columnX(destinationIndex);
  const bend = (yd - ys) / 2;
  return {
    compact: true, width: w, height, viewBox: `0 0 ${w} ${height}`, radius,
    lanes: REPLAY_LANES.map((lane, index) => ({ lane, x: columnX(index), y: 16, anchor: "middle", line: { x1: columnX(index), y1: 60, x2: columnX(index), y2: 166 } })),
    source: { x: xs, y: ys, label: labelAt(sourceIndex, 50, labelLengths.source) },
    destination: { x: xd, y: yd, label: labelAt(destinationIndex, 184, labelLengths.destination) },
    connector: `M${xs} ${ys} C ${xs} ${ys + bend}, ${xd} ${yd - bend}, ${xd} ${yd}`,
    motion: `M0 0 C 0 ${bend}, ${xd - xs} ${yd - ys - bend}, ${xd - xs} ${yd - ys}`,
    protocol: { x: w / 2, y: 222 },
    labelWidth,
  };
}


export function summarizeTrafficReplayEvents(replayOrEvents = [], filters = {}) {
  const rawEvents = Array.isArray(replayOrEvents) ? replayOrEvents : replayOrEvents?.events;
  const events = filterTrafficReplayEvents(normalizeTrafficReplayEvents(rawEvents), filters);
  const protocolMap = new Map();
  const endpointMap = new Map();
  const totalBytes = events.reduce((sum, event) => sum + (event.bytes ?? 0), 0);
  const packetCount = events.reduce((sum, event) => sum + event.packets, 0);
  const addEndpoint = (ip, event, direction) => {
    const current = endpointMap.get(ip) || { ip, bytes: 0, packets: 0, flowIds: new Set(), sent_bytes: 0, received_bytes: 0 };
    current.bytes += event.bytes ?? 0;
    current.packets += event.packets;
    current.flowIds.add(event.flow_id);
    if (direction === "sent") current.sent_bytes += event.bytes ?? 0;
    else current.received_bytes += event.bytes ?? 0;
    endpointMap.set(ip, current);
  };
  for (const event of events) {
    const protocol = protocolMap.get(event.protocol) || { name: event.protocol, bytes: 0, packets: 0, flowIds: new Set() };
    protocol.bytes += event.bytes ?? 0;
    protocol.packets += event.packets;
    protocol.flowIds.add(event.flow_id);
    protocolMap.set(event.protocol, protocol);
    addEndpoint(event.source_address, event, "sent");
    addEndpoint(event.destination_address, event, "received");
  }
  const protocol_distribution = [...protocolMap.values()].map((item) => ({ name: item.name, bytes: item.bytes, packets: item.packets, flow_count: item.flowIds.size, percent: totalBytes ? Number(((item.bytes / totalBytes) * 100).toFixed(2)) : 0 })).sort((a, b) => b.bytes - a.bytes || a.name.localeCompare(b.name));
  const endpoint_ranking = [...endpointMap.values()].map(({ flowIds, ...item }) => ({ ...item, flow_count: flowIds.size })).sort((a, b) => b.bytes - a.bytes || a.ip.localeCompare(b.ip));
  return { events, totalBytes, packetCount, flowCount: new Set(events.map((event) => event.flow_id)).size, endpointCount: endpoint_ranking.length, protocol_distribution, endpoint_ranking };
}

export function getTrafficReplayCoverage(replay = {}, eventCount = null) {
  const meta = replay && typeof replay === "object" ? replay : {};
  const numericOrNull = (value) => value === null || value === undefined || value === "" || !Number.isFinite(Number(value)) ? null : Number(value);
  const returned = numericOrNull(meta.returned_event_count) ?? eventCount ?? 0;
  const sampled = numericOrNull(meta.sampled_event_count) ?? returned;
  const representedPackets = numericOrNull(meta.represented_packet_count);
  const totalPackets = numericOrNull(meta.total_packet_count);
  const sampledFlows = numericOrNull(meta.sampled_flow_count);
  const totalFlows = numericOrNull(meta.total_flow_count);
  const packetEvidence = representedPackets !== null || totalPackets !== null ? totalPackets !== null && representedPackets !== null ? `; ${representedPackets.toLocaleString()} of ${totalPackets.toLocaleString()} parsed packets belong to sampled flows` : representedPackets !== null ? `; ${representedPackets.toLocaleString()} parsed packets belong to sampled flows` : `; ${totalPackets.toLocaleString()} parsed packets total` : "";
  const flowEvidence = sampledFlows !== null || totalFlows !== null ? sampledFlows !== null && totalFlows !== null ? `; ${sampledFlows.toLocaleString()} of ${totalFlows.toLocaleString()} flows sampled` : sampledFlows !== null ? `; ${sampledFlows.toLocaleString()} sampled flows` : `; ${totalFlows.toLocaleString()} total flows` : "";
  const filterEvidence = eventCount !== null && eventCount !== returned ? `${eventCount.toLocaleString()} match active filters; ` : "";
  if (meta.truncated) return `${filterEvidence}${returned.toLocaleString()} returned replay events from ${sampled.toLocaleString()} sampled events; results are truncated${packetEvidence}${flowEvidence}`;
  if (String(meta.coverage || "").toLowerCase() === "sampled") return `${filterEvidence}Sampled replay coverage: ${returned.toLocaleString()} returned events from ${sampled.toLocaleString()} sampled events${packetEvidence}${flowEvidence}`;
  if (String(meta.coverage || "").toLowerCase() === "complete") return `${filterEvidence}Complete replay coverage: ${returned.toLocaleString()} replay events${packetEvidence}${flowEvidence.replace(" flows sampled", " flows represented")}`;
  if (String(meta.coverage || "").toLowerCase() === "unavailable") return `${filterEvidence}Replay coverage unavailable; ${returned.toLocaleString()} replay events shown${packetEvidence}${flowEvidence}`;
  if (representedPackets !== null || totalPackets !== null) return `${filterEvidence}${returned.toLocaleString()} replay events shown; ${representedPackets !== null ? `${representedPackets.toLocaleString()}${totalPackets !== null ? ` of ${totalPackets.toLocaleString()}` : ""} parsed packets belong to sampled flows` : `${totalPackets.toLocaleString()} parsed packets total`}`;
  return `${filterEvidence}${returned.toLocaleString()} replay event${returned === 1 ? "" : "s"} shown`;
}

export function formatReplayTime(event) {
  if (event.timestampMs !== null) return new Date(event.timestampMs).toLocaleString();
  if (event.offsetSeconds !== null) return `Capture +${event.offsetSeconds.toFixed(3)}\u00a0s`;
  return "Time unavailable";
}

export function formatExactReplayTimestamp(event) {
  if (event.timestamp !== null && event.timestamp !== undefined && event.timestampMs !== null) {
    return typeof event.timestamp === "number" || /^\d+(?:\.\d+)?$/.test(String(event.timestamp).trim())
      ? `${new Date(event.timestampMs).toISOString()} (capture timestamp: ${event.timestamp})`
      : String(event.timestamp);
  }
  if (event.offsetSeconds !== null) return `Capture +${event.offsetSeconds.toFixed(3)}\u00a0s (timestamp unavailable)`;
  return "Timestamp unavailable";
}

/** Sampled length with a binary unit; a non-breaking space keeps the unit on the number's line. */
export function formatReplayBytes(bytes = 0) {
  if (bytes === null || bytes === undefined) return "Length unavailable";
  if (bytes < 1024) return `${bytes}\u00a0B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)}\u00a0KiB`;
  return `${(bytes / 1024 ** 2).toFixed(1)}\u00a0MiB`;
}
