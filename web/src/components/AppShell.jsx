// @ts-check
import { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  CaretRight,
  ChartPieSlice,
  ChartScatter,
  CheckCircle,
  File,
  FileText,
  FolderSimple,
  GearSix,
  MagnifyingGlass,
  Pulse,
  Target,
  UploadSimple,
  WarningCircle,
} from "@phosphor-icons/react";
import { buildRoutePath, SECTIONS } from "../routes.js";
import { deriveHeaderStatus, systemHealthLabel } from "../verdict.js";
import "./sidebar.css";

const SECTION_ICONS = {
  analyze: UploadSimple,
  dashboard: ChartPieSlice,
  visualizations: ChartScatter,
  findings: Target,
  investigate: MagnifyingGlass,
  reports: FileText,
  cases: FolderSimple,
  settings: GearSix,
};

/** Menu sections in route-table order, each with its icon. */
export const navigation = SECTIONS.map((section) => ({ ...section, icon: SECTION_ICONS[section.id] }));

export function Brand() {
  return (
    <div className="brand" aria-label="PCAP Threat Hunting Workbench">
      <img src="/assets/pcap-hunter-logo.svg" alt="PCAP Hunter magnifying-glass logo" />
      <span>PCAP Threat Hunting Workbench</span>
    </div>
  );
}

export function Header({ onNavigate, workbench }) {
  const captureCount = workbench.capture_count || 0;
  const status = deriveHeaderStatus({
    loaded: workbench.loaded,
    error: workbench.error,
    analysisComplete: Boolean(workbench.analysis_complete),
  });
  const StatusIcon = status.state === "complete" ? CheckCircle : status.state === "error" ? WarningCircle : Pulse;
  return (
    <header className="app-header">
      <Brand />
      <div className="capture-status">
        <button type="button" className="capture-switcher" onClick={() => onNavigate("cases")}>
          <File size={19} aria-hidden="true" /> {captureCount} {captureCount === 1 ? "capture" : "captures"} <ArrowRight size={15} aria-hidden="true" />
        </button>
        <span className="status-divider" aria-hidden="true" />
        <span className={status.state === "complete" ? "complete-status" : `ready-status ${status.state}`} role="status" aria-busy={status.state === "loading"}>
          <StatusIcon size={19} weight={status.state === "complete" ? "fill" : "regular"} aria-hidden="true" /> {status.label}
        </span>
        <button type="button" className="icon-button" aria-label="Open settings" onClick={() => onNavigate("settings")}>
          <GearSix size={21} aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}

/** @param {MouseEvent | import("react").MouseEvent} event */
export function isPlainLeftClick(event) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

/**
 * Keep where you are in sight: the menu scrolls vertically on desktop when a section is expanded,
 * and horizontally as the phone-width icon bar. Hidden rows (a phone's sub-lists) are skipped.
 */
function revealCurrent(/** @type {HTMLElement | null} */ sidebar) {
  /** @type {ScrollIntoViewOptions} */
  const nearest = { block: "nearest", inline: "nearest" };
  sidebar?.querySelector(".nav-item[aria-current]")?.scrollIntoView(nearest);
  sidebar?.querySelector('.nav-subitem[aria-current="page"]')?.scrollIntoView(nearest);
}

function NavSection({ section, current, route, open, onToggle, onNavigate, flags }) {
  const Icon = section.icon;
  const hasPages = section.subPages.length > 0;
  const listId = `nav-sub-${section.id}`;
  const search = window.location.search;
  const rowClass = !current ? "" : hasPages ? "current-section" : "active";
  return (
    <div className="nav-section">
      <div className={`nav-row ${hasPages ? "has-pages" : ""}`}>
        <button
          type="button"
          className={`nav-item ${rowClass}`}
          onClick={() => onNavigate(section.id)}
          aria-current={current ? (hasPages ? "true" : "page") : undefined}
        >
          <Icon size={22} weight={current ? "duotone" : "regular"} aria-hidden="true" />
          <span>{section.label}</span>
        </button>
        {hasPages && current && <CaretRight className="nav-caret" size={16} weight="bold" aria-hidden="true" />}
        {hasPages && !current && (
          <button
            type="button"
            className="nav-toggle"
            aria-expanded={open}
            aria-controls={listId}
            aria-label={`${open ? "Hide" : "Show"} ${section.label} pages`}
            onClick={() => onToggle(section.id)}
          >
            <CaretRight size={16} weight="bold" aria-hidden="true" />
          </button>
        )}
      </div>
      {hasPages && (
        <ul className="nav-sublist" id={listId} hidden={!(current || open)}>
          {section.subPages.map((page) => {
            const isCurrent = current && route.subPage === page.id;
            const flagged = section.id === "settings" && Boolean(flags?.has(page.id));
            return (
              <li key={page.id}>
                <a
                  className={`nav-subitem ${isCurrent ? "active" : ""}`}
                  href={buildRoutePath(section.id, page.id, search)}
                  aria-current={isCurrent ? "page" : undefined}
                  onClick={(event) => {
                    if (!isPlainLeftClick(event)) return;
                    event.preventDefault();
                    onNavigate(`${section.id}/${page.id}`);
                  }}
                >
                  <span>{page.label}</span>
                  {/* The space keeps "Needs attention" a separate word in the link's name. */}
                  {flagged && " "}
                  {flagged && <WarningCircle className="nav-flag" size={16} weight="fill" role="img" aria-label="Needs attention" />}
                </a>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/**
 * Accordion left menu: the current section is always open; other sections open with their arrow
 * without navigating, and close again once the route moves to another section.
 *
 * @param {{
 *   route: { section: string, subPage: string | null },
 *   onNavigate: (target: string) => void,
 *   flags?: Set<string>,
 *   system?: any,
 *   version?: string,
 * }} props
 */
export function Sidebar({ route, onNavigate, flags, system, version }) {
  const readyTools = (system?.tools || []).filter((tool) => tool.ready).map((tool) => tool.name);
  const sidebarRef = useRef(/** @type {HTMLElement | null} */ (null));
  // Arrow-opened sections belong to the section they were opened from. A section change clears
  // them (state adjusted during render, so no effect and no flash), so coming back to that
  // section later does not bring them back.
  const [opened, setOpened] = useState(() => ({ section: route.section, ids: new Set() }));
  if (opened.section !== route.section) setOpened({ section: route.section, ids: new Set() });
  const openIds = opened.section === route.section ? opened.ids : new Set();
  const toggle = (/** @type {string} */ id) => {
    setOpened((previous) => {
      const ids = new Set(previous.section === route.section ? previous.ids : []);
      if (ids.has(id)) ids.delete(id);
      else ids.add(id);
      return { section: route.section, ids };
    });
  };

  useEffect(() => {
    revealCurrent(sidebarRef.current);
  }, [route.section, route.subPage]);

  const renderSection = (section) => (
    <NavSection
      key={section.id}
      section={section}
      current={route.section === section.id}
      route={route}
      open={openIds.has(section.id)}
      onToggle={toggle}
      onNavigate={onNavigate}
      flags={flags}
    />
  );

  return (
    <aside className="sidebar" ref={sidebarRef}>
      <nav className="sidebar-nav" aria-label="Primary navigation">
        <div className="nav-sections">{navigation.filter((section) => section.placement === "main").map(renderSection)}</div>
        <div className="sidebar-foot">{navigation.filter((section) => section.placement === "foot").map(renderSection)}</div>
      </nav>
      <div className={`system-health ${system?.healthy ? "" : "degraded"}`}>
        <span aria-hidden="true" />
        <div>
          <strong>{systemHealthLabel(system)}</strong>
          <small>{version ? `v${version} · ` : ""}{readyTools.join(" · ") || "Awaiting tool checks"}</small>
        </div>
      </div>
    </aside>
  );
}
