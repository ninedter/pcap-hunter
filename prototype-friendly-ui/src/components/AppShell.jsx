// @ts-check
import {
  ArrowRight,
  ChartPieSlice,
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
import { deriveHeaderStatus } from "../verdict.js";

export const navigation = [
  { id: "analyze", label: "Analyze", icon: UploadSimple },
  { id: "dashboard", label: "Dashboard", icon: ChartPieSlice },
  { id: "findings", label: "Findings", icon: Target },
  { id: "investigate", label: "Investigate", icon: MagnifyingGlass },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "cases", label: "Cases", icon: FolderSimple },
];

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

export function Sidebar({ active, onChange, system, version }) {
  const readyTools = (system?.tools || []).filter((tool) => tool.ready).map((tool) => tool.name);
  return (
    <aside className="sidebar">
      <nav aria-label="Primary navigation">
        {navigation.map(({ id, label, icon: Icon }) => (
          <button
            type="button"
            key={id}
            className={`nav-item ${active === id ? "active" : ""}`}
            onClick={() => onChange(id)}
            aria-current={active === id ? "page" : undefined}
          >
            <Icon size={24} weight={active === id ? "duotone" : "regular"} aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </nav>
      <div className="sidebar-foot">
        <button
          type="button"
          className={`nav-item ${active === "settings" ? "active" : ""}`}
          onClick={() => onChange("settings")}
          aria-current={active === "settings" ? "page" : undefined}
        >
          <GearSix size={24} aria-hidden="true" />
          <span>Settings</span>
        </button>
        <div className={`system-health ${system?.healthy ? "" : "degraded"}`}>
          <span aria-hidden="true" />
          <div>
            <strong>{system?.healthy ? "System healthy" : "Tool check needed"}</strong>
            <small>{version ? `v${version} · ` : ""}{readyTools.join(" · ") || "worker starting"}</small>
          </div>
        </div>
      </div>
    </aside>
  );
}
