// @ts-check
import { CheckCircle, HardDrives, WarningCircle } from "@phosphor-icons/react";
import { systemHealthLabel } from "../../verdict.js";
import { FieldFeedback, SettingsHeader } from "./SettingsShared.jsx";

export function ToolSettings({ config, onChange, system }) {
  const status = Object.fromEntries((system?.tools || []).map((tool) => [tool.name.toLowerCase(), tool.ready]));

  return (
    <div className="settings-stack">
      <SettingsHeader
        title="Tools & YARA"
        description="Review detected analysis tools and configure YARA rules."
        badge={systemHealthLabel(system)}
      />
      <section className="settings-card">
        <h3>Detected tools</h3>
        <div className="binary-row" style={{ gridTemplateColumns: "1fr 85px" }}>
          <span>
            <HardDrives size={22} />
            <div><strong>Zeek</strong><small>Protocol and log analysis</small></div>
          </span>
          <b>{status.zeek ? <CheckCircle size={16} weight="fill" /> : <WarningCircle size={16} />} {status.zeek ? "Found" : "Not found"}</b>
        </div>
        <div className="binary-row" style={{ gridTemplateColumns: "1fr 85px" }}>
          <span>
            <HardDrives size={22} />
            <div><strong>tshark</strong><small>Packet parsing, counting, and carving</small></div>
          </span>
          <b>{status.tshark ? <CheckCircle size={16} weight="fill" /> : <WarningCircle size={16} />} {status.tshark ? "Found" : "Not found"}</b>
        </div>
      </section>
      <section className="settings-card">
        <h3>YARA rules</h3>
        <label>
          Rules directory
          <input
            value={config.cfg_yara_rules_dir || ""}
            onChange={(event) => onChange("cfg_yara_rules_dir", event.target.value)}
            placeholder="Use the default data directory"
          />
          <small>Scanned recursively for .yar and .yara files. Leave blank to use the default data directory.</small>
          <FieldFeedback field="cfg_yara_rules_dir" />
        </label>
      </section>
    </div>
  );
}
