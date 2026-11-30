// @ts-check
import { ClockCounterClockwise } from "@phosphor-icons/react";
import { describeRetentionPolicy } from "../../lib/retention.js";
import { SettingsHeader } from "./SettingsShared.jsx";

export function DataSettings({ cases = [], preserveSavedData = false }) {
  const analyses = cases.reduce((sum, item) => sum + item.analysis_count, 0);
  const iocs = cases.reduce((sum, item) => sum + item.ioc_count, 0);
  const retention = describeRetentionPolicy(preserveSavedData);

  return (
    <div className="settings-stack">
      <SettingsHeader
        title="Data & retention"
        description="Understand what is retained by the analysis service."
        badge={retention.badge}
      />
      <section className="settings-card">
        <div className="retention-card">
          <ClockCounterClockwise size={25} weight="duotone" />
          <div>
            <h3>{retention.heading}</h3>
            <p>{retention.summary}</p>
          </div>
        </div>
      </section>
      <section className="settings-card">
        <h3>Retention windows</h3>
        <div className="retention-windows">
          {retention.windows.map((windowItem) => (
            <div key={windowItem.label}>
              <div>
                <strong>{windowItem.label}</strong>
                <small>{windowItem.detail}</small>
              </div>
              <span>{windowItem.value}</span>
            </div>
          ))}
        </div>
      </section>
      <div className="metric-grid three">
        <article><strong>{cases.length}</strong><span>Cases retained</span></article>
        <article><strong>{analyses}</strong><span>Analyses retained</span></article>
        <article><strong>{iocs}</strong><span>IOCs retained</span></article>
      </div>
      <section className="settings-card">
        <h3>Safe data management</h3>
        <p>Destructive cleanup is intentionally kept out of the browser workbench. Use the authenticated administration API so deletion remains scoped and auditable.</p>
      </section>
    </div>
  );
}
