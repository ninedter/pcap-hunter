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
        description="Understand local pipeline pruning and optional Integrations API cleanup."
        badge={retention.badge}
      />
      <section className="settings-card">
        <div className="retention-card">
          <ClockCounterClockwise size={25} weight="duotone" />
          <div>
            <h2>{retention.heading}</h2>
            <p>{retention.summary}</p>
          </div>
        </div>
      </section>
      <section className="settings-card">
        <h2>Local pipeline pruning</h2>
        <p className="settings-section-copy">
          Runs during analysis in every deployment (including UI-only) and uses the worker process environment.
        </p>
        <div className="retention-windows">
          {retention.pipelineWindows.map((windowItem) => (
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
      <section className="settings-card">
        <h2>Integrations API hourly cleanup (when Integrations API is running)</h2>
        <p className="settings-section-copy">
          Scheduled hourly only by the Integrations API service using that process&apos;s environment variables. UI-only deployments do not run this sweep.
        </p>
        <div className="retention-windows">
          {retention.apiGcWindows.map((windowItem) => (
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
        <h2>Safe data management</h2>
        <p>Destructive cleanup is intentionally kept out of the browser workbench. Use the authenticated administration API so deletion remains scoped and auditable.</p>
      </section>
    </div>
  );
}
