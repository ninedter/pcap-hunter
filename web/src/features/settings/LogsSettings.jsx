// @ts-check
import { ScrollablePre } from "../../components/ScrollableDataTable.jsx";
import { SettingsHeader } from "./SettingsShared.jsx";
import { plural } from "../../lib/plural.js";

export function LogsSettings({ jobs = [] }) {
  const lines = jobs.slice(0, 50).map(
    (job) => `${job.submitted_at}  ${job.status.toUpperCase().padEnd(9)}  ${job.name} · ${job.stage || "submitted"}${job.error ? ` · ${job.error}` : ""}`,
  );

  return (
    <div className="settings-stack">
      <SettingsHeader
        description="Read-only recent analysis activity from the durable job queue."
      />
      <section className="settings-card logs-card">
        <div className="log-toolbar"><span>Showing {plural(lines.length, "recent queue entry", "recent queue entries")}</span></div>
        <ScrollablePre label="Runtime log entries">
          {lines.length ? lines.join("\n") : "No analysis jobs have been submitted yet."}
        </ScrollablePre>
      </section>
    </div>
  );
}
