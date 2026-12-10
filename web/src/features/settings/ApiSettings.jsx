// @ts-check
import { Key } from "@phosphor-icons/react";
import { SettingsHeader } from "./SettingsShared.jsx";

export function ApiSettings() {
  return (
    <div className="settings-stack">
      <SettingsHeader
        description="Programmatic access for PCAP submission, job polling, case retrieval, and IOC feeds."
        badge="Protected service · port 8000"
      />
      <section className="settings-card">
        <div className="retention-card">
          <Key size={25} weight="duotone" />
          <div>
            <h2>Keys are managed by the authenticated integrations service</h2>
            <p>Bootstrap full-scope and feed keys through the deployment environment. Secrets are never displayed or edited in this browser workbench.</p>
          </div>
        </div>
      </section>
      <section className="settings-card">
        <h2>Integration endpoints</h2>
        <div className="endpoint-list">
          <code>POST /api/v1/pcaps</code>
          <code>GET /api/v1/jobs/:job_id</code>
          <code>GET /api/v1/iocs.json</code>
          <code>GET /api/v1/iocs.csv</code>
          <code>GET /api/v1/iocs.stix</code>
        </div>
      </section>
    </div>
  );
}
