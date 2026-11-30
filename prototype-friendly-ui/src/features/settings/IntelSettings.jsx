// @ts-check
import { GlobeHemisphereWest } from "@phosphor-icons/react";
import { normalizeEgressPolicy } from "../../workbench.js";
import { EgressPolicyControl } from "../../components/EgressControls.jsx";
import { Toggle } from "../../components/Toggle.jsx";
import { FieldFeedback, SettingsHeader } from "./SettingsShared.jsx";

export function IntelSettings({ config, onChange }) {
  const providers = [
    ["VirusTotal", "cfg_vt_key"],
    ["AbuseIPDB", "cfg_abuseipdb_key"],
    ["GreyNoise", "cfg_greynoise_key"],
    ["OTX", "cfg_otx_key"],
    ["Shodan", "cfg_shodan_key"],
  ];
  const connectedCount = providers.filter(([, key]) => config.configured_providers?.[key] || config[key]).length;

  return (
    <div className="settings-stack">
      <SettingsHeader
        title="Threat intelligence"
        description="Choose the default network egress policy and optional enrichment providers."
        badge={`${connectedCount} of ${providers.length} connected`}
      />
      <section className="settings-card">
        <EgressPolicyControl
          value={normalizeEgressPolicy(config.cfg_egress_policy)}
          onChange={(value) => onChange("cfg_egress_policy", value)}
          name="default-egress-policy"
          legend="Default policy for new runs"
        />
        <FieldFeedback field="cfg_egress_policy" />
      </section>
      <section className="settings-card">
        <div className="provider-config-list">
          {providers.map(([name, key]) => {
            const connected = Boolean(config.configured_providers?.[key] || config[key]);
            return (
              <div key={name}>
                <span className={connected ? "provider-mark connected" : "provider-mark"}><GlobeHemisphereWest size={19} /></span>
                <div>
                  <strong>{name}</strong>
                  <small>{connected ? "Configured · key stored securely" : "Not configured"}</small>
                  <FieldFeedback field={key} />
                </div>
                <input
                  aria-label={`${name} API key`}
                  type="password"
                  value={config[key] || ""}
                  onChange={(event) => onChange(key, event.target.value)}
                  placeholder={connected ? "Enter a new value to replace" : "Paste API key"}
                />
                <span className={connected ? "status-good" : "status-muted"}>{connected ? "Connected" : "Optional"}</span>
              </div>
            );
          })}
        </div>
      </section>
      <section className="settings-card">
        <h3>Enrichment behavior</h3>
        <div className="form-grid two">
          <label>
            Top public IPs to enrich
            <input
              type="number"
              min="0"
              max="1000"
              step="5"
              value={config.cfg_osint_top_ips ?? 50}
              onChange={(event) => onChange("cfg_osint_top_ips", Number(event.target.value))}
            />
            <small>Use 0 to enrich every public IP.</small>
            <FieldFeedback field="cfg_osint_top_ips" />
          </label>
          <label>
            Cache lifetime
            <input value="24 hours" disabled />
          </label>
        </div>
        <Toggle
          checked={Boolean(config.cfg_osint_cache_enabled)}
          onChange={(value) => onChange("cfg_osint_cache_enabled", value)}
          label="Enable OSINT cache"
          hint="Reuse recent results for 24 hours to protect provider quota. Ignored when network egress is Offline."
        />
        <FieldFeedback field="cfg_osint_cache_enabled" />
      </section>
    </div>
  );
}
