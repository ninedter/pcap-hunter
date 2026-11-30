// @ts-check
import { CheckCircle } from "@phosphor-icons/react";
import { FieldFeedback, SettingsHeader } from "./SettingsShared.jsx";

export function PipelineSettings({ config, onChange }) {
  const stages = [
    "Pre-count packets",
    "Packet parsing (tshark/PyShark)",
    "Zeek processing",
    "DNS analysis",
    "TLS certificate analysis",
    "Beaconing ranking",
    "HTTP body carving",
    "YARA scanning",
    "OSINT enrichment",
    "LLM report generation",
  ];
  const packetLimit = Number(config.cfg_pyshark_limit ?? 200000);
  const profile = packetLimit === 0 ? "Deep inspection" : packetLimit <= 50000 ? "Fast triage" : "Balanced";
  const profiles = [
    /** @type {const} */ (["Fast triage", "First 50,000 packets", 50000]),
    /** @type {const} */ (["Balanced", "First 200,000 packets", 200000]),
    /** @type {const} */ (["Deep inspection", "No packet-count limit", 0]),
  ];

  return (
    <div className="settings-stack">
      <SettingsHeader
        title="Analysis pipeline"
        description="Choose packet depth before a run is submitted. Every listed detector remains part of the pipeline."
        badge="10 stages enabled"
      />
      <section className="settings-card">
        <fieldset className="choice-group">
          <legend>Packet-depth preset</legend>
          <div className="profile-choice">
            {profiles.map(([name, copy, limit]) => (
              <button
                type="button"
                className={profile === name ? "active" : ""}
                onClick={() => onChange("cfg_pyshark_limit", limit)}
                key={name}
                aria-pressed={profile === name}
              >
                <strong>{name}</strong>
                <small>{copy}</small>
                {profile === name && <CheckCircle size={17} weight="fill" />}
              </button>
            ))}
          </div>
        </fieldset>
        <label>
          PyShark packet limit
          <input
            type="number"
            min="0"
            step="10000"
            value={packetLimit}
            onChange={(event) => onChange("cfg_pyshark_limit", Number(event.target.value))}
          />
          <small>0 removes the limit. Per-flow timestamp samples remain capped at 5,000.</small>
          <FieldFeedback field="cfg_pyshark_limit" />
        </label>
      </section>
      <section className="settings-card">
        <h3>Pipeline stages</h3>
        <p className="settings-section-copy">
          Local deterministic stages are always enabled in this build. OSINT enrichment and cloud AI reports also follow the selected network egress policy.
          If a required tool, input, or policy permission is unavailable, the result is reported as a visibility gap.
        </p>
        <div className="pipeline-stage-list">
          {stages.map((stage, index) => (
            <div key={stage}>
              <span>
                <CheckCircle size={17} weight="fill" />
                <span>
                  <strong>{stage}</strong>
                  {(index === 3 || index === 4) && <small>Requires Zeek output</small>}
                  {index === 7 && <small>Requires carved files and YARA rules</small>}
                  {index === 8 && <small>Requires Enrichment only or Full egress policy</small>}
                  {index === 9 && <small>Cloud providers require Full egress policy; local LM Studio runs offline</small>}
                </span>
              </span>
              <b>Included</b>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
