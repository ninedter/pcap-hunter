// @ts-check
import { EGRESS_CHOICES, formatEgressLabel, formatEgressLlmDestination } from "../lib/egress.js";

export function EgressReceipt({ egress }) {
  if (!egress?.policy) return <p>Network egress was not recorded for this analysis.</p>;
  const label = formatEgressLabel(egress.policy);
  const requests = Object.entries(egress.osint_requests || {})
    .map(([provider, count]) => `${provider}: ${count}`)
    .join(", ") || "None";
  const llmDestination = formatEgressLlmDestination(egress.llm);
  const parsing = egress.capture_execution === "container" ? "Isolated container" : "In process";
  return (
    <div className="setup-summary">
      <div><span>Effective policy</span><strong>{label}</strong></div>
      {egress.capture_execution && <div><span>Capture parsing</span><strong>{parsing}{egress.isolation === "none" ? " · No container isolation" : ""}</strong></div>}
      <div><span>rDNS (PTR) lookups</span><strong>{egress.rdns?.lookups ?? 0}</strong></div>
      <div><span>OSINT requests</span><strong>{requests}</strong></div>
      <div><span>LLM attempt</span><strong>{llmDestination}</strong></div>
    </div>
  );
}

export function EgressPolicyControl({ value, onChange, name, legend }) {
  return (
    <fieldset className="egress-choice">
      <legend>{legend}</legend>
      {EGRESS_CHOICES.map((choice) => (
        <label key={choice.value}>
          <input
            type="radio"
            name={name}
            value={choice.value}
            checked={value === choice.value}
            onChange={() => onChange(choice.value)}
          />
          <span>
            <strong>{choice.label}</strong>
            <small>{choice.hint}</small>
          </span>
        </label>
      ))}
    </fieldset>
  );
}
