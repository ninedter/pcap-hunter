// @ts-check
import { useEffect, useRef, useState } from "react";
import { Brain, ChartPieSlice, CheckCircle, WarningCircle } from "@phosphor-icons/react";
import {
  acceptsLlmDiscoveryResponse,
  describeSubscriptionStatus,
  getLlmFieldKeys,
  getLlmModelPickerState,
  nextLlmDiscoveryGeneration,
} from "../../workbench.js";
import { Notice } from "../../components/Notice.jsx";
import { Toggle } from "../../components/Toggle.jsx";
import { FieldFeedback, SettingsHeader } from "./SettingsShared.jsx";
import { pluralNoun } from "../../lib/plural.js";

// Releases before the label was corrected saved this misspelling; the backend still accepts it.
/** @type {Record<string, string>} */
const LEGACY_LANGUAGES = { "Tradition Chinese (zh-tw)": "Traditional Chinese (zh-tw)" };

/** @param {unknown} error */
function policyErrorMessage(error) {
  return error instanceof Error && "status" in error && error.status === 403 ? error.message : "";
}

export function LlmSettings({ config, onChange, discoverModels, checkSubscription, discoveryReset }) {
  const provider = config.cfg_llm_provider || "lmstudio";
  const providerLabel = { lmstudio: "LM Studio", openai: "OpenAI", anthropic: "Anthropic" }[provider] || "LM Studio";
  const unlimited = Boolean(config.cfg_llm_unlimited_context);
  const [discovery, setDiscovery] = useState(/** @type {{ status: string, models: string[], message?: string }} */ ({ status: "idle", models: [] }));
  const [customModelMode, setCustomModelMode] = useState(false);
  const discoveryRequest = useRef(0);
  const { authMode, usesSubscription, endpointKey, modelKey, secretKey } = getLlmFieldKeys(config);
  const cliLabel = provider === "anthropic" ? "Claude Code" : "Codex";
  const authKey = `cfg_${provider}_auth_mode`;
  const [subscription, setSubscription] = useState(/** @type {{ status: string, payload: any }} */ ({ status: "idle", payload: null }));
  const subscriptionRequest = useRef(0);
  const configured = Boolean(secretKey && config.configured_providers?.[secretKey]);
  const baseUrl = provider === "anthropic" || !endpointKey ? "" : config[endpointKey] || "";
  const apiKey = secretKey ? config[secretKey] || "" : "";
  const selectedModel = config[modelKey] || "";
  const picker = getLlmModelPickerState({ models: discovery.models, selectedModel, customModelMode });

  useEffect(() => {
    discoveryRequest.current = nextLlmDiscoveryGeneration(discoveryRequest.current);
    setDiscovery({ status: "idle", models: [] });
    setCustomModelMode(false);
    subscriptionRequest.current += 1;
    setSubscription({ status: "idle", payload: null });
  }, [discoveryReset]);

  const checkSubscriptionStatus = async () => {
    const requestId = subscriptionRequest.current + 1;
    subscriptionRequest.current = requestId;
    setSubscription({ status: "loading", payload: null });
    let payload = null;
    try {
      payload = await checkSubscription(provider);
    } catch (error) {
      const message = policyErrorMessage(error);
      if (message) payload = { message };
    }
    if (requestId !== subscriptionRequest.current) return;
    setSubscription({ status: "done", payload });
  };
  const subscriptionStatus = subscription.status === "done" ? describeSubscriptionStatus(subscription.payload) : null;
  const subscriptionModels = Array.isArray(subscription.payload?.models)
    ? subscription.payload.models.filter((name) => typeof name === "string" && name)
    : [];

  const verifyAndDiscover = async () => {
    const requestId = nextLlmDiscoveryGeneration(discoveryRequest.current);
    discoveryRequest.current = requestId;
    setDiscovery({ status: "loading", models: [] });
    try {
      const models = await discoverModels({ provider, baseUrl, apiKey });
      if (!acceptsLlmDiscoveryResponse(requestId, discoveryRequest.current)) return;
      setDiscovery({ status: models.length ? "success" : "empty", models });
    } catch (error) {
      if (!acceptsLlmDiscoveryResponse(requestId, discoveryRequest.current)) return;
      setDiscovery({ status: "error", models: [], message: policyErrorMessage(error) });
    }
  };

  return (
    <div className="settings-stack">
      <SettingsHeader
        description="Choose how the optional AI report is generated. Deterministic analysis remains available without an LLM."
        badge="Optional"
      />
      <section className="settings-card">
        <fieldset className="choice-group">
          <legend>Provider</legend>
          <div className="provider-choice">
            {[["LM Studio", "lmstudio"], ["OpenAI", "openai"], ["Anthropic", "anthropic"]].map(([label, value]) => (
              <button
                type="button"
                className={provider === value ? "active" : ""}
                aria-pressed={provider === value}
                onClick={() => onChange("cfg_llm_provider", value)}
                key={value}
              >
                <Brain size={20} />
                <span>
                  <strong>{label}</strong>
                  <small>{value === "lmstudio" ? "Local · air-gapped" : "Cloud · full context"}</small>
                </span>
                {provider === value && <CheckCircle size={17} weight="fill" />}
              </button>
            ))}
          </div>
          <FieldFeedback field="cfg_llm_provider" />
        </fieldset>
        {(provider === "openai" || provider === "anthropic") && (
          <fieldset className="choice-group">
            <legend>Authentication</legend>
            <div className="provider-choice auth-choice">
              {[
                ["API key", "api_key", "Billed per token by the provider"],
                ["Subscription", "subscription", `Uses your signed-in ${cliLabel} CLI`],
              ].map(([label, value, hint]) => (
                <button
                  type="button"
                  className={authMode === value ? "active" : ""}
                  aria-pressed={authMode === value}
                  onClick={() => onChange(authKey, value)}
                  key={value}
                >
                  <span><strong>{label}</strong><small>{hint}</small></span>
                  {authMode === value && <CheckCircle size={17} weight="fill" />}
                </button>
              ))}
            </div>
            <FieldFeedback field={authKey} />
          </fieldset>
        )}
        {usesSubscription ? (
          <>
            <div className="form-grid two">
              <label>
                Model (optional)
                <input
                  value={selectedModel}
                  onChange={(event) => onChange(modelKey, event.target.value)}
                  placeholder="CLI default"
                  list={provider === "anthropic" ? "llm-subscription-models" : undefined}
                />
                {provider === "anthropic" && (
                  <datalist id="llm-subscription-models">
                    {subscriptionModels.map((name) => <option value={name} key={name} />)}
                  </datalist>
                )}
                <FieldFeedback field={modelKey} />
              </label>
              <div className="field-actions">
                <button
                  type="button"
                  className="button secondary"
                  onClick={checkSubscriptionStatus}
                  disabled={subscription.status === "loading"}
                  aria-busy={subscription.status === "loading"}
                >
                  {subscription.status === "loading" ? "Checking…" : "Check subscription"}
                </button>
              </div>
            </div>
            <div className="llm-discovery-status" aria-live="polite">
              {subscriptionStatus && (
                <div className={subscriptionStatus.tone === "ok" ? "notice" : subscriptionStatus.tone === "warn" ? "notice warning" : "error-notice"}>
                  {subscriptionStatus.tone === "ok" ? <CheckCircle size={20} weight="fill" aria-hidden="true" /> : <WarningCircle size={18} aria-hidden="true" />}
                  <span>{subscriptionStatus.text}</span>
                </div>
              )}
            </div>
            <div className="budget-note">
              <WarningCircle size={20} aria-hidden="true" />
              <span>
                <small>
                  Reports use your own {cliLabel} CLI and your plan&apos;s usage limits. pcap-hunter never sees or stores your subscription login.
                  The CLI runs with its shell, file, web and plugin tools disabled and receives only the sanitized evidence prompt.
                  If pcap-hunter runs in Docker, first start the helper on this computer: make subscription-bridge.
                  Vendor terms for automated use of consumer plans vary; use an API key for shared or production deployments.
                </small>
              </span>
            </div>
          </>
        ) : (
          <>
            <div className="form-grid two">
              <label>
                {provider === "lmstudio" ? "OpenAI-compatible base URL" : provider === "openai" ? "Base URL (optional)" : "Provider endpoint"}
                <input
                  value={provider === "anthropic" ? "Managed by Anthropic SDK" : baseUrl}
                  onChange={(event) => onChange(endpointKey, event.target.value)}
                  disabled={provider === "anthropic"}
                />
                {provider !== "anthropic" && <FieldFeedback field={endpointKey} />}
              </label>
              <label>
                API key
                <input
                  type="password"
                  value={apiKey}
                  onChange={(event) => onChange(secretKey, event.target.value)}
                  placeholder={configured ? "Configured · enter a new value to replace" : "Paste API key"}
                />
                <FieldFeedback field={secretKey} />
              </label>
              <label>
                Model
                {discovery.models.length ? (
                  <select
                    value={picker.pickerValue}
                    onChange={(event) => {
                      if (event.target.value === "__custom__") { setCustomModelMode(true); return; }
                      setCustomModelMode(false);
                      onChange(modelKey, event.target.value);
                    }}
                    aria-describedby="llm-model-discovery-status"
                  >
                    <option value="">Select a discovered model</option>
                    {discovery.models.map((model) => <option value={model} key={model}>{model}</option>)}
                    <option value="__custom__">Custom model…</option>
                  </select>
                ) : (
                  <input value={selectedModel} onChange={(event) => onChange(modelKey, event.target.value)} placeholder="Model name" />
                )}
                {discovery.models.length > 0 && picker.showCustomInput && <small>Choose a discovered model or enter a custom model name below.</small>}
                <FieldFeedback field={modelKey} />
              </label>
              {discovery.models.length > 0 && picker.showCustomInput && (
                <label>
                  Custom model name
                  <input value={selectedModel} onChange={(event) => onChange(modelKey, event.target.value)} placeholder="Model name" />
                </label>
              )}
              <div className="field-actions">
                <button
                  type="button"
                  className="button secondary"
                  onClick={verifyAndDiscover}
                  disabled={discovery.status === "loading"}
                  aria-busy={discovery.status === "loading"}
                >
                  {discovery.status === "loading" ? "Loading model list…" : "Load model list"}
                </button>
              </div>
            </div>
            <div id="llm-model-discovery-status" className="llm-discovery-status" aria-live="polite">
              {discovery.status === "success" && (
                <Notice>
                  Model list loaded from {providerLabel}. Choose one of {discovery.models.length} {pluralNoun(discovery.models.length, "available model")} or enter a custom model name.
                </Notice>
              )}
              {discovery.status === "empty" && (
                <div className="empty-state-note">
                  <WarningCircle size={17} />
                  <span>The provider responded but did not return any models. Enter a model name manually.</span>
                </div>
              )}
              {discovery.status === "error" && (
                <div className="error-notice">
                  <WarningCircle size={18} />
                  <span>{discovery.message || "Could not load the provider model list. Check the endpoint and credentials, then try again."}</span>
                </div>
              )}
            </div>
          </>
        )}
      </section>
      <section className="settings-card">
        <h2>Report output</h2>
        <div className="form-grid two">
          <label>
            Report language
            <select value={LEGACY_LANGUAGES[config.cfg_llm_language] || config.cfg_llm_language || "US English"} onChange={(event) => onChange("cfg_llm_language", event.target.value)}>
              {["US English", "Traditional Chinese (zh-tw)", "Simplified Chinese (zh-cn)", "Japanese", "Korean", "Italian", "Spanish", "French", "German"].map((lang) => (
                <option key={lang}>{lang}</option>
              ))}
            </select>
            <FieldFeedback field="cfg_llm_language" />
          </label>
          <label>
            Model context window
            <input
              type="number"
              min="10000"
              max="1000000"
              step="1000"
              value={config.cfg_llm_context_window || 32000}
              onChange={(event) => onChange("cfg_llm_context_window", Number(event.target.value))}
              disabled={unlimited}
            />
            <FieldFeedback field="cfg_llm_context_window" />
          </label>
        </div>
        <Toggle
          checked={unlimited}
          onChange={(value) => onChange("cfg_llm_unlimited_context", value)}
          label="No context window limit"
          hint="Send all available sanitized evidence in one request. The provider can still reject an oversized request."
        />
        <FieldFeedback field="cfg_llm_unlimited_context" />
        <div className="budget-note">
          <ChartPieSlice size={20} />
          <span>
            <strong>{unlimited ? "Unlimited sanitized input" : `${Math.round((config.cfg_llm_context_window || 32000) / 2).toLocaleString()}-token input budget`}</strong>
            <small>{unlimited ? "Physical model limits still apply." : "Half of the selected context window is reserved for evidence."}</small>
          </span>
        </div>
      </section>
    </div>
  );
}
