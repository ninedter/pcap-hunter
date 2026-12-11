// React-free helpers for the LLM provider / authentication-mode settings keys.

export function getLlmAuthMode(config = {}, provider = config.cfg_llm_provider || "lmstudio") {
  if (provider !== "openai" && provider !== "anthropic") return "api_key";
  return config[`cfg_${provider}_auth_mode`] === "subscription" ? "subscription" : "api_key";
}

export function getLlmFieldKeys(config = {}) {
  const provider = config.cfg_llm_provider || "lmstudio";
  const authMode = getLlmAuthMode(config, provider);
  if (authMode === "subscription") {
    return {
      provider,
      authMode,
      usesSubscription: true,
      endpointKey: null,
      modelKey: `cfg_${provider}_subscription_model`,
      secretKey: null,
    };
  }
  return {
    provider,
    authMode,
    usesSubscription: false,
    endpointKey: provider === "openai" ? "cfg_openai_base_url" : "cfg_llm_endpoint",
    modelKey: provider === "openai" ? "cfg_openai_model" : provider === "anthropic" ? "cfg_anthropic_model" : "cfg_llm_model",
    secretKey: provider === "openai" ? "cfg_openai_cloud_key" : provider === "anthropic" ? "cfg_anthropic_key" : "cfg_openai_key",
  };
}
