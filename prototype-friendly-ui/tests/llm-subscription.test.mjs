import assert from "node:assert/strict";
import test from "node:test";

import {
  describeSubscriptionStatus,
  getLlmAuthMode,
  getLlmConnectionSignature,
  getLlmFieldKeys,
} from "../src/workbench.js";

test("auth mode is subscription only for openai/anthropic with a valid value", () => {
  assert.equal(getLlmAuthMode({ cfg_lmstudio_auth_mode: "subscription" }, "lmstudio"), "api_key");
  assert.equal(getLlmAuthMode({ cfg_openai_auth_mode: "bogus" }, "openai"), "api_key");
  assert.equal(getLlmAuthMode({}, "anthropic"), "api_key");
  assert.equal(getLlmAuthMode({ cfg_openai_auth_mode: "subscription" }, "openai"), "subscription");
  assert.equal(getLlmAuthMode({ cfg_anthropic_auth_mode: "subscription" }, "anthropic"), "subscription");
});

test("field keys switch to the subscription model and drop endpoint and secret", () => {
  assert.deepEqual(
    getLlmFieldKeys({ cfg_llm_provider: "anthropic", cfg_anthropic_auth_mode: "subscription" }),
    {
      provider: "anthropic",
      authMode: "subscription",
      usesSubscription: true,
      endpointKey: null,
      modelKey: "cfg_anthropic_subscription_model",
      secretKey: null,
    },
  );
  assert.deepEqual(getLlmFieldKeys({ cfg_llm_provider: "openai" }), {
    provider: "openai",
    authMode: "api_key",
    usesSubscription: false,
    endpointKey: "cfg_openai_base_url",
    modelKey: "cfg_openai_model",
    secretKey: "cfg_openai_cloud_key",
  });
  assert.deepEqual(getLlmFieldKeys({ cfg_llm_provider: "lmstudio", cfg_lmstudio_auth_mode: "subscription" }), {
    provider: "lmstudio",
    authMode: "api_key",
    usesSubscription: false,
    endpointKey: "cfg_llm_endpoint",
    modelKey: "cfg_llm_model",
    secretKey: "cfg_openai_key",
  });
  assert.equal(
    getLlmFieldKeys({ cfg_llm_provider: "openai", cfg_openai_auth_mode: "subscription" }).modelKey,
    "cfg_openai_subscription_model",
  );
});

test("connection signature changes with the auth mode", () => {
  assert.notEqual(
    getLlmConnectionSignature({ cfg_llm_provider: "openai", cfg_openai_auth_mode: "api_key" }),
    getLlmConnectionSignature({ cfg_llm_provider: "openai", cfg_openai_auth_mode: "subscription" }),
  );
});

test("subscription status is described by readiness", () => {
  assert.deepEqual(
    describeSubscriptionStatus({ installed: true, ready: true, message: "Signed in with a subscription", version: "2.1.0" }),
    { tone: "ok", text: "Signed in with a subscription (2.1.0)" },
  );
  assert.deepEqual(describeSubscriptionStatus({ installed: true, ready: true, message: "Ready", version: "" }), {
    tone: "ok",
    text: "Ready",
  });
  assert.deepEqual(
    describeSubscriptionStatus({ installed: true, ready: false, logged_in: true, subscription: false, message: "Claude Code is signed in with an API key or cloud-provider login, not a subscription." }),
    { tone: "warn", text: "Claude Code is signed in with an API key or cloud-provider login, not a subscription." },
  );
  assert.deepEqual(describeSubscriptionStatus({ installed: false, ready: false, message: "Claude Code CLI not found" }), {
    tone: "error",
    text: "Claude Code CLI not found",
  });
  const fallback = { tone: "error", text: "Could not check the subscription. Try again." };
  assert.deepEqual(describeSubscriptionStatus(null), fallback);
  assert.deepEqual(describeSubscriptionStatus("nope"), fallback);
});
