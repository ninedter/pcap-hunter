// @ts-check
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  Brain,
  Code,
  Database,
  GlobeHemisphereWest,
  HardDrives,
  Key,
  MapPin,
  SlidersHorizontal,
  WarningCircle,
} from "@phosphor-icons/react";
import { mapSettingsErrors } from "../../settingsFeedback.js";
import {
  getLlmConnectionSignature,
  shouldResetLlmDiscoveryForConfigSync,
  shouldSyncSettingsDraft,
} from "../../workbench.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { Notice } from "../../components/Notice.jsx";
import { SettingsFeedbackContext } from "./SettingsShared.jsx";
import { LlmSettings } from "./LlmSettings.jsx";
import { IntelSettings } from "./IntelSettings.jsx";
import { PipelineSettings } from "./PipelineSettings.jsx";
import { ToolSettings } from "./ToolSettings.jsx";
import { MapSettings } from "./MapSettings.jsx";
import { ApiSettings } from "./ApiSettings.jsx";
import { DataSettings } from "./DataSettings.jsx";
import { LogsSettings } from "./LogsSettings.jsx";

const AgentsSettings = lazy(() => import("../../AgentsSettings.jsx"));

const settingsNavigation = [
  { id: "llm", label: "LLM & reports", icon: Brain },
  { id: "intel", label: "Threat intelligence", icon: GlobeHemisphereWest },
  { id: "pipeline", label: "Analysis pipeline", icon: SlidersHorizontal },
  { id: "tools", label: "Tools & YARA", icon: HardDrives },
  { id: "map", label: "Map & location", icon: MapPin },
  { id: "api", label: "API access", icon: Key },
  { id: "agents", label: "Agent access", icon: Brain },
  { id: "data", label: "Data & retention", icon: Database },
  { id: "logs", label: "Runtime logs", icon: Code },
];

export function SettingsScreen({ workbench }) {
  const [section, setSection] = useState("llm");
  const [saved, setSaved] = useState(false);
  const [saveError, setSaveError] = useState(/** @type {ReturnType<typeof mapSettingsErrors> | null} */ (null));
  const [saveNotice, setSaveNotice] = useState("");
  const [clearedKeys, setClearedKeys] = useState(/** @type {string[]} */ ([]));
  const [saving, setSaving] = useState(false);
  const [draft, setDraft] = useState(workbench.config || {});
  const [changes, setChanges] = useState({});
  const draftDirty = Object.keys(changes).length > 0;
  const [llmDiscoveryReset, setLlmDiscoveryReset] = useState(0);
  const savedConnectionSignature = useRef(getLlmConnectionSignature(workbench.config));

  const resetLlmDiscovery = () => setLlmDiscoveryReset((current) => current + 1);

  useEffect(() => {
    const incomingConfig = workbench.config || {};
    const nextSignature = getLlmConnectionSignature(incomingConfig);
    const connectionChanged = shouldResetLlmDiscoveryForConfigSync(savedConnectionSignature.current, nextSignature);
    savedConnectionSignature.current = nextSignature;
    if (!shouldSyncSettingsDraft(draftDirty)) return;
    setDraft(incomingConfig);
    if (connectionChanged) resetLlmDiscovery();
  }, [workbench.config, draftDirty]);

  const change = (key, value) => {
    setSaved(false);
    setChanges(current => {
      const next = { ...current, [key]: value };
      if (value === workbench.config?.[key]) delete next[key];
      return next;
    });
    setDraft((current) => ({ ...current, [key]: value }));
  };

  const save = async () => {
    if (saving) return;
    setSaving(true);
    setSaveError(null);
    setSaved(false);
    try {
      const result = await workbench.saveSettings(changes);
      setSaved(true);
      setChanges({});
      // A cleared stored key is easy to miss: keep the notice and the field marker until the next save.
      setSaveNotice(result?.notice || "");
      setClearedKeys(result?.clearedKeys || []);
      if (result?.clearedKeys?.length) setSection("llm");
    } catch (error) {
      const mapped = mapSettingsErrors(error);
      setSaveError(mapped);
      if (mapped.sections.length && !mapped.sections.includes(section)) setSection(mapped.sections[0]);
    } finally {
      setSaving(false);
    }
  };

  const feedback = useMemo(() => ({ errors: saveError?.fields || {}, clearedKeys, draft }), [saveError, clearedKeys, draft]);
  const flaggedSections = new Set([
    ...(saveError?.sections || []),
    ...(clearedKeys.some((key) => !String(draft[key] || "").trim()) ? ["llm"] : []),
  ]);

  const changeLlmSetting = (key, value) => {
    change(key, value);
    if ([
      "cfg_llm_provider",
      "cfg_llm_endpoint",
      "cfg_openai_base_url",
      "cfg_openai_key",
      "cfg_openai_cloud_key",
      "cfg_anthropic_key",
      "cfg_openai_auth_mode",
      "cfg_anthropic_auth_mode",
    ].includes(key)) {
      resetLlmDiscovery();
    }
  };

  const loadSaved = () => {
    setDraft(workbench.config || {});
    setChanges({});
    setSaved(false);
    setSaveError(null);
    resetLlmDiscovery();
  };

  return (
    <div className="screen settings-screen">
      <PageHeading
        title="Settings"
        description="Configure analysis, enrichment, reports, integrations, and stored data in one place."
        actions={(
          <>
            <button type="button" className="button secondary" onClick={loadSaved}>Load saved</button>
            <button type="button" className="button primary" onClick={save} disabled={saving} aria-busy={saving}>
              {saving ? "Saving…" : "Save changes"}
            </button>
          </>
        )}
      />
      {saved && <Notice onClose={() => setSaved(false)}>Settings saved. Sensitive provider values remain encrypted at rest.</Notice>}
      {saveNotice && (
        <Notice tone="warning" onClose={() => setSaveNotice("")}>
          <strong>Stored API key cleared.</strong> {saveNotice}
        </Notice>
      )}
      {saveError && (
        <div className="error-notice settings-save-error" role="alert">
          <WarningCircle size={19} aria-hidden="true" />
          <div>
            <span>{saveError.summary}</span>
            {saveError.items.length > 0 && (
              <ul>
                {saveError.items.map((item) => (
                  <li key={item.field}><strong>{item.label}:</strong> {item.message}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
      <SettingsFeedbackContext.Provider value={feedback}>
        <div className="settings-layout">
          <aside className="settings-nav" aria-label="Settings sections">
            {settingsNavigation.map(({ id, label, icon: Icon }) => (
              <button
                type="button"
                className={section === id ? "active" : ""}
                aria-current={section === id ? "true" : undefined}
                onClick={() => setSection(id)}
                key={id}
              >
                <Icon size={19} />
                {label}
                {flaggedSections.has(id)
                  ? <WarningCircle className="settings-nav-flag" size={16} weight="fill" aria-label="Needs attention" />
                  : <ArrowRight size={15} />}
              </button>
            ))}
          </aside>
          <div className="settings-content">
            {section === "llm" && (
              <LlmSettings
                config={draft}
                onChange={changeLlmSetting}
                discoverModels={workbench.discoverLlmModels}
                checkSubscription={workbench.checkLlmSubscription}
                discoveryReset={llmDiscoveryReset}
              />
            )}
            {section === "intel" && <IntelSettings config={draft} onChange={change} />}
            {section === "pipeline" && <PipelineSettings config={draft} onChange={change} />}
            {section === "tools" && <ToolSettings config={draft} onChange={change} system={workbench.system} />}
            {section === "map" && (
              <MapSettings
                config={draft}
                onChange={change}
                getGeoItems={workbench.getGeoItems}
                resolveGeoLocation={workbench.resolveGeoLocation}
              />
            )}
            {section === "api" && <ApiSettings />}
            {section === "agents" && (
              <Suspense fallback={<div className="panel" role="status">Loading agent access…</div>}>
                <AgentsSettings cases={workbench.cases} />
              </Suspense>
            )}
            {section === "data" && <DataSettings cases={workbench.cases} preserveSavedData={workbench.system?.preserve_saved_data} />}
            {section === "logs" && <LogsSettings jobs={workbench.jobs} />}
          </div>
        </div>
      </SettingsFeedbackContext.Provider>
    </div>
  );
}

export default SettingsScreen;
