// @ts-check
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { WarningCircle } from "@phosphor-icons/react";
import { getSection } from "../../routes.js";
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

/** Settings sub-pages from the route table; their ids are the URL slugs. */
const SETTINGS_PAGES = getSection("settings")?.subPages || [];
const LLM_PAGE = "llm";

/**
 * Settings section screen. The router keeps one instance while only the
 * sub-page changes, so the draft, pending changes and save feedback survive a
 * sub-page switch; each sub-page's own content mounts on demand.
 *
 * @param {{
 *   workbench: any,
 *   subPage?: string | null,
 *   onNavigate?: (target: string, state?: object) => void,
 *   onFlagsChange?: (flags: Set<string>) => void,
 * }} props
 */
export function SettingsScreen({ workbench, subPage = null, onNavigate = undefined, onFlagsChange = undefined }) {
  const page = SETTINGS_PAGES.find(({ id }) => id === subPage) || SETTINGS_PAGES[0];
  const section = page?.id || LLM_PAGE;
  // A save settles after an await: read the sub-page and callbacks current at that moment,
  // and never navigate once the screen has gone (the analyst left Settings meanwhile).
  const latest = useRef({ section, onNavigate, onFlagsChange, mounted: false });
  useEffect(() => {
    latest.current.section = section;
    latest.current.onNavigate = onNavigate;
    latest.current.onFlagsChange = onFlagsChange;
  });
  useEffect(() => {
    const current = latest.current;
    current.mounted = true;
    return () => {
      current.mounted = false;
    };
  }, []);
  const openSubPage = (/** @type {string} */ id) => {
    const current = latest.current;
    if (current.mounted && current.section !== id) current.onNavigate?.(`settings/${id}`);
  };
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
      if (result?.clearedKeys?.length) openSubPage(LLM_PAGE);
    } catch (error) {
      const mapped = mapSettingsErrors(error);
      setSaveError(mapped);
      if (mapped.sections.length && !mapped.sections.includes(latest.current.section)) openSubPage(mapped.sections[0]);
    } finally {
      setSaving(false);
    }
  };

  const feedback = useMemo(() => ({ errors: saveError?.fields || {}, clearedKeys, draft }), [saveError, clearedKeys, draft]);
  // Sub-pages needing attention, shown on their menu rows while Settings is open.
  const flagKey = [...new Set([
    ...(saveError?.sections || []),
    ...(clearedKeys.some((key) => !String(draft[key] || "").trim()) ? [LLM_PAGE] : []),
  ])].sort().join(" ");
  const reportedFlags = useRef("");
  useEffect(() => {
    if (reportedFlags.current === flagKey) return;
    reportedFlags.current = flagKey;
    latest.current.onFlagsChange?.(new Set(flagKey ? flagKey.split(" ") : []));
  }, [flagKey]);
  useEffect(() => () => {
    reportedFlags.current = "";
    latest.current.onFlagsChange?.(new Set());
  }, []);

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
        section="Settings"
        title={page?.label || "Settings"}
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
        {section === "llm" && (
          <LlmSettings
            config={draft}
            onChange={changeLlmSetting}
            discoverModels={workbench.discoverLlmModels}
            checkSubscription={workbench.checkLlmSubscription}
            discoveryReset={llmDiscoveryReset}
          />
        )}
        {section === "threat-intelligence" && <IntelSettings config={draft} onChange={change} />}
        {section === "analysis-pipeline" && <PipelineSettings config={draft} onChange={change} />}
        {section === "tools-yara" && <ToolSettings config={draft} onChange={change} system={workbench.system} />}
        {section === "map-location" && (
          <MapSettings
            config={draft}
            onChange={change}
            getGeoItems={workbench.getGeoItems}
            resolveGeoLocation={workbench.resolveGeoLocation}
          />
        )}
        {section === "api-access" && <ApiSettings />}
        {section === "agent-access" && (
          <Suspense fallback={<div className="panel" role="status">Loading agent access…</div>}>
            <AgentsSettings cases={workbench.cases} />
          </Suspense>
        )}
        {section === "data-retention" && <DataSettings cases={workbench.cases} preserveSavedData={workbench.system?.preserve_saved_data} />}
        {section === "runtime-logs" && <LogsSettings jobs={workbench.jobs} />}
      </SettingsFeedbackContext.Provider>
    </div>
  );
}

export default SettingsScreen;
