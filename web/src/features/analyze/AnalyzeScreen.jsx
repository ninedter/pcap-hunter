// @ts-check
import { useId, useRef, useState } from "react";
import { Check, CheckCircle, File, HardDrives, Play, Queue, ShieldCheck, UploadSimple, WarningCircle, X } from "@phosphor-icons/react";
import { PIPELINE_STAGES as pipelineStages } from "../../progress.js";
import { captureSubmissionError, formatFileSize, resolveCaptureLimits, validateCaptureFiles } from "../../uploads.js";
import { describeRunSetup } from "../../verdict.js";
import { isPrivacyMode, privateCaptureName } from "../../privacy.js";
import { normalizeEgressPolicy } from "../../workbench.js";
import { PageHeading } from "../../components/PageHeading.jsx";
import { SegmentedTabs, TabPanel } from "../../components/SegmentedTabs.jsx";
import { Toggle } from "../../components/Toggle.jsx";
import { EgressPolicyControl } from "../../components/EgressControls.jsx";
import { RunQueue } from "./RunQueue.jsx";

export function AnalyzeScreen({ onNavigate, workbench }) {
  const tabsId = useId();
  const inputRef = useRef(/** @type {HTMLInputElement | null} */ (null));
  const [view, setView] = useState(() => (new URLSearchParams(window.location.search).get("view") === "runs" ? "runs" : "upload"));
  const [includeLlm, setIncludeLlm] = useState(true);
  const [selectedEgressPolicy, setSelectedEgressPolicy] = useState(/** @type {string | null} */ (null));
  const egressPolicy = normalizeEgressPolicy(selectedEgressPolicy ?? workbench.config?.cfg_egress_policy);
  const [path, setPath] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [files, setFiles] = useState(/** @type {Array<{ file: File, name: string, size: string, state: string }>} */ ([]));
  const [paths, setPaths] = useState(/** @type {string[]} */ ([]));
  const [dragActive, setDragActive] = useState(false);
  const uploadLimits = resolveCaptureLimits(workbench.upload_limits);
  const privacyMode = isPrivacyMode(window.location.search);
  const displayName = name => privacyMode ? privateCaptureName(name) : name;
  const queueCount = files.length + paths.length;
  const runSetup = describeRunSetup(workbench.config, { includeLlm, totalStages: pipelineStages.length, egressPolicy });

  const changeView = (nextView) => {
    setView(nextView);
    const url = new URL(window.location.href);
    if (nextView === "runs") url.searchParams.set("view", "runs");
    else url.searchParams.delete("view");
    window.history.replaceState({ ...window.history.state, analyzeView: nextView }, "", `${url.pathname}${url.search}${url.hash}`);
  };

  const addFiles = (selected) => {
    const { accepted, message } = validateCaptureFiles(selected, files.map((row) => row.file), uploadLimits, displayName);
    setSubmitError(message);
    const rows = accepted.map((file) => ({ file, name: file.name, size: formatFileSize(file.size), state: "Ready" }));
    if (rows.length) setFiles((current) => [...current, ...rows].slice(0, uploadLimits.maxFiles));
  };

  // Without these handlers the browser navigates to a dropped file and the workbench is lost.
  const dropHandlers = {
    onDragEnter: (event) => { event.preventDefault(); setDragActive(true); },
    onDragOver: (event) => { event.preventDefault(); if (event.dataTransfer) event.dataTransfer.dropEffect = "copy"; },
    onDragLeave: (event) => { if (!event.currentTarget.contains(event.relatedTarget)) setDragActive(false); },
    onDrop: (event) => { event.preventDefault(); setDragActive(false); addFiles(event.dataTransfer?.files); },
  };

  const startRun = async () => {
    if (!queueCount) {
      setSubmitError("Add at least one capture first.");
      return;
    }
    if (files.length && paths.length) {
      setSubmitError("Run uploaded files and container paths as separate batches so their source lineage stays clear.");
      return;
    }
    setSubmitting(true);
    setSubmitError("");
    try {
      if (files.length) await workbench.submitCaptures(files.map((row) => row.file), includeLlm, egressPolicy);
      else await workbench.submitPaths(paths, includeLlm, egressPolicy);
      setFiles([]);
      setPaths([]);
      setPath("");
      changeView("runs");
    } catch (error) {
      setSubmitError(captureSubmissionError(error, privacyMode));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="screen">
      <PageHeading
        title="Analyze"
        description="Load one capture or a batch, choose what should run, and keep an eye on progress."
        actions={(
          <button type="button" className="button secondary" onClick={() => changeView(view === "upload" ? "runs" : "upload")}>
            <Queue size={18} /> {view === "upload" ? "Run queue" : "New analysis"}
          </button>
        )}
      />
      <SegmentedTabs
        items={[{ id: "upload", label: "Upload & configure", icon: UploadSimple }, { id: "runs", label: "Run queue", icon: Queue }]}
        active={view}
        onChange={changeView}
        label="Analyze workflow"
        idPrefix={tabsId}
      />

      <TabPanel idPrefix={tabsId} id={view}>
        {view === "upload" ? (
        <div className="analyze-layout">
          <section className="panel upload-panel" {...dropHandlers}>
            <div className="panel-title">
              <div>
                <span className="eyebrow">Step 1</span>
                <h2>Add PCAP files</h2>
                <p>Batch mode turns on automatically when more than one capture is added.</p>
              </div>
              <span className="count-pill">{queueCount} files</span>
            </div>
            <button type="button" className={`drop-zone ${dragActive ? "drag-active" : ""}`} onClick={() => inputRef.current?.click()}>
              <span className="upload-icon"><UploadSimple size={31} weight="duotone" /></span>
              <strong>{dragActive ? "Release to add these captures" : "Drop PCAP or PCAPNG files here"}</strong>
              <span>or choose multiple files from your computer</span>
              <small>Up to {uploadLimits.maxFiles} files · {formatFileSize(uploadLimits.maxFileBytes)} each · {formatFileSize(uploadLimits.maxTotalBytes)} total</small>
            </button>
            <input
              className="visually-hidden"
              ref={inputRef}
              type="file"
              multiple
              accept=".pcap,.pcapng"
              aria-label="Choose PCAP or PCAPNG files"
              onChange={(event) => { addFiles(event.target.files); event.target.value = ""; }}
            />
            <div className="path-input">
              <File size={19} aria-hidden="true" />
              <input
                value={path}
                onChange={(event) => setPath(event.target.value)}
                placeholder="Or enter an allowed container path, e.g. /data/capture.pcap"
                aria-label="Allowed container capture path"
              />
              <button
                type="button"
                className="button secondary"
                disabled={!path.trim()}
                onClick={() => {
                  const next = path.trim();
                  if (next && !paths.includes(next)) setPaths((current) => [...current, next].slice(0, 50));
                  setPath("");
                }}
              >
                Add path
              </button>
            </div>
            {submitError && <div className="error-notice" role="alert"><WarningCircle size={19} /><span>{submitError}</span></div>}
            <div className="file-queue">
              {files.map((file, index) => (
                <div className="file-row" key={`${file.name}-${index}`}>
                  <span className="file-kind"><File size={19} /></span>
                  <div><strong>{displayName(file.name)}</strong><small>{file.size}</small></div>
                  <span className="ready-state"><CheckCircle size={16} weight="fill" /> {file.state}</span>
                  <button type="button" aria-label={`Remove ${displayName(file.name)}`} onClick={() => setFiles(files.filter((_, rowIndex) => rowIndex !== index))}>
                    <X size={17} />
                  </button>
                </div>
              ))}
              {paths.map((capturePath) => (
                <div className="file-row" key={capturePath}>
                  <span className="file-kind"><HardDrives size={19} /></span>
                  <div><strong>{privacyMode ? displayName(capturePath) : capturePath.split("/").pop()}</strong>{!privacyMode && <small>{capturePath}</small>}</div>
                  <span className="ready-state"><CheckCircle size={16} weight="fill" /> Allowed path</span>
                  <button type="button" aria-label={`Remove ${displayName(capturePath)}`} onClick={() => setPaths(paths.filter((item) => item !== capturePath))}>
                    <X size={17} />
                  </button>
                </div>
              ))}
            </div>
          </section>

          <aside className="analysis-setup">
            <section className="panel">
              <div className="panel-title compact">
                <div><span className="eyebrow">Step 2</span><h2>Run setup</h2></div>
                <button type="button" className="text-button" onClick={() => onNavigate("settings")}>Edit settings</button>
              </div>
              <div className="setup-summary">
                {runSetup.rows.map(({ label, value }) => (
                  <div key={label}><span>{label}</span><strong>{value}</strong></div>
                ))}
              </div>
              <EgressPolicyControl value={egressPolicy} onChange={setSelectedEgressPolicy} name="run-egress-policy" legend="Network egress for this run" />
              <div className="stage-chips">
                {pipelineStages
                  .filter((stage) => (runSetup.osintAllowed || stage !== "OSINT enrichment") && (runSetup.llmAllowed || stage !== "LLM report"))
                  .map((stage) => <span key={stage}><Check size={12} weight="bold" /> {stage}</span>)}
              </div>
              <Toggle
                checked={includeLlm}
                onChange={setIncludeLlm}
                label={includeLlm && !runSetup.llmAllowed ? "Request AI report (will be skipped)" : "Generate AI threat report"}
                hint={runSetup.llmHint}
              />
              <div className="privacy-note">
                <ShieldCheck size={21} weight="duotone" />
                <span>
                  <strong>Durable background run</strong>
                  <small>Analysis survives a page reload and completed evidence is autosaved.</small>
                </span>
              </div>
              <button type="button" className="button primary full" disabled={submitting || !queueCount} onClick={startRun}>
                <Play size={18} weight="fill" /> {submitting ? "Submitting…" : `Analyze ${queueCount > 1 ? `${queueCount} captures` : "capture"}`}
              </button>
            </section>
          </aside>
        </div>
      ) : (
        <RunQueue jobs={workbench.jobs} onNavigate={onNavigate} onRefresh={workbench.refresh} />
      )}
      </TabPanel>
    </div>
  );
}

export default AnalyzeScreen;
