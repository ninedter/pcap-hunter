// @ts-check
import { ArrowRight, Check, File, Minus, WarningCircle } from "@phosphor-icons/react";
import { describeJobStages, jobOutcomeMessage, normalizeJobProgress, summarizeRunQueue } from "../../progress.js";
import { Notice } from "../../components/Notice.jsx";

export function RunQueue({ jobs, onNavigate, onRefresh }) {
  const latestCaseId = jobs[0]?.case_id;
  const visibleJobs = jobs.filter((job) => job.case_id === latestCaseId).slice(0, 50);
  const progressRows = visibleJobs.map((job) => ({ job, ...normalizeJobProgress(job) }));
  const queue = summarizeRunQueue(visibleJobs);
  const done = queue.state === "complete";
  const hasResults = queue.counts.done > 0 && queue.counts.active === 0;
  const stateClass = { complete: "complete", failed: "failed", partial: "failed", cancelled: "cancelled" }[queue.state] || "running";
  const progress = progressRows.length ? Math.floor(progressRows.reduce((sum, row) => sum + row.overallProgress, 0) / progressRows.length) : 0;

  return (
    <div className="run-layout">
      {done && <Notice>Analysis completed and was autosaved to its case.</Notice>}
      <section className="panel run-overview">
        <div className="run-head">
          <div>
            <span className={`run-state ${stateClass}`}>{queue.label}</span>
            <h2>{visibleJobs.length || "No"}-capture threat hunting run</h2>
            <p>{visibleJobs.length ? `Latest case ${visibleJobs[0].case_id}` : "Submit captures from Upload & configure"}</p>
          </div>
          <strong>{progress}%</strong>
        </div>
        <div className="progress-track"><span style={{ width: `${progress}%` }} /></div>
        <p className="run-caption">{queue.caption}</p>
        <div className="run-actions">
          {hasResults && (
            <button type="button" className="button primary" onClick={() => onNavigate("findings")}>
              Review findings <ArrowRight size={17} />
            </button>
          )}
          {!done && (
            <button type="button" className="button secondary" onClick={onRefresh}>
              Refresh status
            </button>
          )}
        </div>
      </section>
      <div className="run-files">
        {progressRows.map(({ job: file, displayStage, overallProgress, stageProgress }, index) => {
          const outcome = jobOutcomeMessage(file);
          return (
            <section className={`panel run-file ${outcome ? file.status : ""}`} key={file.id}>
              <div className="run-file-head">
                <div>
                  <File size={20} />
                  <span>
                    <strong>{index + 1}/{visibleJobs.length} — {file.name}</strong>
                    <small>{displayStage}</small>
                  </span>
                </div>
                <b>{overallProgress}%</b>
              </div>
              <div className="progress-track small"><span style={{ width: `${overallProgress}%` }} /></div>
              {outcome && (
                <div className={`run-file-outcome ${file.status}`}>
                  <WarningCircle size={17} aria-hidden="true" />
                  <span>
                    <strong>{file.status === "failed" ? "Analysis failed" : "Analysis cancelled"}</strong>
                    {outcome}
                  </span>
                </div>
              )}
              {file.status === "running" && (
                <div className="active-stage-progress">
                  <div>
                    <span>
                      <strong>{displayStage || "Preparing analysis"}</strong>
                      <small>{file.stage_message || "Processing this stage"}</small>
                    </span>
                    <b>{stageProgress}%</b>
                  </div>
                  <div className="stage-progress-track"><span style={{ width: `${stageProgress}%` }} /></div>
                </div>
              )}
              {/* A finished job ticks only the stages its run recorded: a skipped stage is never shown as done. */}
              <div className="mini-stage-list" role="list" aria-label={`Pipeline stages for ${file.name}`}>
                {describeJobStages(file).map((stage, stageIndex) => (
                  <span className={stage.state} key={stage.key} role="listitem" aria-label={stage.name}>
                    <i aria-hidden="true">
                      {stage.state === "done" ? <Check size={12} /> : stage.state === "skipped" ? <Minus size={12} weight="bold" /> : stageIndex + 1}
                    </i>
                    <em>
                      {stage.label}
                      {stage.state === "skipped" && <small>Skipped{stage.reason ? ` · ${stage.reason}` : ""}</small>}
                      {stage.state === "done" && stage.reason && <small>{stage.reason}</small>}
                    </em>
                  </span>
                ))}
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
}
