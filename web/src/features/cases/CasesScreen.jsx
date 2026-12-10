// @ts-check
import { useState } from "react";
import { ArrowRight, Copy, FolderSimple, MagnifyingGlass, Plus, Target, WarningCircle } from "@phosphor-icons/react";
import { PageHeading } from "../../components/PageHeading.jsx";
import { Notice } from "../../components/Notice.jsx";
import { CaseDetail } from "./CaseDetail.jsx";
import { pluralNoun } from "../../lib/plural.js";

export function CasesScreen({ workbench, onNavigate }) {
  const [detailId, setDetailId] = useState("");
  const [search, setSearch] = useState("");
  const [created, setCreated] = useState(false);
  const [createError, setCreateError] = useState("");
  const [creating, setCreating] = useState(false);

  const cases = workbench.cases || [];
  const visible = cases.filter((item) => (
    `${item.id} ${item.title} ${item.description} ${(item.tags || []).join(" ")}`
      .toLowerCase()
      .includes(search.toLowerCase())
  ));

  if (detailId) {
    return (
      <CaseDetail
        item={cases.find((item) => item.id === detailId)}
        workbench={workbench}
        onBack={() => setDetailId("")}
      />
    );
  }

  const totalAnalyses = cases.reduce((sum, item) => sum + item.analysis_count, 0);
  const totalIocs = cases.reduce((sum, item) => sum + item.ioc_count, 0);
  const openCases = cases.filter((item) => item.status !== "closed").length;

  const create = async () => {
    setCreateError("");
    setCreating(true);
    try {
      const result = await workbench.createCase();
      setCreated(true);
      if (result?.id) setDetailId(result.id);
    } catch (error) {
      setCreated(false);
      setCreateError(error instanceof Error ? error.message : "The case could not be created.");
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="screen">
      <PageHeading
        title="Cases"
        description="Keep captures, analyses, IOCs, and analyst notes together across sessions."
        actions={(
          <>
            <button type="button" className="button secondary" onClick={() => onNavigate("analyze/upload")}>
              <Copy size={17} /> Analyze into a case
            </button>
            <button type="button" className="button primary" onClick={create} disabled={creating}>
              <Plus size={17} /> {creating ? "Creating…" : "New case"}
            </button>
          </>
        )}
      />
      {created && (
        <Notice onClose={() => setCreated(false)}>
          The new investigation case is saved and ready for notes or analyses.
        </Notice>
      )}
      {createError && (
        <div className="error-notice" role="alert">
          <WarningCircle size={19} />
          <span>{createError}</span>
        </div>
      )}
      <div className="metric-grid four">
        <article><strong>{cases.length}</strong><span>Total cases</span></article>
        <article><strong>{totalAnalyses}</strong><span>Analyses</span></article>
        <article><strong>{totalIocs}</strong><span>IOCs</span></article>
        <article><strong>{openCases}</strong><span>Open cases</span></article>
      </div>
      <div className="case-filter-bar">
        <div className="investigation-search">
          <MagnifyingGlass size={19} aria-hidden="true" />
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search title, description, or tag…"
            aria-label="Search cases by title, description, or tag"
          />
        </div>
        <button type="button" className="button secondary" onClick={() => setSearch("")}>
          <Target size={17} /> Clear search
        </button>
      </div>
      <div className="case-list">
        {visible.map((item) => (
          <button type="button" className="case-row" onClick={() => setDetailId(item.id)} key={item.id}>
            <span className="case-icon"><FolderSimple size={25} weight="duotone" /></span>
            <div>
              <small>{item.id}</small>
              <h2>{item.title}</h2>
              <p>{item.analysis_count} {pluralNoun(item.analysis_count, "capture")} · {item.ioc_count} {pluralNoun(item.ioc_count, "IOC")}</p>
            </div>
            <span className={`severity-tag ${item.severity}`}>{item.severity}</span>
            <span className="case-status">{item.status.replaceAll("_", " ")}</span>
            <span className="case-updated">{new Date(item.updated_at).toLocaleDateString()}</span>
            <ArrowRight size={19} />
          </button>
        ))}
        {!visible.length && (
          <div className="empty-state-note">
            <FolderSimple size={18} />
            <span>No cases match this search.</span>
          </div>
        )}
      </div>
    </div>
  );
}

export default CasesScreen;
