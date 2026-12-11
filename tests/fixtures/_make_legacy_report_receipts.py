"""Regenerate legacy_report_receipts.json: report-only retry receipts as commit a0c9e31 wrote them.

That version copied the analysis's stage list and warnings into the retry's receipt and had no
``analysis_stages_run`` field. Run it against an extracted copy of that commit's ``app`` package,
with a throwaway home and data directory so no real settings are read:

    git archive a0c9e31 app | tar -x -C /tmp/a0c9e31
    HOME=/tmp/home PCAP_HUNTER_DATA_DIR=/tmp/data PCAP_HUNTER_CAPTURE_EXECUTION=in-process \\
        python tests/fixtures/_make_legacy_report_receipts.py /tmp/a0c9e31 tests/fixtures/legacy_report_receipts.json
"""

import json
import sys
import tempfile
from pathlib import Path

CASE_ID = "case-legacy-retry"
# The detector stages each analysis recorded; the report stage is decided per analysis below.
COVERAGE = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve", "yara_scan", "osint"]
# Analyses the retries ran on, with the report outcome their own run saved.
ANALYSES = {
    # A good report whose run also logged an earlier LLM failure.
    "analysis-reported": {"stages": [*COVERAGE, "llm"], "warnings": ["llm_failed"], "report": "# Good old report"},
    # A run that had no model configured: the same warning a missing-key retry writes.
    "analysis-unconfigured": {"stages": COVERAGE, "warnings": ["llm_not_configured"], "report": ""},
    # A run whose deadline passed before the scan: YARA and OSINT were skipped and no report was asked for.
    "analysis-deadline": {"stages": [*COVERAGE[:7], "yara_scan_skipped"], "warnings": ["job_deadline"], "report": ""},
}
# (job id, analysis id, LLM outcome of this retry)
RETRIES = [
    ("job-retry-missing-key", "analysis-reported", "missing_key"),
    ("job-retry-generated", "analysis-reported", "generated"),
    ("job-retry-failed", "analysis-unconfigured", "failed"),
    ("job-retry-deadline-missing-key", "analysis-deadline", "missing_key"),
]


def main(old_tree: Path, output: Path) -> None:
    sys.path.insert(0, str(old_tree))
    import app.llm.providers as provider_mod
    import app.services.job_worker as worker
    from app.contracts.llm import CitedReport
    from app.database.models import Analysis, Case, CaseStatus, Job, JobKind, JobStatus
    from app.database.repository import CaseRepository

    assert "analysis_stages_run" not in Path(worker.__file__).read_text(encoding="utf-8"), "not the a0c9e31 worker"
    settings = {
        "missing_key": ("anthropic", "", "", "test-model", "US English", 32_000, False, "api_key"),
        "generated": ("lmstudio", "http://localhost:1234/v1", "", "model", "en", 32000, False, "api_key"),
        "failed": ("lmstudio", "http://localhost:1234/v1", "", "model", "en", 32000, False, "api_key"),
    }

    def cited(summary, kwargs):
        return CitedReport(
            outcome="fallback",
            summary=summary,
            claims=[],
            snapshot_id=kwargs["snapshot_id"],
            prompted_evidence_count=len(kwargs["evidence_records"]),
        )

    def generated(_provider, **kwargs):
        return cited("# Regenerated report", kwargs)

    def failing(_provider, **kwargs):
        raise RuntimeError("provider unavailable")

    with tempfile.TemporaryDirectory() as scratch:
        pcap = Path(scratch) / "capture.pcap"
        pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        db = str(Path(scratch) / "cases.db")
        repo = CaseRepository(db_path=db)
        repo.create_case(Case(id=CASE_ID, title="legacy retry", status=CaseStatus.IN_PROGRESS))
        for analysis_id, saved in ANALYSES.items():
            repo.save_analysis(
                Analysis(
                    id=analysis_id,
                    case_id=CASE_ID,
                    pcap_path=str(pcap),
                    report=saved["report"],
                    session_artifacts={"pipeline_stages": saved["stages"], "pipeline_warnings": saved["warnings"]},
                )
            )
        receipts = {}
        for job_id, analysis_id, outcome in RETRIES:
            options = {
                "_job_type": "llm_report",
                "_analysis_id": analysis_id,
                "llm_enabled": True,
                "egress_policy": "full",
            }
            worker._load_llm_settings = lambda outcome=outcome: settings[outcome]
            provider_mod.synthesize_cited_report = failing if outcome == "failed" else generated
            repo.create_job(
                Job(
                    id=job_id,
                    case_id=CASE_ID,
                    pcap_path=str(pcap),
                    options_json=json.dumps(options),
                    kind=JobKind.LLM_REPORT,
                )
            )
            worker._worker_run(job_id, db, str(pcap), options)
            job = repo.get_job(job_id)
            assert job.status == JobStatus.DONE, job.error_detail
            conn = repo._get_conn()
            try:
                stored = conn.execute("SELECT result_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
            finally:
                conn.close()
            # The bytes the jobs table holds, exactly as that version stored them.
            receipts[job_id] = {"options": options, "stored_result": bytes(stored).decode("utf-8")}
    output.write_text(
        json.dumps({"case_id": CASE_ID, "analyses": ANALYSES, "jobs": receipts}, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
