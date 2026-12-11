"""State table for the Run queue checklist, shared with ``web/tests-unit/run-queue-states.test.jsx``.

Each state in ``tests/fixtures/run_queue_states.json`` holds the ``/api/ui/jobs`` row of one job at one
moment (``job``) and the checklist the Run queue must render for it (``checklist``). This module produces
every row with the real worker, job store and jobs endpoint, reads it under three reader time zones, and
compares it with the fixture. The web test renders the same rows with the real Run queue component and
compares the checklist. So a backend change that alters a row, or a UI change that alters a checklist,
fails one of the two.

The worker's exact moments are covered: a stage whose completion was just published with nothing saved
yet, inside a provider call, after the save, inside the AI report, failed, completed, a reclaimed attempt,
and rows written before attempts recorded their own stage outcomes.

Set ``UPDATE_RUN_QUEUE_STATES=1`` to rewrite the ``job`` rows after an intended backend change; the
``checklist`` lists are written by hand.
"""

from __future__ import annotations

import gzip
import json
import os
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_repo
from app.contracts.ui import UiJobsResponse
from app.database.models import Analysis, Case, Job, JobKind, JobStatus
from app.database.repository import CaseRepository
from app.pipeline import runner as runner_mod
from app.pipeline.runner import PipelineResult
from app.services import job_worker as worker
from app.services import jobs as jobs_service
from app.utils.config_manager import ConfigManager
from app.web import app as web_app
from app.web import state as web_state

FIXTURES = Path(__file__).parent / "fixtures"
STATES = FIXTURES / "run_queue_states.json"
ZONES = ("UTC", "America/New_York", "Asia/Taipei")
_DETECTOR_STAGES = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve"]
# The pipeline's own phase titles, in the order the runner starts them.
_PIPELINE_PHASES = [
    "Packet counting (tshark)",
    "Parsing Packets",
    "Zeek processing",
    "DNS Analysis",
    "TLS Certificate Analysis",
    "Beaconing ranking",
    "HTTP carving (tshark)",
]
_TIMES = {
    "submitted_at": "2026-12-10T09:00:00+00:00",
    "started_at": "2026-12-10T09:00:01",
    "finished_at": "2026-12-10T09:05:00",
}


class _WorkerCrash(BaseException):
    """Ends a worker attempt the way a killed process does: nothing closes the job."""


@pytest.fixture
def set_zone():
    """Switch this process's local time zone; the original is restored afterwards."""
    original = os.environ.get("TZ")

    def apply(name: str) -> None:
        os.environ["TZ"] = name
        time.tzset()

    yield apply
    if original is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = original
    time.tzset()


def _clear_outcome_cache() -> None:
    with web_state._JOB_STAGE_CACHE_LOCK:
        web_state._JOB_STAGE_CACHE.clear()


def _fake_pipeline(pcap_path, case_id, options, progress, heartbeat=None):
    """The seven pipeline stages, published through the worker's real progress callback."""
    for title in _PIPELINE_PHASES:
        progress.start_phase(title).done()
    return PipelineResult(
        case_id=case_id,
        packet_count=1,
        stages_run=list(_DETECTOR_STAGES),
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
    )


class _Table:
    """Runs jobs through the real worker and records the jobs endpoint's row at named moments."""

    def __init__(self, monkeypatch, tmp_path, set_zone, writer_zone):
        self.monkeypatch = monkeypatch
        self.set_zone = set_zone
        self.writer_zone = writer_zone
        self.states: dict[str, dict] = {}
        self.mismatches: list[str] = []
        set_zone(writer_zone)
        self.repo = CaseRepository(str(tmp_path / "cases.db"))
        manager = ConfigManager(tmp_path / "settings.json")
        for target in (
            "app.web.state.get_config_manager",
            "app.utils.config_manager.get_config_manager",
            "app.agents.provenance.get_config_manager",
        ):
            monkeypatch.setattr(target, lambda: manager)
        monkeypatch.setattr(web_app, "get_repo", lambda: self.repo)
        monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
        # No lookups, no provider or model calls, no rDNS cache file: every state stays off the network.
        monkeypatch.setattr(
            worker, "_bounded_rdns", lambda ips: ({}, {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0})
        )
        monkeypatch.setattr(
            worker,
            "_load_llm_settings",
            lambda: ("anthropic", "", "", "test-model", "US English", 32_000, False, "api_key"),
        )
        monkeypatch.setattr(runner_mod, "run_pipeline", _fake_pipeline)
        app = web_app.create_app()
        app.dependency_overrides[get_repo] = lambda: self.repo
        self.client = TestClient(app, base_url="http://localhost")
        self.pcap = tmp_path / "capture.pcap"
        self.pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        self.repo.create_case(Case(id="case-ui", title="capture.pcap"))

    def read(self, job_id: str) -> dict[str, dict]:
        """The job's row as a reader in each time zone gets it, from the same database rows."""
        rows = {}
        try:
            for zone in ZONES:
                self.set_zone(zone)
                _clear_outcome_cache()
                response = self.client.get("/api/ui/jobs")
                assert response.status_code == 200
                UiJobsResponse.model_validate(response.json())
                rows[zone] = next(row for row in response.json()["jobs"] if row["id"] == job_id)
                # The one field that follows the server's zone: the stored naive submission time, read in
                # that zone and sent in UTC with its offset (``ui_time``), so a browser shows its own local time.
                with closing(self.repo._get_conn()) as conn, conn:
                    stored = conn.execute("SELECT submitted_at FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
                assert rows[zone]["submitted_at"] == web_state.ui_time(stored)
                assert datetime.fromisoformat(rows[zone]["submitted_at"]).utcoffset() is not None
        finally:
            self.set_zone(self.writer_zone)
        return rows

    def record(self, state: str, job_id: str) -> dict:
        rows = self.read(job_id)
        row = rows[ZONES[0]]
        # Everything else must read the same wherever the reader is (``read`` checks ``submitted_at``).
        rows = {zone: reading | {"submitted_at": row["submitted_at"]} for zone, reading in rows.items()}
        # Kept for the end of the test: the worker catches an exception raised inside one of its stages.
        self.mismatches += [
            f"{state}: read under {zone} gave stages={rows[zone]['stages']} skip_reasons={rows[zone]['skip_reasons']}, "
            f"under {ZONES[0]} stages={row['stages']} skip_reasons={row['skip_reasons']}"
            for zone in ZONES[1:]
            if rows[zone] != row
        ]
        times = {key: value if row[key] is not None else None for key, value in _TIMES.items()}
        self.states[state] = row | times | {"id": state.replace("/", "-"), "name": state.replace("/", "-") + ".pcap"}
        return row

    def create(self, job_id: str, options: dict) -> None:
        self.repo.create_job(
            Job(id=job_id, case_id="case-ui", pcap_path=str(self.pcap), options_json=json.dumps(options))
        )

    def run(self, job_id: str, options: dict, *, lease=None, keys=None, at=None, stop=None) -> None:
        """One worker attempt.

        Args:
            at: State names to record at ``yara-published`` (the YARA stage is complete and nothing else
                has started), ``provider-call`` (inside the OSINT provider call), ``saved`` (the analysis
                is saved and the AI report stage has not started) and ``report`` (inside the AI report stage).
            stop: Raised from the AI report stage, after the analysis is saved.
        """
        at = at or {}

        def note(moment):
            if moment in at:
                self.record(at[moment], job_id)

        run_osint, persist, run_llm = worker._run_osint_stage, worker._persist_analysis, worker._run_llm_stage

        def osint_stage(*args, **kwargs):
            note("yara-published")
            return run_osint(*args, **kwargs)

        def provider_call(artifacts, provider_keys, **kwargs):
            note("provider-call")
            return {"ips": {}, "domains": {}, "ja3": {}}

        def persist_analysis(*args, **kwargs):
            persist(*args, **kwargs)
            note("saved")

        def llm_stage(result, opts, stage_job_id, repo, *args, **kwargs):
            if stop is None:
                return run_llm(result, opts, stage_job_id, repo, *args, **kwargs)
            if opts.get("llm_enabled"):
                worker._update_manual_stage(
                    repo, stage_job_id, "LLM report", message="Generating the saved threat narrative"
                )
            note("report")
            raise stop

        with (
            self.monkeypatch.context() as patched,
            patch("app.security.capture_guard.docker_socket_present", return_value=False),
        ):
            patched.setattr(worker, "_load_osint_keys", lambda: dict(keys or {}))
            patched.setattr(worker, "osint_enrich", provider_call)
            patched.setattr(worker, "_run_osint_stage", osint_stage)
            patched.setattr(worker, "_persist_analysis", persist_analysis)
            patched.setattr(worker, "_run_llm_stage", llm_stage)
            worker._worker_run(
                job_id, str(self.repo._db_path), str(self.pcap), options, lease=lease, capture_mode="in-process"
            )


def _settings_skip(table: _Table) -> None:
    """YARA off, the Offline policy blocks OSINT, and no AI report: all three are skipped by the run settings."""
    options = {"egress_policy": "offline", "osint_enabled": False, "do_yara": False, "llm_enabled": False}
    table.create("job-settings", options)
    table.run(
        "job-settings",
        options,
        at={"yara-published": "settings-skip/running-yara-published", "saved": "settings-skip/running-saved"},
    )
    done = table.record("settings-skip/completed", "job-settings")
    assert done["status"] == "done"
    table.create("job-settings-failed", options)
    table.run("job-settings-failed", options, stop=RuntimeError("The worker stopped"))
    assert table.record("settings-skip/failed", "job-settings-failed")["status"] == "failed"


def _runtime_skip(table: _Table) -> None:
    """YARA and the AI report are on, but nothing is carved, so the scan has nothing to do; OSINT is Offline."""
    options = {"egress_policy": "offline", "osint_enabled": False, "do_yara": True, "llm_enabled": True}
    table.create("job-runtime", options)
    table.run(
        "job-runtime",
        options,
        at={"yara-published": "runtime-skip/running-before-save", "saved": "runtime-skip/running-saved"},
    )
    assert table.record("runtime-skip/completed", "job-runtime")["status"] == "done"
    # The same scan with a provider configured: polled from inside the provider call, before anything is saved.
    with_provider = options | {"egress_policy": "intel-only", "osint_enabled": True}
    table.create("job-runtime-provider", with_provider)
    table.run(
        "job-runtime-provider",
        with_provider,
        keys={"VT": "synthetic-key"},
        at={"provider-call": "runtime-skip/running-provider-call"},
        stop=RuntimeError("The AI report stage stopped"),
    )
    table.create("job-runtime-failed", options)
    table.run(
        "job-runtime-failed",
        options,
        at={"report": "runtime-skip/running-report"},
        stop=RuntimeError("The AI report stage stopped"),
    )
    assert table.record("runtime-skip/failed", "job-runtime-failed")["status"] == "failed"


def _deadline(table: _Table) -> None:
    """The job's time ran out before the scan: the scan, the enrichment and the AI report are all skipped for it."""
    options = {"egress_policy": "intel-only", "osint_enabled": True, "do_yara": True, "llm_enabled": True}
    table.create("job-deadline", options)
    with table.monkeypatch.context() as patched:
        patched.setattr(worker.C, "JOB_DEADLINE_SECONDS", 0)
        table.run("job-deadline", options, keys={"VT": "synthetic-key"}, at={"saved": "deadline/running-saved"})
    assert table.record("deadline/completed", "job-deadline")["status"] == "done"


def _reclaimed(table: _Table) -> None:
    """A first attempt saves "OSINT not configured" and dies; a second attempt, with a provider, replaces it."""
    options = {"egress_policy": "intel-only", "osint_enabled": True, "do_yara": False, "llm_enabled": False}
    table.create("job-reclaimed", options)
    first = jobs_service.claim_job(table.repo, "job-reclaimed", expected_owner=None)
    assert first is not None
    with pytest.raises(_WorkerCrash):
        table.run(
            "job-reclaimed", options, lease=first, at={"saved": "reclaimed/first-attempt-saved"}, stop=_WorkerCrash()
        )
    assert table.states["reclaimed/first-attempt-saved"]["skip_reasons"]["osint"] == "not_configured"
    with closing(table.repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at=? WHERE id=?",
            ((datetime.now() - timedelta(hours=1)).isoformat(), "job-reclaimed"),
        )
    second = jobs_service.claim_job(table.repo, "job-reclaimed", expected_owner=first.token)
    assert second is not None and second.token != first.token
    table.run(
        "job-reclaimed",
        options,
        lease=second,
        keys={"VT": "synthetic-key"},
        at={"provider-call": "reclaimed/second-attempt-provider-call", "saved": "reclaimed/second-attempt-saved"},
    )
    assert table.record("reclaimed/completed", "job-reclaimed")["status"] == "done"


def _stored_before_upgrade(table: _Table, job_ids) -> None:
    """Leave the rows as a version without the attempt's stage outcome record wrote them."""
    with closing(table.repo._get_conn()) as conn, conn:
        for job_id in job_ids:
            conn.execute("UPDATE jobs SET stage_outcomes=NULL WHERE id=?", (job_id,))


def _legacy_retries(table: _Table) -> None:
    """Report-only retries whose receipts predate ``analysis_stages_run``: see _make_legacy_report_receipts.py."""
    fixture = json.loads((FIXTURES / "legacy_report_receipts.json").read_text())
    case_id = fixture["case_id"]
    table.repo.create_case(Case(id=case_id, title="capture.pcap"))
    for analysis_id, saved in fixture["analyses"].items():
        table.repo.save_analysis(
            Analysis(
                id=analysis_id,
                case_id=case_id,
                pcap_path="/data/capture.pcap",
                report=saved["report"],
                session_artifacts={"pipeline_stages": saved["stages"], "pipeline_warnings": saved["warnings"]},
            )
        )
    stored = {job_id: job["stored_result"].encode("utf-8") for job_id, job in fixture["jobs"].items()}
    stored["job-retry-generated-gzip"] = gzip.compress(stored["job-retry-generated"])
    for job_id in stored:
        options = fixture["jobs"][job_id.removesuffix("-gzip")]["options"]
        table.repo.create_job(
            Job(
                id=job_id,
                case_id=case_id,
                pcap_path="/data/capture.pcap",
                options_json=json.dumps(options),
                kind=JobKind.LLM_REPORT,
            )
        )
        table.repo.update_job_status(job_id, JobStatus.RUNNING)
        assert table.repo.complete_job(job_id, b"{}")
    with closing(table.repo._get_conn()) as conn, conn:
        for job_id, raw in stored.items():
            conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (raw, job_id))
    _stored_before_upgrade(table, stored)
    # The round-4 review's case: the deadline analysis is saved again, moments after its retry, with
    # llm_not_configured. Which save the retry copied is then unclear.
    saved = fixture["analyses"]["analysis-deadline"]
    table.repo.save_analysis(
        Analysis(
            id="analysis-deadline",
            case_id=case_id,
            pcap_path="/data/capture.pcap",
            report=saved["report"],
            session_artifacts={
                "pipeline_stages": saved["stages"],
                "pipeline_warnings": [*saved["warnings"], "llm_not_configured"],
            },
        )
    )
    for job_id in stored:
        table.record("legacy-retry/" + job_id.removeprefix("job-retry-"), job_id)


def _failed_before_upgrade(table: _Table) -> None:
    """Jobs that failed before attempts recorded their own stage outcomes.

    The first ran once, saved one analysis that records the skipped scan, then failed in the AI report stage
    (the round-4 review's case). The second failed without saving anything: only the counter is left.
    """
    options = {"egress_policy": "offline", "osint_enabled": False, "do_yara": True, "llm_enabled": True}
    table.create("job-old-failed", options)
    table.run("job-old-failed", options, stop=RuntimeError("The AI report stage stopped"))
    _stored_before_upgrade(table, ["job-old-failed"])
    with closing(table.repo._get_conn()) as conn, conn:
        assert conn.execute("SELECT count(*) FROM evidence_snapshots WHERE case_id='case-ui'").fetchone()[0] >= 1
    row = table.record("before-upgrade/failed", "job-old-failed")
    assert row["status"] == "failed"
    # The saved analysis is the only record: the scan it records as skipped is never read as run.
    assert "yara_scan_skipped" in row["stages"] and "yara_scan" not in row["stages"]
    assert row["skip_reasons"]["yara_scan"] == "nothing_to_scan"

    table.repo.create_case(Case(id="case-unsaved", title="unsaved.pcap"))
    table.repo.create_job(
        Job(id="job-old-unsaved", case_id="case-unsaved", pcap_path=str(table.pcap), options_json=json.dumps(options))
    )
    assert table.repo.update_job_status("job-old-unsaved", JobStatus.RUNNING)
    table.repo.update_job_progress("job-old-unsaved", "HTTP carving (tshark)", 7, 10, 100, "Carved 0 files")
    assert table.repo.fail_job_if_active("job-old-unsaved", "pipeline_error", "The worker stopped")
    _stored_before_upgrade(table, ["job-old-unsaved"])
    row = table.record("before-upgrade/failed-unsaved", "job-old-unsaved")
    assert (row["status"], row["stages"]) == ("failed", None)


@pytest.mark.parametrize("writer_zone", ZONES)
def test_every_run_queue_state_reads_the_same_in_any_time_zone_and_matches_the_shared_table(
    monkeypatch, tmp_path, set_zone, writer_zone
):
    table = _Table(monkeypatch, tmp_path, set_zone, writer_zone)
    _settings_skip(table)
    _runtime_skip(table)
    _deadline(table)
    _reclaimed(table)
    _legacy_retries(table)
    _failed_before_upgrade(table)

    # The same rows must read the same wherever the reader is.
    assert table.mismatches == []
    expected = json.loads(STATES.read_text()) if STATES.exists() else {}
    if os.environ.get("UPDATE_RUN_QUEUE_STATES"):
        merged = {
            state: {"checklist": []} | expected.get(state, {}) | {"job": job} for state, job in table.states.items()
        }
        STATES.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
        expected = merged
    assert sorted(table.states) == sorted(expected)
    for state, job in table.states.items():
        assert job == expected[state]["job"], state
        assert len(expected[state]["checklist"]) == 10, state

    # The reviews' cases, by what the row must say.
    rows = table.states
    recorded = [*_DETECTOR_STAGES, "yara_scan_skipped", "osint_skipped"]
    # The worker published the scan's completion and nothing is saved yet: the same write recorded its skip.
    before_save = rows["runtime-skip/running-before-save"]
    assert (before_save["status"], before_save["stage"], before_save["stage_progress"]) == (
        "running",
        "YARA Scanning",
        100,
    )
    assert before_save["stage_message"] == "Skipped — no carved files"
    assert before_save["stages"] == recorded
    assert before_save["skip_reasons"] == {"yara_scan": "nothing_to_scan", "osint": "offline"}
    for state in ("runtime-skip/running-saved", "runtime-skip/running-report", "runtime-skip/failed"):
        assert (rows[state]["stages"], rows[state]["skip_reasons"]) == (recorded, before_save["skip_reasons"]), state
    # Inside the provider call that follows the scan, the scan's skip is still recorded and nothing says
    # how the enrichment went.
    provider = rows["runtime-skip/running-provider-call"]
    assert (provider["status"], provider["stage"]) == ("running", "OSINT enrichment")
    assert provider["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped"]
    assert provider["skip_reasons"] == {"yara_scan": "nothing_to_scan"}
    # A skip the worker recorded for the deadline keeps that reason while running and once the job is done.
    assert rows["deadline/running-saved"]["skip_reasons"] == {"yara_scan": "deadline", "osint": "deadline"}
    assert rows["deadline/completed"]["skip_reasons"] == {
        "yara_scan": "deadline",
        "osint": "deadline",
        "llm": "deadline",
    }
    for state in ("deadline/running-saved", "deadline/completed"):
        assert "yara_scan_skipped" in rows[state]["stages"], state
    # Inside the second attempt's provider call, nothing of the expired attempt carries over.
    assert rows["reclaimed/first-attempt-saved"]["skip_reasons"]["osint"] == "not_configured"
    inside = rows["reclaimed/second-attempt-provider-call"]
    assert (inside["status"], inside["stage"]) == ("running", "OSINT enrichment")
    assert inside["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped"]
    assert inside["skip_reasons"] == {"yara_scan": "disabled", "llm": "disabled"}
    assert rows["reclaimed/second-attempt-saved"]["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped", "osint"]
    assert rows["legacy-retry/generated"]["skip_reasons"] == rows["legacy-retry/generated-gzip"]["skip_reasons"] == {}
    assert rows["legacy-retry/missing-key"]["skip_reasons"] == {"llm": "not_configured"}
    assert rows["legacy-retry/failed"]["skip_reasons"] == {"llm": "failed"}
    # The old retry whose copied save is unclear: its recorded deadline is never turned into "nothing to scan",
    # and the AI report has no reason.
    unclear = rows["legacy-retry/deadline-missing-key"]
    assert "yara_scan_skipped" in unclear["stages"]
    assert "yara_scan" not in unclear["skip_reasons"] and "llm" not in unclear["skip_reasons"]


def _outcomes(repo, job_id):
    with closing(repo._get_conn()) as conn, conn:
        value = conn.execute("SELECT stage_outcomes FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
    return None if value is None else json.loads(value)


def test_every_way_a_job_starts_gives_its_attempt_an_empty_stage_outcome_record(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    # A lease claim, the legacy pool's start and a status update.
    starts = {
        "leased": lambda job_id: jobs_service.claim_job(repo, job_id, expected_owner=None),
        "pooled": lambda job_id: repo.start_job_if_queued(job_id),
        "status": lambda job_id: repo.update_job_status(job_id, JobStatus.RUNNING),
    }
    for job_id, start in starts.items():
        repo.create_job(Job(id=job_id, case_id="case-ui", pcap_path="/data/capture.pcap"))
        assert _outcomes(repo, job_id) is None  # A queued job has no attempt yet.
        assert start(job_id)
        assert _outcomes(repo, job_id) == {}
        assert repo.get_job(job_id).status == JobStatus.RUNNING
    # A repeated status update keeps what the running attempt recorded.
    repo.complete_job_stage("status", "YARA Scanning", "Skipped by run settings", outcomes={"yara_scan": "disabled"})
    assert repo.update_job_status("status", JobStatus.RUNNING)
    assert _outcomes(repo, "status") == {"yara_scan": "disabled"}


def test_a_reclaim_empties_the_record_and_the_expired_attempt_can_no_longer_write_to_it(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    repo.create_job(Job(id="job-leased", case_id="case-ui", pcap_path="/data/capture.pcap"))
    first = jobs_service.claim_job(repo, "job-leased", expected_owner=None)
    expired = CaseRepository(str(repo._db_path), job_lease=first)
    expired.complete_job_stage("job-leased", "OSINT enrichment", None, outcomes={"osint": "not_configured"})
    expired.record_job_stage_outcomes("job-leased", {"carve": "done"})
    assert _outcomes(repo, "job-leased") == {"osint": "not_configured", "carve": "done"}
    assert repo.job_stage_outcomes(["job-leased"]) == {"job-leased": {"osint": "not_configured", "carve": "done"}}

    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at=? WHERE id=?",
            ((datetime.now() - timedelta(hours=1)).isoformat(), "job-leased"),
        )
    second = jobs_service.claim_job(repo, "job-leased", expected_owner=first.token)
    assert second is not None
    assert _outcomes(repo, "job-leased") == {}
    # The expired attempt's late writes are fenced by its lease, like its progress.
    expired.complete_job_stage("job-leased", "YARA Scanning", None, outcomes={"yara_scan": "nothing_to_scan"})
    expired.record_job_stage_outcomes("job-leased", {"osint": "failed"})
    assert _outcomes(repo, "job-leased") == {}
    current = CaseRepository(str(repo._db_path), job_lease=second)
    current.complete_job_stage("job-leased", "OSINT enrichment", None, outcomes={"osint": "done"})
    assert _outcomes(repo, "job-leased") == {"osint": "done"}
    # Only the fixed outcome codes are stored.
    with pytest.raises(ValueError):
        current.record_job_stage_outcomes("job-leased", {"osint": "/data/private/path"})
    assert _outcomes(repo, "job-leased") == {"osint": "done"}


def test_the_stored_skip_reason_codes_are_the_ones_the_jobs_contract_can_send():
    from typing import get_args

    from app.contracts.ui import UiStageSkipReason
    from app.database.job_store import STAGE_SKIP_REASONS

    assert set(get_args(UiStageSkipReason)) == STAGE_SKIP_REASONS


def test_pipeline_stage_outcomes_come_from_the_returned_result_and_the_run_options():
    result = PipelineResult(
        case_id="case-ui",
        stages_run=["pcap_count", "pyshark_pass", "carve"],
        warnings=[runner_mod.WARNING_BEACON_FAILED, "job_deadline"],
    )
    # Zeek is off, which also turns DNS and TLS analysis off; ranking failed; the rest ran.
    assert worker._pipeline_stage_outcomes(result, {"do_zeek": False}) == {
        "pcap_count": "done",
        "pyshark_pass": "done",
        "zeek": "disabled",
        "dns_analysis": "disabled",
        "tls_certs": "disabled",
        "beacon": "failed",
        "carve": "done",
    }
    # Carving that never started for the deadline, and stages that did not run for a cause the pipeline does not name.
    stopped = PipelineResult(case_id="case-ui", stages_run=["pcap_count"], warnings=["job_deadline"])
    assert worker._pipeline_stage_outcomes(stopped, {}) == {
        "pcap_count": "done",
        "pyshark_pass": "skipped",
        "zeek": "skipped",
        "dns_analysis": "skipped",
        "tls_certs": "skipped",
        "beacon": "skipped",
        "carve": "deadline",
    }


def test_the_isolated_capture_jobs_scan_outcome_is_read_from_its_result():
    def outcome(stages, *, warnings=(), carved=(), **opts):
        result = PipelineResult(case_id="case-ui", stages_run=list(stages), warnings=list(warnings))
        result.carved_items = list(carved)
        return worker._container_yara_outcome(result, opts)

    carved = [{"path": "/carved/a.bin"}]
    assert outcome(["carve", "yara_scan"], carved=carved) == "done"
    assert outcome(["carve"], warnings=[worker.WARNING_YARA_FAILED], carved=carved) == "failed"
    assert outcome(["carve", "yara_scan_skipped"], carved=carved, do_yara=False) == "disabled"
    assert outcome(["carve", "yara_scan_skipped"]) == "nothing_to_scan"
    # The scan is on and there are files: the isolated job skips it only for an expired deadline.
    assert outcome(["carve", "yara_scan_skipped"], carved=carved) == "deadline"
    assert outcome(["carve"], carved=carved) == "skipped"
