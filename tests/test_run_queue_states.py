"""State table for the Run queue checklist, shared with ``web/tests-unit/run-queue-states.test.jsx``.

Each state in ``tests/fixtures/run_queue_states.json`` holds the ``/api/ui/jobs`` row of one job at one
moment (``job``) and the checklist the Run queue must render for it (``checklist``). This module produces
every row with the real worker, job store and jobs endpoint, reads it under three reader time zones, and
compares it with the fixture. The web test renders the same rows with the real Run queue component and
compares the checklist. So a backend change that alters a row, or a UI change that alters a checklist,
fails one of the two.

Set ``UPDATE_RUN_QUEUE_STATES=1`` to rewrite the ``job`` rows after an intended backend change; the
``checklist`` lists are written by hand.
"""

from __future__ import annotations

import gzip
import json
import os
import time
from datetime import UTC, datetime, timedelta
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
    "submitted_at": "2026-12-10T09:00:00",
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
        finally:
            self.set_zone(self.writer_zone)
        return rows

    def record(self, state: str, job_id: str) -> dict:
        rows = self.read(job_id)
        row = rows[ZONES[0]]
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
    table.create("job-runtime-failed", options)
    table.run(
        "job-runtime-failed",
        options,
        at={"report": "runtime-skip/running-report"},
        stop=RuntimeError("The AI report stage stopped"),
    )
    assert table.record("runtime-skip/failed", "job-runtime-failed")["status"] == "failed"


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
    with table.repo._get_conn() as conn:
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
    """Leave the rows as a version without ``attempt_started_at`` wrote them."""
    with table.repo._get_conn() as conn:
        for job_id in job_ids:
            conn.execute("UPDATE jobs SET attempt_started_at=NULL WHERE id=?", (job_id,))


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
    with table.repo._get_conn() as conn:
        for job_id, raw in stored.items():
            conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (raw, job_id))
    _stored_before_upgrade(table, stored)
    for job_id in stored:
        table.record("legacy-retry/" + job_id.removeprefix("job-retry-"), job_id)


def _failed_before_upgrade(table: _Table) -> None:
    """A job that failed before attempts recorded an absolute start: its naive start names no instant."""
    options = {"egress_policy": "offline", "osint_enabled": False, "do_yara": True, "llm_enabled": True}
    table.create("job-old-failed", options)
    table.run("job-old-failed", options, stop=RuntimeError("The AI report stage stopped"))
    _stored_before_upgrade(table, ["job-old-failed"])
    row = table.record("before-upgrade/failed", "job-old-failed")
    assert (row["status"], row["stages"]) == ("failed", None)


@pytest.mark.parametrize("writer_zone", ZONES)
def test_every_run_queue_state_reads_the_same_in_any_time_zone_and_matches_the_shared_table(
    monkeypatch, tmp_path, set_zone, writer_zone
):
    table = _Table(monkeypatch, tmp_path, set_zone, writer_zone)
    _settings_skip(table)
    _runtime_skip(table)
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
    saved = rows["runtime-skip/running-saved"]
    # The scan is complete and the worker still names it: the row carries its recorded outcome.
    assert (saved["status"], saved["stage"], saved["stage_progress"]) == ("running", "YARA Scanning", 100)
    assert saved["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped"]
    assert saved["skip_reasons"] == {"yara_scan": "nothing_to_scan", "osint": "offline"}
    for state in ("runtime-skip/running-report", "runtime-skip/failed"):
        assert (rows[state]["stages"], rows[state]["skip_reasons"]) == (saved["stages"], saved["skip_reasons"]), state
    # Inside the second attempt's provider call, nothing of the expired attempt carries over.
    inside = rows["reclaimed/second-attempt-provider-call"]
    assert (inside["status"], inside["stage"], inside["stages"]) == ("running", "OSINT enrichment", None)
    assert inside["skip_reasons"] == {"yara_scan": "disabled", "llm": "disabled"}
    assert rows["reclaimed/second-attempt-saved"]["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped", "osint"]
    assert rows["legacy-retry/generated"]["skip_reasons"] == rows["legacy-retry/generated-gzip"]["skip_reasons"] == {}
    assert rows["legacy-retry/missing-key"]["skip_reasons"] == {"llm": "not_configured"}
    assert rows["legacy-retry/failed"]["skip_reasons"] == {"llm": "failed"}


@pytest.mark.parametrize("writer_zone", ZONES)
def test_an_attempt_start_is_stored_as_an_instant_whatever_the_writer_time_zone(tmp_path, set_zone, writer_zone):
    set_zone(writer_zone)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    before = datetime.now(UTC)

    def attempt_start(job_id):
        with repo._get_conn() as conn:
            value = conn.execute("SELECT attempt_started_at FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
        return None if value is None else datetime.fromisoformat(value)

    # Every way a job starts: a lease claim, the legacy pool's start, a status update and a relayed progress event.
    starts = {
        "leased": lambda job_id: jobs_service.claim_job(repo, job_id, expected_owner=None),
        "pooled": lambda job_id: repo.start_job_if_queued(job_id),
        "status": lambda job_id: repo.update_job_status(job_id, JobStatus.RUNNING),
    }
    for job_id, start in starts.items():
        repo.create_job(Job(id=job_id, case_id="case-ui", pcap_path="/data/capture.pcap"))
        assert attempt_start(job_id) is None  # A queued job has no attempt yet.
        assert start(job_id)
        started = attempt_start(job_id)
        assert started.utcoffset() == timedelta(0)
        assert before <= started <= datetime.now(UTC)
        assert repo.get_job(job_id).status == JobStatus.RUNNING
