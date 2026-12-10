"""The local workbench's documented wire shapes must match real responses."""

from __future__ import annotations

import json
from contextlib import closing

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.analysis.narrator import TimelineEvent
from app.api.deps import get_repo
from app.database.models import IOC, Analysis, Case, IOCType, Job, Severity
from app.database.repository import CaseRepository
from app.services.jobs import DurableJobQueue
from app.utils.config_manager import SENSITIVE_KEYS, ConfigManager
from app.web import app as web_app
from scripts.export_ui_openapi import OUTPUT, render_openapi


def _client(monkeypatch, tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    monkeypatch.setattr(web_app, "get_config_manager", lambda: manager)
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
    app = web_app.create_app()
    app.dependency_overrides[get_repo] = lambda: repo
    return TestClient(app, base_url="http://localhost"), repo, manager


def test_all_workbench_json_success_operations_have_response_schemas():
    app = web_app.create_app()
    paths = app.openapi()["paths"]
    for path, methods in paths.items():
        if not path.startswith("/api/ui/") and path != "/api/ui/bootstrap":
            continue
        for method, operation in methods.items():
            if method not in {"get", "post", "put", "delete"}:
                continue
            for status, response in operation["responses"].items():
                if (
                    not status.startswith("2")
                    or status == "204"
                    or path.endswith(("report.pdf", "report.html"))
                    or path.endswith("supporting.zip")
                ):
                    continue
                assert "schema" in response["content"]["application/json"], (method, path, status)
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api/ui/"):
            if route.path.endswith(("report.pdf", "report.html", "supporting.zip")) or route.status_code == 204:
                continue
            assert route.response_model is not None, route.path


def test_streaming_upload_request_is_documented_as_multipart_files():
    operation = web_app.create_app().openapi()["paths"]["/api/ui/uploads"]["post"]
    body = operation["requestBody"]["content"]["multipart/form-data"]["schema"]

    assert body["required"] == ["files"]
    assert body["properties"]["files"] == {
        "type": "array",
        "items": {"type": "string", "format": "binary"},
    }


def test_checked_in_openapi_snapshot_is_current_and_excludes_setting_secrets():
    from app.contracts.ui import PROVIDER_FLAG_KEYS

    assert OUTPUT.read_bytes() == render_openapi()
    assert PROVIDER_FLAG_KEYS == SENSITIVE_KEYS
    schema = web_app.create_app().openapi()
    settings_schema = schema["components"]["schemas"]["UiSettingsResponse"]
    assert not SENSITIVE_KEYS.intersection(settings_schema["properties"])
    assert "cfg_future_private_token" not in render_openapi().decode()


@pytest.mark.parametrize(("execution", "isolation"), [("container", None), ("in-process", "none")])
def test_bootstrap_opens_saved_analysis_with_capture_execution_receipt(monkeypatch, tmp_path, execution, isolation):
    client, repo, _ = _client(monkeypatch, tmp_path)
    case_id = repo.create_case(Case(title="Capture execution receipt"))
    egress = {"policy": "offline", "capture_execution": execution}
    if isolation is not None:
        egress["isolation"] = isolation
    saved = Analysis(
        case_id=case_id,
        pcap_path="capture.pcap",
        capture_metrics={"egress": egress},
    )
    repo.save_analysis(saved)
    response = client.get("/api/ui/bootstrap", params={"analysis_id": saved.id})
    assert response.status_code == 200
    receipt = response.json()["dashboard"]["egress"]
    assert receipt["capture_execution"] == execution
    assert receipt.get("isolation") == isolation


def test_historical_analysis_can_express_unknown_correlations_and_timeline():
    from app.contracts.ui import UiAnalysisDetail

    historical = Analysis(id="old-analysis", case_id="old-case").to_dict()
    historical["correlations"] = None
    historical["attack_timeline"] = None

    assert UiAnalysisDetail.model_validate(historical).correlations is None


def test_finalized_findings_survive_the_workbench_wire_contract(monkeypatch, tmp_path):
    from app.contracts.analysis import FinalizationInput
    from app.contracts.ui import UiBootstrapResponse, UiCaseDetail
    from app.pipeline.ja3 import derive_ja3_evidence
    from app.services.analysis import finalize_analysis

    client, repo, _ = _client(monkeypatch, tmp_path)
    case_id = repo.create_case(Case(title="Finalized capture"))
    ssl_log = tmp_path / "ssl.log"
    ssl_log.write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "8.8.8.8",
                "id.orig_p": 54321,
                "id.resp_p": 443,
                "ja3": "72a589da586844d7f0818ce684948eea",
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
                "server_name": "example.com",
                "version": "TLSv12",
                "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            }
        )
        + "\n"
    )
    ja3 = derive_ja3_evidence({"ssl.log": str(ssl_log)})
    beacon = {
        "src": "10.0.0.1",
        "dst": "8.8.8.8",
        "dport": 443,
        "score": 0.92,
        "cv": 0.1,
        "pkts": 100,
        "first_ts": 1_700_000_000,
    }
    saved = finalize_analysis(
        FinalizationInput(
            case_id=case_id,
            pcap_path="capture.pcap",
            pcap_hash="a" * 64,
            packet_count=100,
            features={
                "flows": [
                    {
                        "src": "10.0.0.1",
                        "dst": "8.8.8.8",
                        "sport": "54321",
                        "dport": "443",
                        "proto": "tcp",
                        "count": 100,
                        "bytes": 2_000_000,
                        "first_ts": 1_700_000_000,
                        "last_ts": 1_700_000_120,
                    }
                ],
                "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": [], "ja3": [ja3.records[0]["ja3"]]},
            },
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            beacon_records=[beacon],
            zeek_tables={},
            zeek_log_paths={"ssl.log": str(ssl_log)},
            ja3=ja3,
            carved_items=[],
            stages_run=["pyshark_pass", "beacon"],
            warnings=[],
            duration_seconds=1.5,
            report="",
            provenance={"egress": {"policy": "offline"}},
            rdns_map={},
        ),
        repo=repo,
    )
    ssl_log.unlink()

    case_response = client.get(f"/api/ui/cases/{case_id}")
    bootstrap_response = client.get("/api/ui/bootstrap")

    assert case_response.status_code == bootstrap_response.status_code == 200
    detail = UiCaseDetail.model_validate(case_response.json()).analyses[0]
    dashboard = UiBootstrapResponse.model_validate(bootstrap_response.json()).dashboard
    assert detail.id == saved.id
    assert any(signal["name"] == "beacon_score" for row in detail.correlations for signal in row["signals"])
    assert any(event.event_type == "c2_beacon" for event in detail.attack_timeline)
    assert detail.session_artifacts["ja3_coverage"] == "complete"
    assert detail.session_artifacts["ja3_records"][0]["src"] == "10.0.0.1"
    assert detail.session_artifacts["ja3_analysis"]["total_tls_sessions"] == 1
    assert any(row.event_type == "c2_beacon" for row in dashboard.attack_timeline)


def test_bootstrap_and_poll_jobs_validate_against_the_same_job_model(monkeypatch, tmp_path):
    from app.contracts.ui import UiBootstrapResponse, UiJob, UiJobsResponse

    client, repo, _ = _client(monkeypatch, tmp_path)
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    repo.create_job(Job(id="job-ui", case_id="case-ui", pcap_path="/data/capture.pcap"))

    bootstrap = client.get("/api/ui/bootstrap")
    polled = client.get("/api/ui/jobs")

    assert bootstrap.status_code == polled.status_code == 200
    assert (
        UiBootstrapResponse.model_validate(bootstrap.json()).jobs == UiJobsResponse.model_validate(polled.json()).jobs
    )
    assert UiJob.model_validate(polled.json()["jobs"][0]).id == "job-ui"
    assert bootstrap.json()["dashboard"]["evidence_total"] == 0


def test_jobs_without_the_stage_fields_still_validate_through_the_jobs_and_bootstrap_contracts(monkeypatch, tmp_path):
    from app.contracts.ui import UiBootstrapResponse, UiJobsResponse

    client, repo, _ = _client(monkeypatch, tmp_path)
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    repo.create_job(Job(id="job-ui", case_id="case-ui", pcap_path="/data/capture.pcap"))
    bootstrap = client.get("/api/ui/bootstrap").json()
    polled = client.get("/api/ui/jobs").json()
    # The job wire shape from before the run queue learned about skipped stages.
    for payload in (bootstrap, polled):
        for job in payload["jobs"]:
            del job["stages"]
            del job["skip_reasons"]

    jobs = [*UiBootstrapResponse.model_validate(bootstrap).jobs, *UiJobsResponse.model_validate(polled).jobs]

    assert [(job.id, job.stages, job.skip_reasons) for job in jobs] == [("job-ui", None, {})] * 2
    schema = web_app.create_app().openapi()["components"]["schemas"]["UiJob"]
    assert {"stages", "skip_reasons"}.isdisjoint(schema["required"])


_DETECTOR_STAGES = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve"]


def test_running_and_failed_jobs_use_the_outcomes_their_saved_analysis_records(monkeypatch, tmp_path):
    from app.contracts.ui import UiJobsResponse
    from app.database.models import JobStatus
    from app.pipeline.runner import PipelineResult
    from app.security.egress import EgressPolicy
    from app.services import job_worker as worker

    client, repo, manager = _client(monkeypatch, tmp_path)
    # The worker's own settings reads stay in this test's settings file.
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr("app.agents.provenance.get_config_manager", lambda: manager)
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    # YARA and the AI report are on, but nothing gets carved and the Offline policy blocks OSINT.
    options = {"egress_policy": "offline", "osint_enabled": False, "do_yara": True, "llm_enabled": True}
    repo.create_job(Job(id="job-live", case_id="case-ui", pcap_path=str(pcap), options_json=json.dumps(options)))
    repo.update_job_status("job-live", JobStatus.RUNNING)
    repo.update_job_progress("job-live", "HTTP carving", 7, 10, 100, None)
    # The worker's stages after run_pipeline, as _worker_run calls them for an in-process run.
    result = PipelineResult(
        case_id="case-ui",
        packet_count=1,
        stages_run=list(_DETECTOR_STAGES),
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
    )
    worker._egress_metrics(result, EgressPolicy.OFFLINE)["capture_execution"] = "in-process"
    yara_results = worker._run_yara_stage(result, options, "job-live", repo)
    osint_data = worker._run_osint_stage(result, options, "job-live", repo)
    worker._persist_analysis(result, repo.get_job("job-live"), str(pcap), osint_data, yara_results, repo)
    assert result.analysis_id is not None
    worker._update_manual_stage(repo, "job-live", "LLM report", message="Generating the saved threat narrative")

    def poll():
        response = client.get("/api/ui/jobs")
        assert response.status_code == 200
        return UiJobsResponse.model_validate(response.json()).jobs[0]

    running = poll()
    dashboard = client.get("/api/ui/bootstrap").json()["dashboard"]
    assert (running.status, running.stage) == ("running", "LLM report")
    # The saved analysis records the skipped YARA scan, as the Dashboard shows it.
    assert dashboard["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped"]
    # The job carries what this attempt recorded as each stage completed. Only the scan was run through
    # the worker here; _worker_run also records the pipeline's stages (see tests/test_run_queue_states.py).
    assert running.stages == ["yara_scan_skipped"]
    assert running.skip_reasons == {"yara_scan": "nothing_to_scan", "osint": "offline"}

    assert repo.fail_job_if_active("job-live", "pipeline_error", "The AI report stage stopped")
    failed = poll()
    assert failed.status == "failed"
    assert failed.stages == running.stages
    assert failed.skip_reasons == running.skip_reasons


def test_a_reclaimed_job_is_judged_by_its_current_attempt_not_the_one_whose_lease_expired(monkeypatch, tmp_path):
    from datetime import datetime, timedelta

    from app.contracts.ui import UiJobsResponse
    from app.pipeline.runner import PipelineResult
    from app.security.egress import EgressPolicy
    from app.services import job_worker as worker
    from app.services import jobs as jobs_service

    client, repo, manager = _client(monkeypatch, tmp_path)
    # The worker's own settings reads stay in this test's settings file.
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr("app.agents.provenance.get_config_manager", lambda: manager)
    # No PTR lookups and no rDNS cache file: the policy allows rDNS, but this test stays off the network.
    monkeypatch.setattr(
        worker, "_bounded_rdns", lambda ips: ({}, {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0})
    )
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    repo.create_case(Case(id="case-ui", title="capture.pcap"))
    options = {"egress_policy": "intel-only", "osint_enabled": True, "do_yara": False, "llm_enabled": False}
    repo.create_job(Job(id="job-reclaimed", case_id="case-ui", pcap_path=str(pcap), options_json=json.dumps(options)))

    def poll():
        response = client.get("/api/ui/jobs")
        assert response.status_code == 200
        return UiJobsResponse.model_validate(response.json()).jobs[0]

    def attempt(lease):
        """The worker's OSINT stage and save, as _worker_run calls them for an in-process run under ``lease``."""
        leased = CaseRepository(str(repo._db_path), job_lease=lease)
        result = PipelineResult(
            case_id="case-ui",
            packet_count=1,
            stages_run=list(_DETECTOR_STAGES),
            features={"flows": [], "artifacts": {"ips": [], "domains": []}},
        )
        worker._egress_metrics(result, EgressPolicy.INTEL_ONLY)["capture_execution"] = "in-process"
        osint_data = worker._run_osint_stage(result, options, "job-reclaimed", leased)
        worker._persist_analysis(result, leased.get_job("job-reclaimed"), str(pcap), osint_data, None, leased)
        assert result.analysis_id is not None
        return result

    # The first attempt has no OSINT keys, saves its analysis and then stops heartbeating.
    monkeypatch.setattr(worker, "_load_osint_keys", dict)
    first = jobs_service.claim_job(repo, "job-reclaimed", expected_owner=None)
    assert first is not None
    assert "osint_not_configured" in attempt(first).warnings
    assert poll().skip_reasons == {"yara_scan": "disabled", "osint": "not_configured", "llm": "disabled"}
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at=? WHERE id=?",
            ((datetime.now() - timedelta(hours=1)).isoformat(), "job-reclaimed"),
        )
    second = jobs_service.claim_job(repo, "job-reclaimed", expected_owner=first.token)
    assert second is not None and second.token != first.token

    # The second attempt has a configured provider; the jobs endpoint is polled from inside its call.
    inside: list = []

    def provider_call(artifacts, keys, **kwargs):
        inside.append(poll())
        return {"ips": {}, "domains": {}, "ja3": {}}

    monkeypatch.setattr(worker, "_load_osint_keys", lambda: {"VT": "synthetic-key"})
    monkeypatch.setattr(worker, "osint_enrich", provider_call)
    assert "osint" in attempt(second).stages_run

    during = inside[0]
    assert (during.status, during.stage) == ("running", "OSINT enrichment")
    # Nothing this attempt completed yet: the expired attempt's record and its "not configured" do not carry over.
    assert during.stages is None
    assert during.skip_reasons == {"yara_scan": "disabled", "llm": "disabled"}
    # Once the second attempt completes the enrichment, the job shows that attempt's own record.
    after = poll()
    assert after.stages == ["osint"]
    assert after.skip_reasons == {"yara_scan": "disabled", "llm": "disabled"}


def test_report_retries_saved_before_they_kept_their_own_outcome_are_judged_by_that_attempt(monkeypatch, tmp_path):
    import gzip
    from pathlib import Path

    from app.contracts.ui import UiJobsResponse
    from app.database.models import JobKind, JobStatus

    # Receipts the report-only worker of commit a0c9e31 wrote: see tests/fixtures/_make_legacy_report_receipts.py.
    fixture = json.loads((Path(__file__).parent / "fixtures" / "legacy_report_receipts.json").read_text())
    client, repo, _ = _client(monkeypatch, tmp_path)
    case_id = fixture["case_id"]
    repo.create_case(Case(id=case_id, title="capture.pcap"))
    for analysis_id, saved in fixture["analyses"].items():
        repo.save_analysis(
            Analysis(
                id=analysis_id,
                case_id=case_id,
                pcap_path="/data/capture.pcap",
                report=saved["report"],
                session_artifacts={"pipeline_stages": saved["stages"], "pipeline_warnings": saved["warnings"]},
            )
        )
    stored = {job_id: job["stored_result"].encode("utf-8") for job_id, job in fixture["jobs"].items()}
    # An older version compressed results; the same receipt, gzip-compressed, is judged the same way.
    stored["job-retry-generated-gzip"] = gzip.compress(stored["job-retry-generated"])
    for job_id in stored:
        options = fixture["jobs"][job_id.removesuffix("-gzip")]["options"]
        repo.create_job(
            Job(
                id=job_id,
                case_id=case_id,
                pcap_path="/data/capture.pcap",
                options_json=json.dumps(options),
                kind=JobKind.LLM_REPORT,
            )
        )
        repo.update_job_status(job_id, JobStatus.RUNNING)
        assert repo.complete_job(job_id, b"{}")
    conn = repo._get_conn()
    try:
        for job_id, raw in stored.items():
            conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (raw, job_id))
        conn.commit()
    finally:
        conn.close()
    # Each receipt copied its analysis's stage list, so the "llm" entry alone says nothing about the retry.
    receipts = {job_id: json.loads(job["stored_result"]) for job_id, job in fixture["jobs"].items()}
    assert "analysis_stages_run" not in receipts["job-retry-missing-key"]
    assert "llm" in receipts["job-retry-missing-key"]["stages_run"]
    assert receipts["job-retry-missing-key"]["capture_metrics"]["egress"]["llm"]["attempted"] is False

    response = client.get("/api/ui/jobs")
    assert response.status_code == 200
    jobs = {job.id: job for job in UiJobsResponse.model_validate(response.json()).jobs}

    coverage = [*_DETECTOR_STAGES, "yara_scan", "osint"]
    # attempted=true with the retry's own narrative: this retry generated the report.
    for job_id in ("job-retry-generated", "job-retry-generated-gzip"):
        assert jobs[job_id].stages == [*coverage, "llm"]
        assert jobs[job_id].skip_reasons == {}
    # attempted=false with llm_not_configured beyond the analysis's own llm_failed.
    assert jobs["job-retry-missing-key"].stages == coverage
    assert jobs["job-retry-missing-key"].skip_reasons == {"llm": "not_configured"}
    # The analysis had llm_not_configured; this retry reached the provider and failed.
    assert jobs["job-retry-failed"].stages == coverage
    assert jobs["job-retry-failed"].skip_reasons == {"llm": "failed"}


def test_an_old_report_retry_is_judged_by_the_analysis_snapshot_it_copied_and_its_own_flags(monkeypatch, tmp_path):
    from datetime import UTC, datetime, timedelta
    from pathlib import Path

    from app.contracts.ui import UiJobsResponse
    from app.database.models import JobKind, JobStatus

    # Receipts the report-only worker of commit a0c9e31 wrote: see tests/fixtures/_make_legacy_report_receipts.py.
    # That worker copied the analysis's warnings as they stood when the retry ran.
    fixture = json.loads((Path(__file__).parent / "fixtures" / "legacy_report_receipts.json").read_text())
    case_id = fixture["case_id"]
    coverage = [*_DETECTOR_STAGES, "yara_scan", "osint"]

    def judge(
        name, analysis_id, receipt, *, long_before=(), before=(), during=(), after=(), long_after=(), stages=coverage
    ):
        """Save the analysis with each warning list before, while and after the retry runs; return its job row.

        ``long_before`` and ``long_after`` saves are a day away from the retry, the others moments away.
        """
        (tmp_path / name).mkdir()
        client, repo, _ = _client(monkeypatch, tmp_path / name)
        repo.create_case(Case(id=case_id, title="capture.pcap"))
        saved = fixture["analyses"][analysis_id]

        def save(warnings, days=0):
            with monkeypatch.context() as patch:
                patch.setattr("app.database.evidence_store.utcnow", lambda: datetime.now(UTC) + timedelta(days=days))
                repo.save_analysis(
                    Analysis(
                        id=analysis_id,
                        case_id=case_id,
                        pcap_path="/data/capture.pcap",
                        report=saved["report"],
                        session_artifacts={"pipeline_stages": saved["stages"], "pipeline_warnings": list(warnings)},
                    )
                )

        for warnings in long_before:
            save(warnings, days=-1)
        for warnings in before:
            save(warnings)
        options = fixture["jobs"][receipt]["options"]
        repo.create_job(
            Job(
                id=receipt,
                case_id=case_id,
                pcap_path="/data/capture.pcap",
                options_json=json.dumps(options),
                kind=JobKind.LLM_REPORT,
            )
        )
        repo.update_job_status(receipt, JobStatus.RUNNING)
        for warnings in during:
            save(warnings)
        assert repo.complete_job(receipt, b"{}")
        for warnings in after:
            save(warnings)
        for warnings in long_after:
            save(warnings, days=1)
        conn = repo._get_conn()
        try:
            stored = fixture["jobs"][receipt]["stored_result"].encode("utf-8")
            conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (stored, receipt))
            assert conn.execute("SELECT count(*) FROM evidence_snapshots").fetchone()[0] == (
                len(long_before) + len(before) + len(during) + len(after) + len(long_after)
            )
            conn.commit()
        finally:
            conn.close()
        response = client.get("/api/ui/jobs")
        assert response.status_code == 200
        (job,) = UiJobsResponse.model_validate(response.json()).jobs
        assert job.stages == stages
        return job.skip_reasons

    failed = json.loads(fixture["jobs"]["job-retry-failed"]["stored_result"])
    assert failed["warnings"] == ["llm_not_configured", "llm_legacy_live_settings", "llm_failed"]
    assert failed["capture_metrics"]["egress"]["llm"] | {"provider": None, "endpoint_class": None} == {
        "provider": None,
        "endpoint_class": None,
        "attempted": True,
        "blocked": False,
    }
    # The review's case: the analysis was saved without warnings, then again with llm_not_configured, and only
    # then retried. The retry copied the second save's warnings, reached the provider and failed.
    assert judge("second-save", "analysis-unconfigured", "job-retry-failed", before=([], ["llm_not_configured"])) == {
        "llm": "failed"
    }
    # A save while the retry ran leaves it unclear which warnings it copied. Either way the receipt says it reached
    # the provider, which a missing configuration never does: the retry failed.
    assert judge(
        "save-during", "analysis-unconfigured", "job-retry-failed", before=([],), during=(["llm_not_configured"],)
    ) == {"llm": "failed"}
    # A missing-key retry (attempted=false) whose analysis may have had llm_not_configured or llm_failed: either
    # warning could be its own, so it says neither and the Run queue shows the AI report as not recorded.
    assert (
        judge(
            "undecided",
            "analysis-reported",
            "job-retry-missing-key",
            before=(["llm_not_configured"],),
            during=(["llm_failed"],),
        )
        == {}
    )
    # A save after the retry finished cannot be what it copied. The retry's times are naive local time, so "after"
    # is certain only beyond the range of UTC offsets: here the later save is a day on.
    assert judge(
        "save-after",
        "analysis-reported",
        "job-retry-missing-key",
        before=(["llm_failed"],),
        long_after=(["llm_not_configured"],),
    ) == {"llm": "not_configured"}
    # Likewise only the latest save certainly before the retry started is what it copied.
    assert judge(
        "save-before",
        "analysis-reported",
        "job-retry-missing-key",
        long_before=(["llm_not_configured"], ["llm_failed"]),
    ) == {"llm": "not_configured"}
    # Moments after the finish, a reader cannot tell which side of it the save fell on in the writer's time zone:
    # either warning could be the retry's own, so it says neither.
    assert (
        judge(
            "save-just-after",
            "analysis-reported",
            "job-retry-missing-key",
            before=(["llm_failed"],),
            after=(["llm_not_configured"],),
        )
        == {}
    )

    # The round-4 review's case. A capture ran out of time before its scan: the analysis saved
    # yara_scan_skipped and job_deadline. An old report retry then stopped for a missing key, and the analysis
    # was saved again moments later with llm_not_configured. Which save the retry copied is unclear, so its own
    # outcome is too, and the AI report is not recorded. The scan's recorded skip keeps no reason: the deadline
    # may have stopped it, so "nothing to scan" is never put in its place.
    deadline = json.loads(fixture["jobs"]["job-retry-deadline-missing-key"]["stored_result"])
    assert deadline["warnings"] == ["job_deadline", "llm_legacy_live_settings", "llm_not_configured"]
    assert deadline["capture_metrics"]["egress"]["llm"]["attempted"] is False
    deadline_stages = [*_DETECTOR_STAGES, "yara_scan_skipped"]
    assert deadline["stages_run"] == deadline_stages
    # The later save kept the deadline: the analysis's own, whichever save the retry copied. It also explains
    # the enrichment that never ran.
    assert judge(
        "deadline-kept",
        "analysis-deadline",
        "job-retry-deadline-missing-key",
        before=(["job_deadline"],),
        after=(["job_deadline", "llm_not_configured"],),
        stages=deadline_stages,
    ) == {"osint": "deadline"}
    # The later save has no deadline: the one in the receipt is the analysis's or the retry's own, so nothing
    # is concluded from it, or from its absence, for any stage.
    assert (
        judge(
            "deadline-unclear",
            "analysis-deadline",
            "job-retry-deadline-missing-key",
            before=(["job_deadline"],),
            after=(["llm_not_configured"],),
            stages=deadline_stages,
        )
        == {}
    )
    # With the one save it certainly copied, the retry's own outcome is known and the deadline is the analysis's.
    assert judge(
        "deadline-copied",
        "analysis-deadline",
        "job-retry-deadline-missing-key",
        before=(["job_deadline"],),
        stages=deadline_stages,
    ) == {"osint": "deadline", "llm": "not_configured"}


def test_saved_analysis_and_evidence_page_are_typed_and_paginate(monkeypatch, tmp_path):
    from app.contracts.ui import UiCaseDetail, UiEvidencePage

    client, repo, _ = _client(monkeypatch, tmp_path)
    repo.create_case(Case(id="case-ui", title="Production shaped evidence"))
    repo.save_analysis(
        Analysis(
            id="analysis-ui",
            case_id="case-ui",
            pcap_path="/data/capture.pcap",
            pcap_hash="f" * 64,
            packet_count=2,
            capture_metrics={"egress": {"policy": "intel-only", "rdns": {"lookups": 2, "skipped": 1}}},
            features={
                "flows": [
                    {
                        "src": "10.0.0.1",
                        "dst": "8.8.8.8",
                        "proto": "udp",
                        "count": 2,
                        "bytes": 120,
                        "first_ts": 1_780_000_000,
                        "last_ts": 1_780_000_002,
                    }
                ],
                "artifacts": {"domains": ["example.test"]},
            },
            attack_timeline=[
                TimelineEvent(
                    timestamp="2026-05-28T20:26:40+00:00",
                    event_type="connection",
                    description="Observed flow",
                    severity="high",
                    source_ip="10.0.0.1",
                    dest_ip="8.8.8.8",
                    iocs=["8.8.8.8"],
                ).to_dict()
            ],
            iocs=[
                IOC(ioc_type=IOCType.DOMAIN, value="example.test", severity=Severity.HIGH),
                IOC(ioc_type=IOCType.IP, value="8.8.8.8", severity=Severity.LOW),
            ],
        )
    )

    case = client.get("/api/ui/cases/case-ui")
    first = client.get("/api/ui/analyses/analysis-ui/evidence", params={"limit": 1})
    assert case.status_code == first.status_code == 200
    assert UiCaseDetail.model_validate(case.json()).analyses[0].id == "analysis-ui"
    bootstrap = client.get("/api/ui/bootstrap")
    assert bootstrap.status_code == 200
    assert bootstrap.json()["dashboard"]["attack_timeline"][0]["severity_label"] == "high"
    assert bootstrap.json()["dashboard"]["egress"]["rdns"]["lookups"] == 2
    page = UiEvidencePage.model_validate(first.json())
    assert page.returned_count == 1
    assert page.items[0].schema_version == 1
    assert page.total_matching >= 2
    assert page.next_cursor
    second = client.get("/api/ui/analyses/analysis-ui/evidence", params={"limit": 1, "cursor": page.next_cursor})
    assert second.status_code == 200
    assert UiEvidencePage.model_validate(second.json()).snapshot_id == page.snapshot_id
    assert second.json()["items"][0]["id"] != page.items[0].id
    detail = client.get(
        f"/api/ui/analyses/analysis-ui/evidence/{page.items[0].id}", params={"snapshot_id": page.snapshot_id}
    )
    assert detail.status_code == 200
    assert detail.json()["id"] == page.items[0].id
    assert detail.json()["schema_version"] == 1

    flows = client.get("/api/ui/analyses/analysis-ui/evidence", params={"kind": "flows"})
    flow_page = UiEvidencePage.validate_kind(flows.json(), "flows")
    assert flow_page.total_matching == 1
    assert flow_page.items[0].schema_version == 1
    assert flow_page.items[0].src == "10.0.0.1"
    flow_detail = client.get(
        f"/api/ui/analyses/analysis-ui/evidence/{flow_page.items[0].id}",
        params={"snapshot_id": flow_page.snapshot_id},
    )
    assert flow_detail.status_code == 200
    assert flow_detail.json()["schema_version"] == 1
    assert flow_detail.json()["src"] == "10.0.0.1"


def test_legacy_evidence_record_keeps_its_original_wire_shape(monkeypatch, tmp_path):
    from app.agents.evidence import EvidenceService

    client, repo, _ = _client(monkeypatch, tmp_path)
    repo.create_case(Case(id="case-ui", title="Legacy evidence"))
    repo.save_analysis(
        Analysis(
            id="analysis-ui",
            case_id="case-ui",
            features={"flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "proto": "TCP", "count": 1}]},
            iocs=[IOC(ioc_type=IOCType.DOMAIN, value="example.test", severity=Severity.LOW)],
        )
    )
    original = EvidenceService.query
    original_record = EvidenceService.record

    def old_page(self, *args, **kwargs):
        page = original(self, *args, **kwargs)
        for item in page["items"]:
            item.pop("schema_version")
        return page

    monkeypatch.setattr(EvidenceService, "query", old_page)
    response = client.get("/api/ui/analyses/analysis-ui/evidence")
    assert response.status_code == 200
    assert "schema_version" not in response.json()["items"][0]

    def old_record(self, *args, **kwargs):
        record = original_record(self, *args, **kwargs)
        record.pop("schema_version")
        return record

    monkeypatch.setattr(EvidenceService, "record", old_record)
    detail = client.get(
        f"/api/ui/analyses/analysis-ui/evidence/{response.json()['items'][0]['id']}",
        params={"snapshot_id": response.json()["snapshot_id"]},
    )
    assert detail.status_code == 200
    assert "schema_version" not in detail.json()

    old_flow_page = client.get("/api/ui/analyses/analysis-ui/evidence", params={"kind": "flows"})
    assert old_flow_page.status_code == 200
    assert "schema_version" not in old_flow_page.json()["items"][0]
    old_flow_detail = client.get(
        f"/api/ui/analyses/analysis-ui/evidence/{old_flow_page.json()['items'][0]['id']}",
        params={"snapshot_id": old_flow_page.json()["snapshot_id"]},
    )
    assert old_flow_detail.status_code == 200
    assert "schema_version" not in old_flow_detail.json()


def test_production_sized_saved_case_and_bootstrap_remain_available(monkeypatch, tmp_path):
    client, repo, _ = _client(monkeypatch, tmp_path)
    repo.create_case(Case(id="large-case", title="Large saved capture"))
    flows = [
        {
            "src": "10.0.0.1",
            "dst": "8.8.8.8",
            "sport": 40_000 + i % 20_000,
            "dport": 443,
            "proto": "TCP",
            "count": 2,
            "bytes": 1200,
            "first_ts": 1_780_000_000 + i,
            "last_ts": 1_780_000_001 + i,
        }
        for i in range(35_000)
    ]
    features = {"flows": flows}
    assert len(json.dumps(features).encode()) > 4 * 1024 * 1024
    repo.save_analysis(Analysis(id="large-analysis", case_id="large-case", packet_count=70_000, features=features))

    detail = client.get("/api/ui/cases/large-case")
    assert detail.status_code == 200
    assert len(detail.json()["analyses"][0]["features"]["flows"]) == len(flows)
    bootstrap = client.get("/api/ui/bootstrap")
    assert bootstrap.status_code == 200
    assert bootstrap.json()["dashboard"]["flows"] == len(flows)


def test_settings_projection_never_exposes_saved_unknown_or_sensitive_keys(monkeypatch, tmp_path):
    from app.contracts.ui import UiSettingsResponse

    client, _, manager = _client(monkeypatch, tmp_path)
    manager.save({"cfg_shodan_key": "secret-value", "cfg_future_private_token": "future-secret"})

    settings = client.get("/api/ui/settings")
    bootstrap = client.get("/api/ui/bootstrap")

    assert settings.status_code == bootstrap.status_code == 200
    for payload in (settings.json(), bootstrap.json()["config"]):
        assert UiSettingsResponse.model_validate(payload)
        assert not SENSITIVE_KEYS.intersection(payload)
        assert "cfg_future_private_token" not in payload
        assert "future-secret" not in str(payload)


def test_settings_endpoint_does_not_build_bootstrap_or_read_cases(monkeypatch, tmp_path):
    client, _, _ = _client(monkeypatch, tmp_path)
    monkeypatch.setattr(web_app, "build_workbench_state", lambda *args, **kwargs: 1 / 0)
    monkeypatch.setattr(web_app, "get_repo", lambda: 1 / 0)

    assert client.get("/api/ui/settings").status_code == 200


def test_settings_validation_errors_follow_the_declared_schema(monkeypatch, tmp_path):
    from app.contracts.ui import UiSettingsError

    client, _, _ = _client(monkeypatch, tmp_path)
    non_object = client.put("/api/ui/settings", json=[])
    out_of_range = client.put("/api/ui/settings", json={"cfg_osint_top_ips": 1001})

    assert non_object.status_code == out_of_range.status_code == 422
    assert UiSettingsError.model_validate(non_object.json()).errors[0].field == "body"
    assert UiSettingsError.model_validate(out_of_range.json()).errors[0].field == "cfg_osint_top_ips"


def test_oversized_whois_projection_returns_an_intentional_error(monkeypatch, tmp_path):
    client, _, manager = _client(monkeypatch, tmp_path)
    manager.set("cfg_egress_policy", "intel-only")
    monkeypatch.setattr(web_app, "get_whois_info", lambda target: {"raw": "x" * (4 * 1024 * 1024)})

    response = client.get("/api/ui/whois", params={"target": "example.com"})

    assert response.status_code == 413
    assert response.json() == {"detail": "whois_record_exceeds_response_limit"}


def test_success_routes_validate_production_response_shapes(monkeypatch, tmp_path):
    from app.contracts.ui import (
        UiAgentCreated,
        UiAgentGrantsResponse,
        UiGeoLocation,
        UiIdResponse,
        UiItemsResponse,
        UiModelsResponse,
        UiNoteCreated,
        UiSettingsSaved,
        UiSubmitResponse,
        UiSubscriptionStatus,
        UiWhoisResponse,
    )

    client, repo, _ = _client(monkeypatch, tmp_path)
    monkeypatch.setattr(web_app, "get_queue", lambda: DurableJobQueue(repo, 2))
    monkeypatch.setattr(web_app, "_uploads_dir", lambda: tmp_path)
    monkeypatch.setattr(web_app, "_allowed_capture_path", lambda value: tmp_path / "capture.pcap")
    monkeypatch.setattr(web_app, "_discover_llm_models", lambda *args, **kwargs: ["local-model"])
    monkeypatch.setattr(
        web_app.subscription,
        "status",
        lambda cli: {"installed": True, "logged_in": True, "subscription": True, "tools_disabled": True},
    )
    monkeypatch.setattr(web_app, "get_whois_info", lambda target: {"domain_name": target})
    (tmp_path / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)

    created = client.post("/api/ui/cases", json={"title": "Contract case"})
    case_id = UiIdResponse.model_validate(created.json()).id
    assert created.status_code == 201
    assert (
        UiNoteCreated.model_validate(
            client.post(f"/api/ui/cases/{case_id}/notes", json={"content": "Evidence reviewed"}).json()
        ).content
        == "Evidence reviewed"
    )
    paths = client.post("/api/ui/paths", json={"paths": ["capture.pcap"], "include_llm": False})
    assert paths.status_code == 202
    path_batch = UiSubmitResponse.model_validate(paths.json())
    assert repo.get_job(path_batch.jobs[0].job_id).case_id == path_batch.case_id
    upload = client.post("/api/ui/uploads", files={"files": ("capture.pcap", b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)})
    assert upload.status_code == 202
    assert UiSubmitResponse.model_validate(upload.json()).jobs[0].name == "capture.pcap"
    jobs = repo.list_jobs()
    assert len(jobs) == 2
    assert all("_llm_provider" in json.loads(job.options_json) for job in jobs)
    assert UiSettingsSaved.model_validate(
        client.put("/api/ui/settings", json={"cfg_llm_language": "US English", "cfg_egress_policy": "full"}).json()
    )
    assert UiModelsResponse.model_validate(client.post("/api/ui/llm/models", json={"provider": "lmstudio"}).json())
    assert UiSubscriptionStatus.model_validate(
        client.post("/api/ui/llm/subscription-status", json={"provider": "anthropic"}).json()
    ).ready
    assert UiItemsResponse.model_validate(client.get("/api/ui/geo/continents").json()).items
    assert UiItemsResponse.model_validate(
        client.get("/api/ui/geo/countries", params={"continent": "Asia"}).json()
    ).items
    assert UiItemsResponse.model_validate(client.get("/api/ui/geo/cities", params={"country": "Taiwan"}).json()).items
    assert UiGeoLocation.model_validate(
        client.get("/api/ui/geo/location", params={"country": "Taiwan", "city": "Taipei"}).json()
    ).latitude
    assert UiWhoisResponse.model_validate(client.get("/api/ui/whois", params={"target": "example.com"}).json())

    grant = client.post(
        "/api/ui/agents", json={"name": "Analyst helper", "case_ids": [case_id], "permissions": ["cases:read"]}
    )
    assert grant.status_code == 201
    assert UiAgentCreated.model_validate(grant.json()).key.startswith("pha_")
    listing = UiAgentGrantsResponse.model_validate(client.get("/api/ui/agents").json())
    assert listing.items[0].id == grant.json()["id"]
    assert "key" not in listing.items[0].model_dump()
    assert client.request("DELETE", f"/api/ui/agents/{grant.json()['id']}", json={}).status_code == 204


def test_bootstrap_rejects_unexpected_response_fields_without_logging_values(monkeypatch, tmp_path, caplog):
    client, _, _ = _client(monkeypatch, tmp_path)
    original = web_app.build_workbench_state

    def contaminated(*args, **kwargs):
        payload = original(*args, **kwargs)
        payload["unexpected_private_data"] = "secret"
        return payload

    monkeypatch.setattr(web_app, "build_workbench_state", contaminated)
    with caplog.at_level("ERROR", logger="app.web.security"):
        response = client.get("/api/ui/bootstrap")
    assert response.status_code == 500
    assert response.json() == {"detail": "internal_server_error"}
    assert "secret" not in caplog.text


def test_evidence_validation_does_not_log_rejected_record_values(monkeypatch, tmp_path, caplog):
    from app.agents.evidence import EvidenceService

    client, repo, _ = _client(monkeypatch, tmp_path)
    repo.create_case(Case(id="case-ui", title="Evidence validation"))
    repo.save_analysis(
        Analysis(
            id="analysis-ui",
            case_id="case-ui",
            iocs=[IOC(ioc_type=IOCType.DOMAIN, value="example.test", severity=Severity.LOW)],
        )
    )
    valid_page = client.get("/api/ui/analyses/analysis-ui/evidence").json()
    record_id = valid_page["items"][0]["id"]
    snapshot_id = valid_page["snapshot_id"]
    original = EvidenceService.query
    original_record = EvidenceService.record

    def contaminated(self, *args, **kwargs):
        page = original(self, *args, **kwargs)
        page["unexpected_private_data"] = "secret"
        return page

    monkeypatch.setattr(EvidenceService, "query", contaminated)
    with caplog.at_level("ERROR", logger="app.web.security"):
        response = client.get("/api/ui/analyses/analysis-ui/evidence")
    assert response.status_code == 500
    assert response.json() == {"detail": "internal_server_error"}
    assert "secret" not in caplog.text

    def contaminated_record(self, *args, **kwargs):
        record = original_record(self, *args, **kwargs)
        record["unexpected_private_data"] = "secret"
        return record

    monkeypatch.setattr(EvidenceService, "record", contaminated_record)
    caplog.clear()
    with caplog.at_level("ERROR", logger="app.web.security"):
        response = client.get(f"/api/ui/analyses/analysis-ui/evidence/{record_id}", params={"snapshot_id": snapshot_id})
    assert response.status_code == 500
    assert response.json() == {"detail": "internal_server_error"}
    assert "secret" not in caplog.text


def test_bootstrap_supports_gzip_without_changing_payload(monkeypatch, tmp_path):
    client, _, _ = _client(monkeypatch, tmp_path)
    plain = client.get("/api/ui/bootstrap", headers={"Accept-Encoding": "identity"})
    compressed = client.get("/api/ui/bootstrap", headers={"Accept-Encoding": "gzip"})
    assert plain.status_code == compressed.status_code == 200
    assert "content-encoding" not in plain.headers
    assert compressed.headers["content-encoding"] == "gzip"
    assert compressed.json() == plain.json()
    assert int(compressed.headers["content-length"]) < int(plain.headers["content-length"])
