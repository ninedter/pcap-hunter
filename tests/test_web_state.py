import json
import sys
from contextlib import closing
from datetime import UTC

import pytest

from app.database.models import Analysis, Case, CaseStatus, Job, JobStatus, Severity
from app.database.repository import CaseRepository
from app.web.state import _capture_summary, _map_flows, _sankey, build_workbench_state


@pytest.fixture(autouse=True)
def isolated_workbench_settings(tmp_path, monkeypatch):
    from app.utils.config_manager import ConfigManager

    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)


def test_new_and_missing_analysis_timestamps_are_absolute_utc(tmp_path):
    import time
    from datetime import timedelta

    before = time.time()
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="timezone", title="UTC timestamp regression"))
    fresh = Analysis(id="new", case_id="timezone")
    repo.save_analysis(fresh)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE analyses SET analyzed_at=NULL WHERE id=?", (fresh.id,))
        conn.commit()
    recovered = repo.get_case("timezone").analyses[0]
    for analysis in (fresh, recovered, Analysis.from_dict({})):
        assert analysis.analyzed_at.utcoffset() == timedelta(0)
        assert before <= analysis.sort_timestamp <= time.time()


def test_legacy_and_agent_analysis_timestamps_can_share_the_workbench(tmp_path):
    from datetime import datetime, timedelta, timezone

    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="mixed", title="Mixed timestamp formats"))
    repo.save_analysis(Analysis(id="legacy", case_id="mixed", analyzed_at=datetime(2026, 10, 28, 9)))
    repo.save_analysis(
        Analysis(
            id="agent", case_id="mixed", analyzed_at=datetime(2026, 10, 28, 18, tzinfo=timezone(timedelta(hours=8)))
        )
    )
    state = build_workbench_state(repo)
    assert state["active_analysis_id"] == "agent"
    assert max(repo.get_case("mixed").analyses, key=lambda a: a.sort_timestamp).id == "agent"


def test_empty_workbench_state_is_complete(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))

    state = build_workbench_state(repo)

    assert state["version"] == "3.1.0"
    assert state["analysis_complete"] is False
    assert state["dashboard"]["map_flows"] == []
    assert state["dashboard"]["raw_flows"] == []
    assert state["dashboard"]["capture_summary"] == {
        "packet_count": 0,
        "flow_count": 0,
        "endpoint_count": 0,
        "parsed_traffic_bytes": 0,
        "parsed_packet_count": 0,
        "capture_file_bytes": None,
        "first_seen": None,
        "last_seen": None,
        "duration_seconds": None,
        "byte_coverage": "unknown",
    }
    assert state["dashboard"]["protocol_distribution"] == []
    assert state["dashboard"]["endpoint_ranking"] == []
    assert state["dashboard"]["traffic_replay"] == {
        "events": [],
        "sampled_event_count": 0,
        "returned_event_count": 0,
        "max_events": 2_000,
        "truncated": False,
        "sampled_flow_count": 0,
        "total_flow_count": 0,
        "represented_packet_count": 0,
        "total_packet_count": 0,
        "first_seen": None,
        "last_seen": None,
        "coverage": "unavailable",
    }
    assert state["cases"] == []
    assert state["jobs"] == []


def test_analysis_view_exposes_effective_egress_receipt(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="egress", title="egress evidence"))
    analysis = Analysis(
        id="egress-analysis",
        case_id="egress",
        capture_metrics={"egress": {"policy": "intel-only", "rdns": {"lookups": 2, "skipped": 1}}},
    )
    repo.save_analysis(analysis)
    state = build_workbench_state(repo)
    assert state["dashboard"]["egress"]["policy"] == "intel-only"
    assert state["dashboard"]["egress"]["rdns"]["lookups"] == 2


def test_saved_cited_claims_reach_typed_workbench_dashboard(tmp_path):
    from app.contracts.llm import Citation, CitedReport, ResolvedClaim
    from app.contracts.ui import UiDashboard

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="cited report"))
    report = CitedReport(
        outcome="resolved",
        summary="Observed indicator.",
        claims=[
            ResolvedClaim(
                statement="An indicator was observed.",
                severity="medium",
                confidence="high",
                evidence_ids=["abc123"],
                techniques=[],
                evidence=[Citation(id="abc123", type="ip", value="198.51.100.7", investigate_url="/investigate")],
            )
        ],
        snapshot_id="saved-snapshot",
        prompted_evidence_count=1,
    )
    repo.save_analysis(Analysis(case_id=case_id, session_artifacts={"llm_report": report.model_dump(mode="json")}))

    state = build_workbench_state(repo)
    validated = UiDashboard.model_validate(state["dashboard"])

    assert validated.llm_report.claims[0].evidence_ids == ["abc123"]
    assert validated.llm_report.claims[0].evidence[0].investigate_url == "/investigate"


def test_workbench_maps_saved_analysis_to_prototype_views(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(
        id="case-001",
        title="Saved capture",
        status=CaseStatus.OPEN,
        severity=Severity.LOW,
        tags=["test"],
    )
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-001",
            case_id=case.id,
            pcap_path="/data/example.pcap",
            packet_count=3,
            features={
                "flows": [
                    {
                        "src": "192.168.1.10",
                        "dst": "192.168.1.20",
                        "proto": "tcp",
                        "dport": 443,
                        "count": 3,
                        "pkt_lens": [64, 128, 256],
                        "pkt_times": [1.0, 1.2, 1.8],
                    }
                ],
                "artifacts": {"domains": ["example.test"]},
            },
            report="Saved report",
            attack_mapping={"techniques": [], "overall_severity": "low"},
            session_artifacts={"pipeline_stages": ["Packet parsing"]},
        )
    )

    state = build_workbench_state(repo)

    assert state["analysis_complete"] is True
    assert state["active_case_id"] == case.id
    assert state["dashboard"]["packets"] == 3
    assert state["dashboard"]["flows"] == 1
    assert state["dashboard"]["raw_flows"][0]["protocol"] == "TCP/443"
    assert state["dashboard"]["report"] == "Saved report"
    assert state["cases"][0]["analysis_count"] == 1


def test_workbench_exposes_saved_reverse_dns_name_on_ip_evidence(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-rdns", title="PTR capture")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-rdns",
            case_id=case.id,
            pcap_path="/data/rdns.pcap",
            features={"artifacts": {"ips": ["8.8.8.8"]}},
            session_artifacts={"rdns_map": {"8.8.8.8": "dns.google"}},
        )
    )

    evidence = build_workbench_state(repo)["dashboard"]["evidence"]

    assert evidence[0]["value"] == "8.8.8.8"
    assert evidence[0]["hostname"] == "dns.google"


def test_workbench_serializes_live_stage_progress(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Live run"))
    job_id = repo.create_job(Job(case_id="case-001", pcap_path="/data/live.pcap"))
    repo.update_job_status(job_id, JobStatus.RUNNING)
    repo.update_job_progress(job_id, "Parsing Packets", 2, 10, 45, "Reading packet 450 of 1000")

    job = build_workbench_state(repo)["jobs"][0]

    assert job["progress"] == 24
    assert job["completed_stages"] == 2
    assert job["stage_progress"] == 45
    assert job["stage_message"] == "Reading packet 450 of 1000"
    # A running job has no recorded stages yet. Its run settings prove only that no AI report was requested.
    assert job["stages"] is None
    assert job["skip_reasons"] == {"llm": "disabled"}


_DETECTOR_STAGES = ["pcap_count", "pyshark_pass", "zeek", "dns_analysis", "tls_certs", "beacon", "carve"]


def _finished_job(repo, job_id, options, *, stages, warnings=(), policy="offline"):
    repo.create_job(
        Job(id=job_id, case_id="case-001", pcap_path=f"/data/{job_id}.pcap", options_json=json.dumps(options))
    )
    repo.update_job_status(job_id, JobStatus.RUNNING)
    result = {
        "schema_version": 1,
        "kind": "analysis",
        "stages_run": list(stages),
        "warnings": list(warnings),
        "capture_metrics": {"egress": {"policy": policy}},
        "dns_analysis": {"queries": [{"name": f"host{index}.example"} for index in range(50)]},
    }
    assert repo.complete_job(job_id, json.dumps(result).encode("utf-8"))


def test_finished_jobs_carry_the_recorded_stages_and_why_the_rest_were_skipped(tmp_path):
    from app.contracts.ui import UiJob

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Skipped stages"))
    # The walk's case: Offline policy, no AI report requested. The job still reports 10/10 progress steps.
    # The upload route stores osint_enabled as "requested and allowed by the policy", so Offline writes False.
    _finished_job(
        repo,
        "job-offline",
        {"egress_policy": "offline", "osint_enabled": False, "llm_enabled": False},
        stages=[*_DETECTOR_STAGES, "yara_scan"],
    )
    _finished_job(
        repo,
        "job-unconfigured",
        {"egress_policy": "full", "osint_enabled": True, "llm_enabled": True},
        stages=[*_DETECTOR_STAGES, "yara_scan_skipped"],
        warnings=["osint_not_configured", "llm_not_configured"],
        policy="full",
    )
    _finished_job(
        repo,
        "job-blocked",
        {"egress_policy": "intel-only", "osint_enabled": False, "llm_enabled": True, "do_yara": False},
        stages=[*_DETECTOR_STAGES, "yara_scan_skipped"],
        warnings=["cloud_llm_blocked_by_egress_policy", "beacon_failed"],
        policy="intel-only",
    )
    _finished_job(
        repo,
        "job-complete",
        {"egress_policy": "full", "osint_enabled": True, "llm_enabled": True},
        stages=[*_DETECTOR_STAGES, "yara_scan", "osint", "llm"],
        policy="full",
    )
    _finished_job(
        repo,
        "job-settings-changed",
        {"egress_policy": "full", "osint_enabled": True, "llm_enabled": True},
        stages=[*_DETECTOR_STAGES, "yara_scan", "osint"],
        warnings=["llm_snapshot_mismatch"],
        policy="full",
    )
    _finished_job(
        repo,
        "job-no-zeek",
        {"egress_policy": "offline", "osint_enabled": False, "llm_enabled": False, "do_zeek": False},
        stages=["pcap_count", "pyshark_pass", "beacon", "carve", "yara_scan"],
    )

    jobs = {job["id"]: job for job in build_workbench_state(repo)["jobs"]}

    offline = jobs["job-offline"]
    assert offline["completed_stages"] == offline["total_stages"] == 10
    assert offline["stages"] == [*_DETECTOR_STAGES, "yara_scan"]
    assert offline["skip_reasons"] == {"osint": "offline", "llm": "disabled"}
    # A missing model or API key is "not configured"; it is not reported as a missing model.
    assert jobs["job-unconfigured"]["skip_reasons"] == {
        "yara_scan": "nothing_to_scan",
        "osint": "not_configured",
        "llm": "not_configured",
    }
    # Queued LLM settings that no longer match the trusted configuration need a different remedy.
    assert jobs["job-settings-changed"]["skip_reasons"] == {"llm": "settings_unavailable"}
    # DNS and TLS analysis read Zeek's logs, so turning Zeek off skips them for the same reason.
    assert jobs["job-no-zeek"]["skip_reasons"] == {
        "zeek": "disabled",
        "dns_analysis": "disabled",
        "tls_certs": "disabled",
        "osint": "offline",
        "llm": "disabled",
    }
    blocked = jobs["job-blocked"]
    assert blocked["stages"] == [*_DETECTOR_STAGES, "yara_scan_skipped"]
    # A failure warning names no reason for a stage that still recorded a result.
    assert blocked["skip_reasons"] == {"yara_scan": "disabled", "osint": "disabled", "llm": "egress_policy"}
    assert jobs["job-complete"]["skip_reasons"] == {}
    for job in jobs.values():
        UiJob.model_validate(job)


def test_finished_jobs_read_legacy_gzip_results_and_leave_only_unreadable_ones_unrecorded(tmp_path):
    import gzip

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Legacy results"))
    for job_id in ("job-legacy", "job-corrupt", "job-legacy-report", "job-current"):
        _finished_job(repo, job_id, {"llm_enabled": True}, stages=_DETECTOR_STAGES)
    legacy = {
        "stages_run": [*_DETECTOR_STAGES, "yara_scan"],
        "warnings": ["llm_failed"],
        "capture_metrics": {"egress": {"policy": "offline"}},
    }
    # A report-only retry from before its own LLM outcome was tracked: its stage list is the analysis's.
    legacy_report = {"kind": "llm_report", "stages_run": [*_DETECTOR_STAGES, "yara_scan", "llm"], "warnings": []}
    conn = repo._get_conn()
    try:
        for job_id, blob in (
            ("job-legacy", gzip.compress(json.dumps(legacy).encode("utf-8"))),
            ("job-corrupt", b"\x1f\x8b not a gzip stream"),
            ("job-legacy-report", json.dumps(legacy_report).encode("utf-8")),
        ):
            conn.execute("UPDATE jobs SET result_json=? WHERE id=?", (blob, job_id))
        conn.commit()
    finally:
        conn.close()

    jobs = {job["id"]: job for job in build_workbench_state(repo)["jobs"]}

    # The bounded job-result decoder recovers what an older version saved compressed.
    assert jobs["job-legacy"]["stages"] == [*_DETECTOR_STAGES, "yara_scan"]
    assert jobs["job-legacy"]["skip_reasons"] == {"osint": "offline", "llm": "failed"}
    # Only a result that cannot be read stays unrecorded.
    assert jobs["job-corrupt"]["stages"] is None
    assert jobs["job-corrupt"]["skip_reasons"] == {}
    # The old report retry keeps its analysis's coverage, but not the copied "llm": it holds no narrative of its own,
    # and with no saved analysis to compare its warnings with, it claims no LLM outcome either.
    assert jobs["job-legacy-report"]["stages"] == [*_DETECTOR_STAGES, "yara_scan"]
    assert jobs["job-legacy-report"]["skip_reasons"] == {}
    assert jobs["job-current"]["stages"] == _DETECTOR_STAGES


def test_a_malformed_analysis_reference_leaves_only_that_job_without_its_analysis(tmp_path):
    import gzip

    import app.web.state as state
    from app.web.state import serialize_jobs

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Malformed references"))
    coverage = [*_DETECTOR_STAGES, "yara_scan", "osint"]
    # The analysis a well-formed old retry names: it had no warnings when the retry copied them.
    repo.save_analysis(
        Analysis(
            id="analysis-ok",
            case_id="case-001",
            pcap_path="/data/capture.pcap",
            session_artifacts={"pipeline_stages": [*coverage, "llm"], "pipeline_warnings": []},
        )
    )
    job_ids = ("job-array-id", "job-object-id", "job-gzip-array-id", "job-agent-array-id", "job-valid-report")
    for job_id in (*job_ids, "job-current"):
        _finished_job(repo, job_id, {"llm_enabled": True}, stages=_DETECTOR_STAGES)
    # Old report-only retries copied the analysis's stage list; this one reached the provider and failed.
    old_report = {
        "kind": "llm_report",
        "stages_run": [*coverage, "llm"],
        "warnings": ["llm_failed"],
        "capture_metrics": {"egress": {"policy": "full", "llm": {"attempted": True, "blocked": False}}},
    }
    missing_key = old_report | {
        "analysis_id": "analysis-ok",
        "warnings": ["llm_not_configured"],
        "capture_metrics": {"egress": {"policy": "full", "llm": {"attempted": False, "blocked": False}}},
    }
    results = {
        "job-array-id": json.dumps(old_report | {"analysis_id": ["analysis-ok", "analysis-other"]}).encode("utf-8"),
        "job-object-id": json.dumps(
            old_report | {"analysis_id": {"id": "analysis-ok"}, "summary_narrative": "# Regenerated report"}
        ).encode("utf-8"),
        "job-gzip-array-id": gzip.compress(json.dumps(old_report | {"analysis_id": [7]}).encode("utf-8")),
        "job-agent-array-id": json.dumps({"schema_version": 1, "analysis_id": ["analysis-ok"]}).encode("utf-8"),
        "job-valid-report": json.dumps(missing_key).encode("utf-8"),
    }
    conn = repo._get_conn()
    try:
        conn.executemany("UPDATE jobs SET result_json=? WHERE id=?", [(raw, job_id) for job_id, raw in results.items()])
        conn.commit()
    finally:
        conn.close()

    polled = {job["id"]: job for job in serialize_jobs(repo)}
    # Read again, not from the cache of terminal outcomes: bootstrap uses the same serializer.
    with state._JOB_STAGE_CACHE_LOCK:
        state._JOB_STAGE_CACHE.clear()
    bootstrapped = {job["id"]: job for job in build_workbench_state(repo)["jobs"]}

    for jobs in (polled, bootstrapped):
        # An array or object ID names no analysis. The receipt's own evidence still counts: attempted=true and no
        # narrative is a failed call, and a narrative of its own is a generated report.
        for job_id in ("job-array-id", "job-gzip-array-id"):
            assert (jobs[job_id]["stages"], jobs[job_id]["skip_reasons"]) == (coverage, {"llm": "failed"})
        assert (jobs["job-object-id"]["stages"], jobs["job-object-id"]["skip_reasons"]) == ([*coverage, "llm"], {})
        # An agent receipt with no stage list of its own and an unusable analysis ID has no record.
        assert jobs["job-agent-array-id"]["stages"] is None
        # Every other job in the batch is still read.
        assert jobs["job-valid-report"]["stages"] == coverage
        assert jobs["job-valid-report"]["skip_reasons"] == {"llm": "not_configured"}
        assert jobs["job-current"]["stages"] == _DETECTOR_STAGES


def test_a_poll_holds_one_compressed_legacy_result_at_a_time(tmp_path, monkeypatch):
    import gzip
    import itertools
    import os
    import tracemalloc

    import app.database.job_store as job_store

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Legacy results"))
    legacy_ids = [f"job-legacy-{index:02d}" for index in range(32)]
    current_ids = [f"job-current-{index}" for index in range(4)]
    for job_id in [*legacy_ids, *current_ids]:
        _finished_job(repo, job_id, {"llm_enabled": False}, stages=_DETECTOR_STAGES)
    # Random hex does not compress well, so each stored result is about 16 KB.
    blobs = {
        job_id: gzip.compress(
            json.dumps(
                {
                    "stages_run": [*_DETECTOR_STAGES, "yara_scan"],
                    "warnings": [],
                    "capture_metrics": {"egress": {"policy": "offline"}},
                    "zeek_file_hashes": [os.urandom(13_500).hex()],
                }
            ).encode("utf-8")
        )
        for job_id in legacy_ids
    }
    blob_size = max(len(blob) for blob in blobs.values())
    assert 15_000 < blob_size < 17_000
    conn = repo._get_conn()
    try:
        conn.executemany("UPDATE jobs SET result_json=? WHERE id=?", [(blob, job_id) for job_id, blob in blobs.items()])
        conn.commit()
    finally:
        conn.close()
    del blobs
    held_at_decode: list[int] = []
    decode = job_store.decode_blob

    def measured_decode(kind, raw, **kwargs):
        held_at_decode.append(tracemalloc.get_traced_memory()[0] - baseline)
        return decode(kind, raw, **kwargs)

    monkeypatch.setattr(job_store, "decode_blob", measured_decode)
    # A line tracer (coverage under make verify) builds a frame object for every call and records
    # each newly run line while the poll is measured. That memory is the tracer's, not the poll's,
    # so the tracer is paused for the measured call and the bound below stays the product's own.
    tracer = sys.gettrace()
    sys.settrace(None)
    tracemalloc.start()
    try:
        baseline = tracemalloc.get_traced_memory()[0]
        records = repo.job_stage_records([*legacy_ids, *current_ids])
    finally:
        tracemalloc.stop()
        sys.settrace(tracer)

    # Every legacy result went through the bounded decoder, and the mixed batch keeps its coverage.
    assert len(held_at_decode) == len(legacy_ids)
    assert {job_id: records[job_id]["stages"] for job_id in legacy_ids} == dict.fromkeys(
        legacy_ids, [*_DETECTOR_STAGES, "yara_scan"]
    )
    assert {job_id: records[job_id]["stages"] for job_id in current_ids} == dict.fromkeys(current_ids, _DETECTOR_STAGES)
    # The first decode starts with one compressed result held, not the whole batch of 32.
    assert held_at_decode[0] < 2 * blob_size
    # Between decodes the poll keeps only each job's small stage record, never another compressed result.
    assert max(later - earlier for earlier, later in itertools.pairwise(held_at_decode)) < blob_size // 4


def test_agent_job_reads_its_stages_from_the_analysis_its_receipt_names(tmp_path):
    from app.agents.spool import completion_receipt
    from app.database.models import JobKind

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Agent capture"))
    # Agent runs never request OSINT or a report; the policy comes from the analysis's egress receipt.
    options = {"osint_enabled": False, "llm_enabled": False}
    repo.create_job(
        Job(
            id="job-agent",
            case_id="case-001",
            pcap_path="/data/agent.pcap",
            kind=JobKind.AGENT_ANALYSIS,
            options_json=json.dumps(options),
        )
    )
    repo.update_job_status("job-agent", JobStatus.RUNNING)
    recorded = [*_DETECTOR_STAGES, "yara_scan"]
    egress = {"policy": "offline"}
    repo.save_analysis(
        Analysis(
            id="job-agent_analysis",
            case_id="case-001",
            pcap_path="/data/agent.pcap",
            capture_metrics={"egress": egress},
            session_artifacts={
                "pipeline_stages": recorded,
                "pipeline_warnings": [],
                "evidence_provenance": {"egress": egress},
            },
        ),
        complete_job=("job-agent", completion_receipt("job-agent", "case-001")),
    )

    state = build_workbench_state(repo)
    job = next(job for job in state["jobs"] if job["id"] == "job-agent")

    assert job["status"] == "done"
    # The receipt names the analysis; the stages are saved on the analysis, as the Dashboard reads them.
    assert "stages_run" not in json.loads(repo.get_job("job-agent").result_json)
    assert state["dashboard"]["stages"] == job["stages"] == recorded
    assert job["skip_reasons"] == {"osint": "offline", "llm": "disabled"}


def test_active_and_stopped_jobs_carry_the_skips_their_run_settings_prove(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-001", title="Live run"))
    skipping = {"egress_policy": "offline", "osint_enabled": False, "llm_enabled": False, "do_yara": False}
    full = {"egress_policy": "full", "osint_enabled": True, "llm_enabled": True}
    for job_id, options in (("job-running", skipping), ("job-failed", skipping), ("job-full", full)):
        repo.create_job(
            Job(id=job_id, case_id="case-001", pcap_path=f"/data/{job_id}.pcap", options_json=json.dumps(options))
        )
        repo.update_job_status(job_id, JobStatus.RUNNING)
    repo.update_job_progress("job-running", "LLM report", 9, 10, 5, "Generating the saved threat narrative")
    repo.update_job_progress("job-failed", "LLM report", 9, 10, 5, None)
    assert repo.fail_job_if_active("job-failed", "pipeline_error", "Analysis failed")

    jobs = {job["id"]: job for job in build_workbench_state(repo)["jobs"]}

    # YARA off, Offline OSINT and no AI report are proven by the run settings before the run records anything.
    for job_id in ("job-running", "job-failed"):
        assert jobs[job_id]["stages"] is None
        assert jobs[job_id]["skip_reasons"] == {"yara_scan": "disabled", "osint": "offline", "llm": "disabled"}
    # Settings that leave every stage on prove nothing, so the progress checklist is left as it was.
    assert jobs["job-full"]["skip_reasons"] == {}


def test_sankey_keeps_bidirectional_endpoints_in_separate_layers():
    graph = _sankey(
        [
            {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "tcp", "dport": 443, "count": 5},
            {"src": "10.0.0.2", "dst": "10.0.0.1", "proto": "tcp", "dport": 443, "count": 4},
        ]
    )

    layers = {(node["layer"], node["name"]) for node in graph["nodes"]}
    assert ("source", "10.0.0.1") in layers
    assert ("destination", "10.0.0.1") in layers
    assert all(link["source"] != link["target"] for link in graph["links"])


def test_map_flows_preserve_continent_and_filter_slices(monkeypatch):
    monkeypatch.setattr(
        "app.web.state.GeoIP.lookup",
        lambda ip: {
            "ip": ip,
            "country": "Taiwan",
            "city": "Taipei",
            "continent": "Asia",
            "lat": 25.033,
            "lon": 121.5654,
        },
    )

    mapped = _map_flows(
        [
            {
                "src": "192.168.1.10",
                "dst": "8.8.8.8",
                "proto": "udp",
                "count": 4,
                "pkt_lens": [64, 64, 64, 64],
                "first_ts": 60,
            }
        ],
        {},
    )

    assert mapped[0]["continent"] == "Asia"
    assert mapped[0]["country"] == "Taiwan"
    assert mapped[0]["city"] == "Taipei"
    assert mapped[0]["byte_count"] == 256
    assert mapped[0]["traffic_slices"] == [
        {"protocol": "UDP", "time": "00:01", "packets": 4, "bytes": 256, "ts": "1970-01-01T00:01:00Z"}
    ]


def test_capture_statistics_prefer_scalar_bytes_and_keep_file_bytes_distinct(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-stats", title="Stats")
    repo.create_case(case)
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"pcap-file")
    repo.save_analysis(
        Analysis(
            id="analysis-stats",
            case_id=case.id,
            pcap_path=str(capture),
            packet_count=5,
            capture_metrics={"packet_count": 5, "first_seen": "1970-01-01T00:00:05+00:00", "last_seen": 40},
            features={
                "flows": [
                    {
                        "src": "10.0.0.1",
                        "dst": "8.8.8.8",
                        "proto": "tcp",
                        "count": 3,
                        "bytes": 900,
                        "pkt_lens": [50],
                        "pkt_times": [20, 10, 30],
                    },
                    {
                        "src": "8.8.8.8",
                        "dst": "10.0.0.1",
                        "proto": "udp",
                        "count": 2,
                        "bytes": 100,
                        "pkt_times": [15, 25],
                    },
                ]
            },
        )
    )

    dashboard = build_workbench_state(repo)["dashboard"]

    assert dashboard["capture_summary"] == {
        "packet_count": 5,
        "flow_count": 2,
        "endpoint_count": 2,
        "parsed_traffic_bytes": 1000,
        "parsed_packet_count": 5,
        "capture_file_bytes": 9,
        "first_seen": 5.0,
        "last_seen": 40.0,
        "duration_seconds": 35.0,
        "byte_coverage": "complete",
    }
    assert dashboard["protocol_distribution"] == [
        {"name": "TCP", "bytes": 900, "packets": 3, "flow_count": 1, "percent": 90.0},
        {"name": "UDP", "bytes": 100, "packets": 2, "flow_count": 1, "percent": 10.0},
    ]
    assert dashboard["endpoint_ranking"][0] == {
        "ip": "10.0.0.1",
        "bytes": 1000,
        "packets": 5,
        "flow_count": 2,
        "sent_bytes": 900,
        "received_bytes": 100,
    }


def test_capture_stats_mark_packet_samples_partial_and_missing_file_null(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-partial", title="Partial")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-partial",
            case_id=case.id,
            pcap_path=str(tmp_path / "missing.pcap"),
            packet_count=3,
            features={"flows": [{"src": "not-an-ip", "dst": "10.0.0.1", "count": 3, "pkt_lens": [10, 20, 30]}]},
        )
    )

    summary = build_workbench_state(repo)["dashboard"]["capture_summary"]

    assert summary["parsed_traffic_bytes"] == 60
    assert summary["byte_coverage"] == "partial"
    assert summary["capture_file_bytes"] is None
    assert summary["endpoint_count"] == 1
    assert all(row["ip"] != "not-an-ip" for row in build_workbench_state(repo)["dashboard"]["endpoint_ranking"])


def test_capture_summary_rejects_non_files_and_requires_exact_known_packet_count(tmp_path):
    flow = {"src": "10.0.0.1", "dst": "8.8.8.8", "count": 3, "bytes": 100}

    empty_path = _capture_summary(Analysis(packet_count=0, pcap_path=""), [flow])
    directory_path = _capture_summary(Analysis(packet_count=3, pcap_path=str(tmp_path)), [flow])
    inconsistent_count = _capture_summary(Analysis(packet_count=2), [flow])

    assert empty_path["capture_file_bytes"] is None
    assert directory_path["capture_file_bytes"] is None
    assert empty_path["byte_coverage"] == "partial"
    assert inconsistent_count["byte_coverage"] == "partial"


def test_capture_summary_prefers_positive_analysis_packet_count_over_zero_metric():
    summary = _capture_summary(
        Analysis(packet_count=3, capture_metrics={"packet_count": 0}),
        [{"src": "10.0.0.1", "dst": "8.8.8.8", "count": 3, "bytes": 100}],
    )

    assert summary["packet_count"] == 3
    assert summary["byte_coverage"] == "complete"


def test_traffic_replay_sorts_samples_aligns_lengths_and_classifies_scopes(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-replay", title="Replay")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-replay",
            case_id=case.id,
            packet_count=5,
            features={
                "flows": [
                    {
                        "src": "10.0.0.1",
                        "dst": "8.8.8.8",
                        "proto": "tcp",
                        "count": 3,
                        "pkt_lens": [100, 200],
                        "pkt_times": [3, "bad", 1],
                    },
                    {
                        "src": "192.0.2.1",
                        "dst": "fc00::1",
                        "proto": "udp",
                        "count": 1,
                        "pkt_times": [2],
                    },
                    {"src": "::1", "dst": "fc00::2", "proto": "icmp", "count": 1, "pkt_times": [4]},
                ]
            },
        )
    )

    replay = build_workbench_state(repo)["dashboard"]["traffic_replay"]

    assert [event["timestamp"] for event in replay["events"]] == [1.0, 2.0, 3.0, 4.0]
    assert [event["sampled_length"] for event in replay["events"]] == [None, None, 100, None]
    assert replay["events"][0]["src_scope"] == "internal"
    assert replay["events"][0]["dst_scope"] == "external"
    assert replay["events"][1]["src_scope"] == "special"
    assert replay["events"][1]["dst_scope"] == "internal"
    assert replay["events"][3]["src_scope"] == "internal"
    assert replay["events"][3]["dst_scope"] == "internal"
    assert replay["coverage"] == "sampled"


def test_traffic_replay_downsamples_globally_and_keeps_late_event(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-cap", title="Replay cap")
    repo.create_case(case)
    times = list(range(2_001))
    repo.save_analysis(
        Analysis(
            id="analysis-cap",
            case_id=case.id,
            packet_count=len(times),
            features={"flows": [{"src": "ff02::1", "dst": "8.8.8.8", "count": len(times), "pkt_times": times}]},
        )
    )

    replay = build_workbench_state(repo)["dashboard"]["traffic_replay"]

    assert replay["sampled_event_count"] == 2_001
    assert replay["returned_event_count"] == 2_000
    assert replay["truncated"] is True
    assert replay["events"][0]["timestamp"] == 0.0
    assert replay["events"][-1]["timestamp"] == 2_000.0
    assert replay["events"][0]["src_scope"] == "special"


def test_traffic_replay_downsampling_retains_sparse_middle_and_late_events(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-skew", title="Skewed replay")
    repo.create_case(case)
    times = list(range(2_001)) + [500_000, 1_000_000]
    repo.save_analysis(
        Analysis(
            id="analysis-skew",
            case_id=case.id,
            packet_count=len(times),
            features={"flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "count": len(times), "pkt_times": times}]},
        )
    )

    replay_events = build_workbench_state(repo)["dashboard"]["traffic_replay"]["events"]
    returned_times = {event["timestamp"] for event in replay_events}

    assert 500_000.0 in returned_times
    assert 1_000_000.0 in returned_times


def test_traffic_replay_ignores_malformed_sample_shapes(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-malformed", title="Malformed samples")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-malformed",
            case_id=case.id,
            features={"flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "count": 2, "pkt_times": 5, "pkt_lens": {}}]},
        )
    )

    replay = build_workbench_state(repo)["dashboard"]["traffic_replay"]

    assert replay["events"] == []
    assert replay["coverage"] == "unavailable"


def test_traffic_replay_needs_full_capture_count_for_complete_coverage(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-replay-partial", title="Partial replay")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-replay-partial",
            case_id=case.id,
            packet_count=3,
            features={"flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "count": 2, "pkt_times": [1, 2]}]},
        )
    )

    replay = build_workbench_state(repo)["dashboard"]["traffic_replay"]

    assert replay["represented_packet_count"] == replay["sampled_event_count"] == 2
    assert replay["total_packet_count"] == 3
    assert replay["coverage"] == "sampled"


def test_traffic_replay_represents_only_flows_with_valid_timestamp_evidence(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-sampled-only", title="Sampled flows")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-sampled-only",
            case_id=case.id,
            packet_count=6,
            features={
                "flows": [
                    {"src": "10.0.0.1", "dst": "8.8.8.8", "count": 2, "pkt_times": [1, 2]},
                    {"src": "10.0.0.2", "dst": "8.8.4.4", "count": 3, "pkt_times": ["bad", None]},
                    {"src": "10.0.0.3", "dst": "1.1.1.1", "count": 1},
                ]
            },
        )
    )

    replay = build_workbench_state(repo)["dashboard"]["traffic_replay"]

    assert replay["represented_packet_count"] == 2
    assert replay["sampled_event_count"] == 2
    assert replay["sampled_flow_count"] == 1
    assert replay["total_flow_count"] == 3
    assert replay["total_packet_count"] == 6
    assert replay["coverage"] == "sampled"


def test_endpoint_statistics_canonicalize_equivalent_ipv6_spelling(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case = Case(id="case-ipv6", title="IPv6")
    repo.create_case(case)
    repo.save_analysis(
        Analysis(
            id="analysis-ipv6",
            case_id=case.id,
            packet_count=2,
            features={
                "flows": [
                    {"src": "2001:db8:0:0:0:0:0:1", "dst": "8.8.8.8", "count": 1, "bytes": 10},
                    {"src": "2001:db8::1", "dst": "8.8.8.8", "count": 1, "bytes": 20},
                ]
            },
        )
    )

    dashboard = build_workbench_state(repo)["dashboard"]

    assert dashboard["capture_summary"]["endpoint_count"] == 2
    assert dashboard["endpoint_ranking"][0]["ip"] == "2001:db8::1"
    assert dashboard["endpoint_ranking"][0]["bytes"] == 30


def test_critical_ioc_after_preview_boundary_affects_full_dashboard_risk():
    from app.database.models import IOC, Analysis, IOCType, Severity
    from app.web.state import _dashboard_state

    analysis = Analysis(features={"flows": []})
    analysis.iocs = [IOC(ioc_type=IOCType.IP, value=f"192.0.2.{i}", severity=Severity.LOW) for i in range(100)]
    analysis.iocs.append(IOC(ioc_type=IOCType.DOMAIN, value="critical.invalid", severity=Severity.CRITICAL))
    result = _dashboard_state(analysis)
    assert result["alerts"] == 1 and result["risk"] == "HIGH"
    assert result["evidence_total"] == 101
    assert result["evidence"][0]["value"] == "critical.invalid"


def test_saved_timeline_uses_numeric_workbench_chart_contract(tmp_path):
    from datetime import datetime, timedelta

    from app.analysis.narrator import TimelineEvent

    capture_start = datetime(2026, 1, 2, tzinfo=UTC)
    events = [
        TimelineEvent(capture_start + timedelta(minutes=2), "c2_beacon", "Beacon", "critical"),
        TimelineEvent(capture_start + timedelta(minutes=1), "dns_query", "Query", "info"),
        TimelineEvent("", "yara_match", "Untimed match", "high", time_observed=False),
    ]
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="chart-case", title="Chart case"))
    repo.save_analysis(
        Analysis(
            id="chart-analysis",
            case_id="chart-case",
            features={
                "flows": [{"src": "10.0.0.1", "dst": "8.8.8.8", "count": 2, "first_ts": capture_start.timestamp()}]
            },
            attack_timeline=[event.to_dict() for event in events],
        )
    )

    chart_rows = build_workbench_state(repo)["dashboard"]["attack_timeline"]

    assert [row["time"] for row in chart_rows] == [1, 2]
    assert [row["severity"] for row in chart_rows] == [0, 4]
    assert all(isinstance(row["size"], (int, float)) and row["size"] > 0 for row in chart_rows)
    assert [row["event_type"] for row in chart_rows] == ["dns_query", "c2_beacon"]
    # The persisted report source keeps canonical event data, including untimed evidence.
    assert repo.get_case("chart-case").analyses[0].attack_timeline == [event.to_dict() for event in events]


def test_bootstrap_reuses_dashboard_and_refreshes_after_external_write(tmp_path, monkeypatch):
    from app.web import state

    path = str(tmp_path / "cached.db")
    repo = CaseRepository(path)
    writer = CaseRepository(path)
    repo.create_case(Case(id="cache", title="Cache"))
    analysis = Analysis(id="saved", case_id="cache", report="first")
    repo.save_analysis(analysis)
    original = state._dashboard_state
    calls = []

    def count(value):
        calls.append(value.id)
        return original(value)

    monkeypatch.setattr(state, "_dashboard_state", count)
    first = build_workbench_state(repo)
    second = build_workbench_state(repo)
    assert first == second
    assert calls == ["saved"]
    analysis.report = "updated"
    writer.save_analysis(analysis)
    assert build_workbench_state(repo)["dashboard"]["report"] == "updated"
    assert calls == ["saved", "saved"]


def test_saved_packet_charts_are_versioned_and_legacy_rows_recompute(tmp_path):
    from app.contracts.blobs import encode_blob

    repo = CaseRepository(str(tmp_path / "charts.db"))
    repo.create_case(Case(id="charts", title="Charts"))
    analysis = Analysis(
        id="capture",
        case_id="charts",
        features={"flows": [{"src": "10.0.0.1", "dst": "10.0.0.2", "pkt_lens": [60, 90], "pkt_times": [10, 12]}]},
    )
    repo.save_analysis(analysis)
    saved = repo.get_analysis(analysis.id)
    assert saved.bootstrap_charts["schema_version"] == 2
    expected = build_workbench_state(repo)["dashboard"]
    assert sum(row["count"] for row in expected["packet_sizes"]) == 2
    assert expected["heatmap_window"] == {"start_offset_seconds": 0.0, "span_seconds": 2.0}
    # Version 1 blobs carry no sampled window; they are rebuilt from the saved flows.
    version_one = {key: saved.bootstrap_charts[key] for key in ("packet_sizes", "inter_arrivals", "heatmap")}
    for legacy in (
        analysis.features,
        analysis.features | {"_bootstrap_charts": {"schema_version": 0}},
        analysis.features | {"_bootstrap_charts": version_one | {"schema_version": 1}},
    ):
        with closing(repo._get_conn()) as conn, conn:
            conn.execute(
                "UPDATE analyses SET features_json=? WHERE id=?",
                (encode_blob("features", legacy, gzip_bytes=True), analysis.id),
            )
        fresh = build_workbench_state(repo)["dashboard"]
        for field in ("packet_sizes", "inter_arrivals", "heatmap", "heatmap_window"):
            assert fresh[field] == expected[field]


def _long_single_flow(packets=20_000, seconds=600.0, start=1_000.0):
    """One flow of evenly spaced packets whose saved samples stop at MAX_FLOW_SAMPLES, as the parser keeps them."""
    from app import config as C

    times = [start + index * seconds / (packets - 1) for index in range(packets)]
    sampled = times[: C.MAX_FLOW_SAMPLES]
    return {
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "proto": "TCP",
        "count": packets,
        "first_ts": times[0],
        "last_ts": times[-1],
        "pkt_times": sampled,
        "pkt_lens": [100] * len(sampled),
    }


def test_heatmap_window_covers_sampled_packets_not_the_whole_capture():
    from app.contracts.bootstrap import packet_sample_charts

    charts = packet_sample_charts([_long_single_flow()])
    assert len(charts["heatmap"]) == 48
    assert charts["heatmap_start"] == 1_000.0
    # 5,000 of 20,000 packets over 600 s: the buckets cover about the first 150 s, not 600 s.
    assert charts["heatmap_span_seconds"] == pytest.approx(4_999 * 600 / 19_999)


def test_dashboard_sends_the_sampled_heatmap_window(tmp_path):
    repo = CaseRepository(str(tmp_path / "window.db"))
    repo.create_case(Case(id="window", title="Window"))
    flow = _long_single_flow()
    late = {"src": "10.0.0.3", "dst": "10.0.0.4", "first_ts": 990.0, "last_ts": 995.0}
    repo.save_analysis(Analysis(id="long", case_id="window", features={"flows": [flow, late]}))
    dashboard = build_workbench_state(repo)["dashboard"]
    assert dashboard["capture_summary"]["duration_seconds"] == 610.0
    # A flow with no samples starts the capture 10 s before the sampled window.
    assert dashboard["heatmap_window"] == {"start_offset_seconds": 10.0, "span_seconds": 149.977}


def test_heatmap_window_matches_capture_when_samples_reach_the_end(tmp_path):
    repo = CaseRepository(str(tmp_path / "full.db"))
    repo.create_case(Case(id="full", title="Full"))
    flow = _long_single_flow(packets=4_000)
    repo.save_analysis(Analysis(id="short", case_id="full", features={"flows": [flow]}))
    dashboard = build_workbench_state(repo)["dashboard"]
    assert dashboard["heatmap_window"] == {"start_offset_seconds": 0.0, "span_seconds": 600.0}
    assert dashboard["capture_summary"]["duration_seconds"] == 600.0


_VERSION_ONE_CHARTS = {
    "schema_version": 1,
    "packet_sizes": [{"bucket": "60", "count": 1}],
    "inter_arrivals": [],
    "heatmap": [5] + [0] * 47,
}


def test_version_one_charts_are_kept_when_their_samples_are_gone():
    from app.contracts.bootstrap import read_packet_sample_charts

    for flows in ([], [{"src": "10.0.0.1", "dst": "10.0.0.2", "first_ts": 1_000.0, "last_ts": 1_600.0}]):
        charts = read_packet_sample_charts(dict(_VERSION_ONE_CHARTS), flows)
        for field in ("packet_sizes", "inter_arrivals", "heatmap"):
            assert charts[field] == _VERSION_ONE_CHARTS[field]
        # Nothing says which time the buckets cover, so the heatmap gets neutral bucket labels.
        assert charts["heatmap_start"] is None
        assert charts["heatmap_span_seconds"] is None


def test_version_one_charts_are_rebuilt_with_the_window_when_samples_exist():
    from app.contracts.bootstrap import BOOTSTRAP_CHART_VERSION, read_packet_sample_charts

    charts = read_packet_sample_charts(dict(_VERSION_ONE_CHARTS), [_long_single_flow()])
    assert charts["schema_version"] == BOOTSTRAP_CHART_VERSION
    assert charts["heatmap_start"] == 1_000.0
    assert charts["heatmap_span_seconds"] == pytest.approx(4_999 * 600 / 19_999)
    assert sum(row["count"] for row in charts["packet_sizes"]) == 5_000


def test_saved_version_one_heatmap_without_samples_reaches_the_dashboard_unlabelled(tmp_path):
    from app.contracts.blobs import encode_blob

    repo = CaseRepository(str(tmp_path / "legacy.db"))
    repo.create_case(Case(id="legacy", title="Legacy"))
    bounds = {"src": "10.0.0.1", "dst": "10.0.0.2", "first_ts": 1_000.0, "last_ts": 1_600.0}
    repo.save_analysis(Analysis(id="old", case_id="legacy", features={"flows": [bounds]}))
    legacy = encode_blob("features", {"flows": [bounds], "_bootstrap_charts": _VERSION_ONE_CHARTS}, gzip_bytes=True)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE analyses SET features_json=? WHERE id=?", (legacy, "old"))
    dashboard = build_workbench_state(repo)["dashboard"]
    assert dashboard["heatmap"] == _VERSION_ONE_CHARTS["heatmap"]
    assert dashboard["packet_sizes"] == _VERSION_ONE_CHARTS["packet_sizes"]
    assert dashboard["capture_summary"]["duration_seconds"] == 600.0
    assert dashboard["heatmap_window"] is None


def test_heatmap_window_is_empty_without_samples(tmp_path):
    repo = CaseRepository(str(tmp_path / "none.db"))
    repo.create_case(Case(id="none", title="None"))
    flow = {"src": "10.0.0.1", "dst": "10.0.0.2", "first_ts": 1.0, "last_ts": 9.0}
    repo.save_analysis(Analysis(id="bare", case_id="none", features={"flows": [flow]}))
    dashboard = build_workbench_state(repo)["dashboard"]
    assert dashboard["heatmap"] == []
    assert dashboard["heatmap_window"] is None


def test_detector_alerts_use_active_persisted_reputation_findings(tmp_path):
    from app.detectors.registry import DetectionContext, run_detectors

    repo = CaseRepository(str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="OSINT verdict"))
    analysis = Analysis(
        case_id=case_id,
        features={"artifacts": {"ips": ["203.0.113.9"]}},
        osint={"ips": {"203.0.113.9": {"greynoise": {"classification": "malicious"}}}},
    )
    analysis.findings, analysis.detector_versions = run_detectors(
        DetectionContext(features=analysis.features, osint=analysis.osint)
    )
    analysis.iocs = repo.extract_iocs(analysis)
    repo.save_analysis(analysis)
    dashboard = build_workbench_state(repo)["dashboard"]
    assert dashboard["risk"] == "HIGH"
    assert dashboard["alerts"] == 1
    assert dashboard["finding_counts"] == {"high": 1}
    repo.mark_finding_benign(
        analysis_id=analysis.id,
        finding_id=analysis.findings[0].id,
        scope="finding",
        reason="Expected lab traffic",
        actor="analyst",
    )
    dashboard = build_workbench_state(repo)["dashboard"]
    assert (dashboard["risk"], dashboard["alerts"], dashboard["finding_counts"]) == ("LOW", 0, {})


def test_provider_rows_project_saved_ip_and_domain_answers():
    from app.web.state import _osint_rows

    analysis = Analysis(
        osint={
            "ips": {
                "203.0.113.9": {
                    "ptr": "gateway.example.",
                    "abuseipdb": {"data": {"isp": "Example ISP", "abuseConfidenceScore": 87}},
                    "vt": {"data": {"attributes": {"as_owner": "Example AS", "last_analysis_stats": {"malicious": 4}}}},
                    "shodan": {"_error": "rate limited", "_skipped": True},
                }
            },
            "domains": {
                "quiet.example": {
                    "vt": {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}},
                    "otx": {"_error": "request failed"},
                }
            },
        }
    )
    ip, domain = _osint_rows(analysis)
    assert (ip["verdict"], ip["hostname"], ip["organization"], ip["score"]) == (
        "Malicious",
        "gateway.example",
        "Example AS",
        87,
    )
    assert ip["providers"] == {"VirusTotal": "ok", "AbuseIPDB": "ok", "Shodan": "skipped"}
    assert (domain["kind"], domain["score"], domain["providers"]) == ("Domain", 0, {"VirusTotal": "ok", "OTX": "error"})


def test_evidence_source_and_hash_type_match_workbench_labels(tmp_path):
    import json

    repo = CaseRepository(str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="Batch analysis"))
    analysis = Analysis(
        case_id=case_id, pcap_path="/data/api_uploads/case_2.pcapng", features={"artifacts": {"hashes": ["ab" * 32]}}
    )
    analysis.iocs = repo.extract_iocs(analysis)
    repo.save_analysis(analysis)
    repo.create_job(
        Job(
            case_id=case_id,
            pcap_path=analysis.pcap_path,
            options_json=json.dumps({"display_name": "Office capture.pcapng"}),
        )
    )
    state = build_workbench_state(repo)
    row = state["dashboard"]["evidence"][0]
    assert row["source"] == state["cases"][0]["analyses"][0]["name"] == "Office capture.pcapng"
    assert state["active_capture_name"] == row["source"]
    assert row["type"] == "Hash"


def test_visible_indicator_keeps_reputation_beyond_osint_preview():
    from app.web.state import _dashboard_state

    ip = "192.0.2.103"
    ips = {f"192.0.2.{n}": {"ptr": f"host-{n}.example"} for n in range(1, 103)}
    ips[ip] = {"greynoise": {"classification": "malicious"}}
    analysis = Analysis(features={"artifacts": {"ips": [ip]}}, osint={"ips": ips})
    dashboard = _dashboard_state(analysis)
    assert dashboard["evidence"][0]["value"] == ip
    assert any(row["value"] == ip and row["verdict"] == "Malicious" for row in dashboard["osint_rows"])


@pytest.mark.parametrize("severity", ["medium", "critical"])
def test_dashboard_exposes_highest_active_detector_severity(severity):
    from app.contracts.findings import Finding
    from app.web.state import _dashboard_state

    finding = Finding.create(
        detector="tls_cert_alerts",
        detector_version="1.0.0",
        key={"cert": "review"},
        category="tls",
        severity=severity,
        confidence=0.9,
        title="Certificate alert",
        summary="Saved detector result",
        entities={},
    )
    dashboard = _dashboard_state(Analysis(findings=[finding]))
    assert dashboard["risk"] == severity.upper()
    assert dashboard["finding_counts"] == {severity: 1}


def test_bootstrap_tolerates_malformed_provider_fields(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.detectors.registry import DetectionContext, run_detectors
    from app.web import app as web_app

    repo = CaseRepository(str(tmp_path / "provider.db"))
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    cid = repo.create_case(Case(title="Provider shapes"))
    ips = {
        "192.0.2.1": {
            "vt": {"data": {"attributes": {"as_owner": {"name": "x"}, "last_analysis_stats": {"malicious": 3}}}}
        },
        "192.0.2.2": {"abuseipdb": {"data": {"isp": ["x"], "abuseConfidenceScore": "99"}}},
        "192.0.2.3": {"abuseipdb": {"data": None}, "vt": {"data": {"attributes": {"last_analysis_stats": None}}}},
        "192.0.2.4": {
            "vt": {"data": {"attributes": {"as_owner": "Example AS", "reputation": False}}},
            "abuseipdb": {"data": {"isp": "Example ISP", "abuseConfidenceScore": 0}},
        },
        "192.0.2.5": {"vt": {"data": None}, "abuseipdb": {"data": {"abuseConfidenceScore": True}}},
    }
    analysis = Analysis(case_id=cid, features={"artifacts": {"ips": list(ips)}}, osint={"ips": ips})
    # Save the reviewer's real reputation finding alongside historical provider replies.
    analysis.findings, analysis.detector_versions = run_detectors(
        DetectionContext(features=analysis.features, osint={"ips": {"192.0.2.1": ips["192.0.2.1"]}})
    )
    repo.save_analysis(analysis)
    client = TestClient(web_app.create_app(), base_url="http://localhost", raise_server_exceptions=False)
    response = client.get("/api/ui/bootstrap")
    assert response.status_code == 200
    dashboard = response.json()["dashboard"]
    assert dashboard["risk"] == "HIGH"
    rows = {row["value"]: row for row in dashboard["osint_rows"]}
    assert (rows["192.0.2.1"]["organization"], rows["192.0.2.1"]["score"], rows["192.0.2.1"]["verdict"]) == (
        "No organization data",
        3,
        "Malicious",
    )
    assert (rows["192.0.2.4"]["organization"], rows["192.0.2.4"]["score"]) == ("Example AS", 0)
    for ip in ("192.0.2.2", "192.0.2.3", "192.0.2.5"):
        assert (rows[ip]["organization"], rows[ip]["score"], rows[ip]["verdict"]) == (
            "No organization data",
            None,
            "Observed",
        )


@pytest.mark.parametrize("stage", ["yara", "tls", "beacon"])
def test_disposition_removes_raw_stage_from_verdict(tmp_path, stage):
    from app.detectors.registry import DetectionContext, run_detectors

    repo = CaseRepository(str(tmp_path / "dispositions.db"))
    cid = repo.create_case(Case(title="Detector verdicts"))
    ip = "192.0.2.1"
    yara = (
        {"matched": 1, "results": [{"file": "a.bin", "sha256": "ab" * 32, "matches": [{"rule": "Example"}]}]}
        if stage == "yara"
        else {}
    )
    tls = {"self_signed": 1, "certificate_alerts": [{"type": "self_signed", "dst_ip": ip}]} if stage == "tls" else {}
    beacons = (
        [{"src": ip, "dst": "192.0.2.2", "score": 0.95, "dport": port} for port in range(100, 103)]
        if stage == "beacon"
        else []
    )
    analysis = Analysis(
        case_id=cid,
        features={"artifacts": {"hashes": ["ab" * 32], "ips": [ip]}, "beacon_records": beacons},
        yara_results=yara,
        tls_analysis=tls,
    )
    analysis.findings, analysis.detector_versions = run_detectors(
        DetectionContext(features=analysis.features, yara=yara, tls=tls, beacons=beacons)
    )
    analysis.iocs = repo.extract_iocs(analysis)
    repo.save_analysis(analysis)
    count = len(analysis.findings)
    assert count > 0
    before = build_workbench_state(repo)["dashboard"]
    assert (before["alerts"], before["risk"]) == (count, "HIGH")
    for finding in analysis.findings:
        repo.mark_finding_benign(
            analysis_id=analysis.id, finding_id=finding.id, scope="finding", reason="Expected", actor="analyst"
        )
    after = build_workbench_state(repo)["dashboard"]
    assert (after["risk"], after["alerts"], after["finding_counts"]) == ("LOW", 0, {})
    assert (after["yara_issues"], after["cert_issues"], after["beacons"]) == (
        before["yara_issues"],
        before["cert_issues"],
        before["beacons"],
    )


def test_legacy_verdict_does_not_cite_unsaved_reputation(tmp_path):
    from app.web.state import _dashboard_state

    repo = CaseRepository(str(tmp_path / "legacy.db"))
    cid = repo.create_case(Case(title="Pre-detector capture"))
    ip = "192.0.2.4"
    analysis = Analysis(case_id=cid, osint={"ips": {ip: {"greynoise": {"classification": "malicious"}}}})
    repo.save_analysis(analysis)
    saved = repo.get_analysis(analysis.id)
    assert saved.findings == []
    dashboard = _dashboard_state(saved)
    assert (dashboard["risk"], dashboard["alerts"], dashboard["finding_counts"]) == ("LOW", 0, None)
    assert dashboard["osint_rows"][0]["verdict"] == "Malicious"
    from app.api.routers.cases import _report_inputs
    from app.api.routers.findings import finding_payload

    assert finding_payload(repo, analysis.id)["findings"] == []
    assert _report_inputs(cid, saved)["findings"] is None


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -(10**400), True, "99", {}, []])
def test_invalid_reputation_scores_are_absent(bad):
    from app.web.state import _osint_rows

    (row,) = _osint_rows(
        Analysis(
            osint={
                "domains": {
                    "lab.test": {
                        "vt": {"data": {"attributes": {"last_analysis_stats": {"malicious": bad}, "reputation": bad}}},
                        "abuseipdb": {"data": {"abuseConfidenceScore": bad}},
                    }
                }
            }
        )
    )
    assert (row["score"], row["score_source"], row["verdict"]) == (None, None, "Observed")
