"""The shared finalizer saves equivalent derived evidence for every caller."""

from __future__ import annotations

import copy
import json
import re
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pandas as pd
import pytest
import streamlit as st
from fastapi.testclient import TestClient

from app.database.models import Case, Job, JobKind, JobStatus
from app.database.repository import CaseRepository


@dataclass(frozen=True)
class _ProductionCapture:
    path: Path
    ssl_log: Path
    features: dict
    beacon_records: list[dict]
    ja3: object
    packet_count: int

    def pipeline_result(self, case_id: str):
        from app.pipeline.runner import PipelineResult

        return PipelineResult(
            case_id=case_id,
            packet_count=self.packet_count,
            features=copy.deepcopy(self.features),
            beacon_df_records=copy.deepcopy(self.beacon_records),
            zeek_log_paths={"ssl.log": str(self.ssl_log)},
            stages_run=["pcap_count", "pyshark_pass", "zeek", "beacon"],
            warnings=[],
            duration_seconds=1.5,
        )


@pytest.fixture
def production_capture(tmp_path) -> _ProductionCapture:
    """One production-shaped capture and Zeek TLS record for every save adapter."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import PcapWriter

    from app.pipeline.ja3 import derive_ja3_evidence

    capture = tmp_path / "shared.pcap"
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="10.0.0.1", dst="8.8.8.8")
        / TCP(sport=54321, dport=443, flags="A")
    )
    packet_count = 100
    first_ts = 1_700_000_000
    with PcapWriter(str(capture)) as writer:
        for index in range(packet_count):
            packet.time = first_ts + index
            writer.write(packet)
    ssl_log = tmp_path / "ssl.log"
    ja3_hash = "51c64c77e60f3980eea90869b68c58a8"
    ssl_log.write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "8.8.8.8",
                "id.orig_p": 54321,
                "id.resp_p": 443,
                "server_name": "example.com",
                "ja3": ja3_hash,
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
                "version": "TLSv12",
                "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            }
        )
        + "\n"
    )
    flow = {
        "src": "10.0.0.1",
        "dst": "8.8.8.8",
        "sport": "54321",
        "dport": "443",
        "proto": "TCP",
        "count": packet_count,
        "bytes": len(packet) * packet_count,
        "first_ts": first_ts,
        "last_ts": first_ts + packet_count - 1,
    }
    beacon = {
        "src": "10.0.0.1",
        "dst": "8.8.8.8",
        "dport": "443",
        "score": 0.92,
        "cv": 0.1,
        "pkts": packet_count,
        "first_ts": first_ts,
    }
    return _ProductionCapture(
        path=capture,
        ssl_log=ssl_log,
        features={"flows": [flow], "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": [], "ja3": [ja3_hash]}},
        beacon_records=[beacon],
        ja3=derive_ja3_evidence({"ssl.log": str(ssl_log)}),
        packet_count=packet_count,
    )


def test_finalization_persists_findings_even_without_an_llm(tmp_path):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="offline"))
    beacon = {
        "src": "10.0.0.1",
        "dst": "8.8.8.8",
        "dport": "443",
        "score": 0.92,
        "cv": 0.1,
        "pkts": 100,
        "first_ts": 1_700_000_000,
    }
    flow = {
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
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="a" * 64,
        packet_count=100,
        features={"flows": [flow], "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[beacon],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pyshark_pass", "beacon"],
        warnings=[],
        duration_seconds=1.5,
        report="",
        provenance={"egress": {"policy": "offline"}},
        rdns_map={},
    )

    analysis = finalize_analysis(source, repo=repo)
    saved = repo.get_analysis(analysis.id)

    assert saved.report == ""
    assert saved.features["beacon_records"] == [beacon]
    assert saved.session_artifacts["beacon_records"] == [beacon]
    assert saved.session_artifacts["ja3_coverage"] == "not_run"
    assert saved.capture_metrics["detectors"]["correlation"] == "available"
    assert saved.capture_metrics["egress"] == {"policy": "offline"}
    assert saved.correlations and any(
        signal["name"] == "beacon_score" for result in saved.correlations for signal in result["signals"]
    )
    assert saved.attack_timeline and any(event["event_type"] == "c2_beacon" for event in saved.attack_timeline)
    assert saved.attack_mapping is not None
    assert saved.iocs


def _finalize(tmp_path, name: str, flows: list[dict], features: dict, *, profile: str = "default"):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.database.models import Case
    from app.database.repository import CaseRepository
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / f"{name}.db"))
    case_id = repo.create_case(Case(title=name))
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="d" * 64,
        packet_count=10,
        features=features | {"flows": flows},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pyshark_pass"],
        warnings=[],
        duration_seconds=1.0,
        report="",
        provenance=None,
        rdns_map={},
        detection_profile=profile,
    )
    analysis = finalize_analysis(source, repo=repo)
    return repo.get_analysis(analysis.id)


def _asymmetry(saved, destination: str) -> list[dict]:
    return [
        signal
        for result in saved.correlations or []
        if result["indicator"] == destination
        for signal in result["signals"]
        if signal["name"] == "flow_asymmetry"
    ]


def test_saved_exfil_scores_ignore_legacy_upload_approval(tmp_path, monkeypatch):
    """Legacy HTTP rows cannot suppress a flow when its TCP tuple was reused."""
    from app.detectors import profiles

    default = profiles.load_detection_profile().path.read_text()
    approved = default.replace("name: default", "name: corpus")
    approved += "approved_uploads:\n  backup.service.test: [93.184.216.34]\n"
    (tmp_path / "default.yaml").write_text(default)
    (tmp_path / "corpus.yaml").write_text(approved)
    monkeypatch.setattr(profiles, "_ROOT", tmp_path)

    client = "10.17.0.5"
    backup = "93.184.216.34"
    theft = "93.184.216.36"

    def pair(dst: str, outbound: int, *, sport: int = 40100, inbound: int = 10_000) -> list[dict]:
        start = 1_700_000_000.0
        bounds = {"proto": "tcp", "first_ts": start, "last_ts": start + 1}
        return [
            dict(bounds, src=client, dst=dst, sport=str(sport), dport="80", count=3, bytes=outbound),
            dict(bounds, src=dst, dst=client, sport="80", dport=str(sport), count=2, bytes=inbound),
        ]

    named = {
        "uid": "CBackup",
        "ts": 1_700_000_000.5,
        "id.orig_h": client,
        "id.orig_p": 40100,
        "id.resp_h": backup,
        "id.resp_p": 80,
        "method": "POST",
        "host": "backup.service.test",
        "status_code": 200,
        "uri": "/archive",
        "request_body_len": 48_000_000,
    }
    huge = dict(named, **{"id.resp_h": theft, "host": "drop.unknown.test", "uri": "/put"})
    artifacts = {
        "artifacts": {"ips": [backup, theft], "domains": []},
        "parse_stats": {"limit_reached": True},
    }

    saved_backup = _finalize(
        tmp_path, "backup", pair(backup, 48_000_000), artifacts | {"http_exfil_rows": [named]}, profile="corpus"
    )
    # Legacy HTTP approval metadata must never reduce new exfiltration scores.
    assert len(_asymmetry(saved_backup, backup)) == 1
    assert "http_exfil_rows" not in saved_backup.features

    saved_mixed = _finalize(
        tmp_path,
        "mixed",
        pair(backup, 800, inbound=600) + pair(backup, 48_000_000, sport=40101),
        artifacts | {"http_exfil_rows": [dict(named, request_body_len=64)]},
        profile="corpus",
    )
    mixed_signals = _asymmetry(saved_mixed, backup)
    assert len(mixed_signals) == 1
    assert mixed_signals[0]["score"] > 0.3

    saved_raw = _finalize(tmp_path, "raw", pair(backup, 48_000_000), dict(artifacts))
    raw_signals = _asymmetry(saved_raw, backup)
    assert _asymmetry(saved_backup, backup) == raw_signals
    assert len(raw_signals) == 1
    assert raw_signals[0]["score"] > 0.3

    saved_theft = _finalize(tmp_path, "theft", pair(theft, 180_000_000), artifacts | {"http_exfil_rows": [huge]})
    theft_signals = _asymmetry(saved_theft, theft)
    assert len(theft_signals) == 1
    assert theft_signals[0]["score"] > 0.5

    mid_size_theft = _finalize(
        tmp_path, "mid-size-theft", pair(theft, 48_000_000), artifacts | {"http_exfil_rows": [huge]}, profile="corpus"
    )
    assert len(_asymmetry(mid_size_theft, theft)) == 1


@pytest.mark.parametrize("reload_for_report", [False, True])
def test_report_update_preserves_saved_findings_and_snapshot(tmp_path, reload_for_report):
    from app.agents.evidence import EvidenceService
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.contracts.llm import ModelCitedReport, ModelClaim, resolve_claims
    from app.services.analysis import finalize_analysis, update_analysis_report

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="report"))
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="b" * 64,
        packet_count=0,
        features={"flows": [], "artifacts": {"ips": ["10.0.0.5", "93.184.216.34"]}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[
            {"src": "10.0.0.5", "dst": "93.184.216.34", "dport": 443, "score": 0.8, "first_ts": 1, "last_ts": 2}
        ],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pcap_count"],
        warnings=[],
        duration_seconds=1.0,
        report="original",
        provenance=None,
        rdns_map={},
    )
    analysis = finalize_analysis(source, repo=repo)
    original = repo.get_analysis(analysis.id)
    with closing(repo._get_conn()) as conn, conn:
        before_snapshots = [
            row[0]
            for row in conn.execute("SELECT snapshot_id FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,))
        ]
    evidence = EvidenceService(repo)
    page = evidence.query(analysis, "llm-report", value="93.184.216.34")
    record = next(r for r in page["items"] if r["type"] == "ip")
    cited = resolve_claims(
        ModelCitedReport(
            summary="Beacon",
            claims=[
                ModelClaim(
                    statement="Observed the beacon destination.",
                    severity="high",
                    confidence="high",
                    evidence_ids=[record["id"]],
                    techniques=[],
                )
            ],
        ),
        [record],
        page["snapshot_id"],
    )
    repo.mark_finding_benign(
        analysis_id=analysis.id,
        finding_id=next(f.id for f in analysis.findings if f.detector == "beacon"),
        scope="finding",
        reason="Approved traffic",
        actor="analyst",
    )
    target = repo.get_analysis(analysis.id) if reload_for_report else analysis
    before_iocs = [(i.id, i.value, i.severity) for i in repo.get_analysis(analysis.id).iocs]
    target.capture_metrics["report_egress"] = {"policy": "offline"}
    target.session_artifacts["report_egress"] = {"policy": "offline"}
    updated = update_analysis_report(
        target, narrative=cited.summary, stages=["pcap_count", "llm"], warnings=[], cited_report=cited, repo=repo
    )
    reopened = repo.get_analysis(analysis.id)

    assert updated.id == original.id == reopened.id
    assert reopened.report == cited.summary
    assert reopened.report_updated_at is not None
    assert reopened.analyzed_at == original.analyzed_at
    assert reopened.features == original.features
    assert reopened.correlations == original.correlations
    assert reopened.attack_timeline == original.attack_timeline
    assert reopened.session_artifacts["ja3_coverage"] == "not_run"
    with closing(repo._get_conn()) as conn, conn:
        after_snapshots = [
            row[0]
            for row in conn.execute("SELECT snapshot_id FROM evidence_snapshots WHERE analysis_id=?", (analysis.id,))
        ]
    assert after_snapshots == before_snapshots == [page["snapshot_id"]]
    saved_citation = reopened.session_artifacts["llm_report"]
    assert evidence.manifest(reopened)["snapshot_id"] == saved_citation["snapshot_id"] == page["snapshot_id"]
    assert (
        evidence.record(reopened, saved_citation["claims"][0]["evidence_ids"][0], saved_citation["snapshot_id"])
        == record
    )
    assert [(i.id, i.value, i.severity) for i in reopened.iocs] == before_iocs
    assert reopened.session_artifacts["report_stages"] == ["pcap_count", "llm"]
    assert (
        reopened.capture_metrics["report_egress"]
        == reopened.session_artifacts["report_egress"]
        == {"policy": "offline"}
    )


def test_finalizer_persists_warning_for_unavailable_ja3(tmp_path):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="corrupt JA3"))
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="a" * 64,
        packet_count=0,
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[],
        zeek_tables={},
        zeek_log_paths={"ssl.log": "corrupt.log"},
        ja3=Ja3Evidence(records=[], summary={}, coverage="unavailable"),
        carved_items=[],
        stages_run=["zeek"],
        warnings=[],
        duration_seconds=1.0,
        report="",
        provenance=None,
        rdns_map={},
    )

    saved = repo.get_analysis(finalize_analysis(source, repo=repo).id)

    assert saved.session_artifacts["ja3_coverage"] == "unavailable"
    assert "ja3_unavailable" in saved.session_artifacts["pipeline_warnings"]


@pytest.mark.parametrize("populated_osint,partial_ja3", [(False, False), (True, False), (False, True)])
def test_shared_capture_has_equivalent_saved_evidence_and_pdf_sections_across_adapters(
    production_capture, tmp_path, monkeypatch, populated_osint, partial_ja3
):
    from app.agents import spool, worker
    from app.api import queue as queue_mod
    from app.api.routers.cases import build_case_report_response
    from app.pipeline import runner as runner_mod
    from app.pipeline.zeek import WARNING_ZEEK_LOG_SCRUB_FAILED, scrub_password_logs
    from app.reports import pdf_generator
    from app.ui import cases_tab
    from app.web import app as web_app

    class FakeExecutor:
        def __init__(self, **_kwargs):
            pass

        def submit(self, *_args):
            pass

        def shutdown(self, **_kwargs):
            pass

    class Config:
        def load_saved(self):
            return {}

        def load(self):
            return {}

    ja3_coverage = "not_run" if partial_ja3 else "complete"
    expected_ja3_records = [] if partial_ja3 else production_capture.ja3.records
    expected_ja3_summary = {} if partial_ja3 else production_capture.ja3.summary
    if partial_ja3:
        with production_capture.ssl_log.open("a", encoding="utf-8") as log:
            log.write("{broken json\n")

    monkeypatch.setattr(queue_mod, "ProcessPoolExecutor", FakeExecutor)
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: Config())
    monkeypatch.setattr(web_app, "get_config_manager", lambda: Config())

    def run_pipeline(pcap_path, case_id, options, progress, **_kwargs):
        result = production_capture.pipeline_result(case_id)
        # Each adapter has its own raw log path. A scrub failure in one run
        # deletes only that run's file.
        log = tmp_path / f"{case_id}-ssl.log"
        log.write_bytes(production_capture.ssl_log.read_bytes())
        result.zeek_log_paths = {"ssl.log": str(log)}
        if scrub_password_logs(result.zeek_log_paths):
            result.warnings.append(WARNING_ZEEK_LOG_SCRUB_FAILED)
            result.zeek_log_paths.clear()
        return result

    legacy_result = run_pipeline(None, "legacy", None, None)
    monkeypatch.setattr(runner_mod, "run_pipeline", run_pipeline)
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)
    monkeypatch.delenv("PCAP_HUNTER_EGRESS_POLICY", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    osint = (
        {
            "ips": {
                "8.8.8.8": {
                    "vt": {"data": {"attributes": {"reputation": -12, "last_analysis_stats": {"malicious": 3}}}},
                    "ptr": "dns.google",
                }
            },
            "domains": {},
            "ja3": {},
        }
        if populated_osint
        else {}
    )
    monkeypatch.setattr(queue_mod, "_load_osint_keys", lambda: {"VT_KEY": "inert-test-key"})
    monkeypatch.setattr(queue_mod, "osint_enrich", lambda *_a, **_kw: copy.deepcopy(osint))
    monkeypatch.setattr(queue_mod, "_bounded_rdns", lambda _ips: ({}, {"skipped": 0, "timeouts": 0}))
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    queue = queue_mod.InProcessJobQueue(repo, max_workers=1)
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    from app.services.jobs import DurableJobQueue

    monkeypatch.setattr(web_app, "get_queue", lambda: DurableJobQueue(repo, 100))
    try:
        # The actual workbench route creates the job; the fake executor holds it
        # until this test runs the production API worker with the saved options.
        response = TestClient(web_app.create_app(), base_url="http://localhost").post(
            "/api/ui/uploads?include_llm=false&egress_policy=" + ("intel-only" if populated_osint else "offline"),
            files={"files": ("shared.pcap", production_capture.path.read_bytes())},
        )
        assert response.status_code == 202, response.text
        api_job = repo.get_job(response.json()["jobs"][0]["job_id"])
        assert api_job.status == JobStatus.QUEUED
        assert json.loads(api_job.options_json)["llm_enabled"] is False
        queue_mod._worker_run(
            api_job.id,
            str(repo._db_path),
            api_job.pcap_path,
            json.loads(api_job.options_json),
        )
        assert repo.get_job(api_job.id).status == JobStatus.DONE
        api_analysis = repo.get_analysis(json.loads(repo.get_job(api_job.id).result_json)["analysis_id"])

        st.session_state.clear()
        st.session_state.update(
            {
                "case_repo": repo,
                "features": copy.deepcopy(production_capture.features),
                "osint": copy.deepcopy(osint),
                "beacon_df": pd.DataFrame.from_records(production_capture.beacon_records),
                "__pcap_path": str(production_capture.path),
                "__total_pkts": production_capture.packet_count,
                "zeek_log_paths": legacy_result.zeek_log_paths,
                "ja3_df": pd.DataFrame.from_records(expected_ja3_records),
                "ja3_analysis": expected_ja3_summary,
                "ja3_coverage": ja3_coverage,
                "pipeline_stages": ["pcap_count", "pyshark_pass", "zeek", "beacon"],
                "pipeline_warnings": legacy_result.warnings,
            }
        )
        with patch("app.ui.cases_tab.st.rerun"):
            cases_tab._quick_save_analysis()
        legacy_case = repo.get_case(st.session_state["selected_case_id"])
        legacy_analysis = legacy_case.analyses[0]
        st.session_state.clear()

        spool_root = tmp_path / "spool"
        monkeypatch.setenv("PCAP_HUNTER_AGENT_SPOOL", str(spool_root))
        monkeypatch.delenv("PCAP_HUNTER_AGENT_INPUT", raising=False)
        monkeypatch.delenv("PCAP_HUNTER_AGENT_OUTPUT", raising=False)
        agent_case_id = repo.create_case(Case(id="a12345678901", title="shared agent capture"))
        agent_job = Job(
            id="j_aaaaaaaaaaaaaaaa",
            case_id=agent_case_id,
            pcap_path=str(production_capture.path),
            kind=JobKind.AGENT_ANALYSIS,
            options_json=json.dumps({"_agent_id": "a_parity", "osint_enabled": False, "llm_enabled": False}),
        )
        repo.create_job(agent_job)
        spool.dispatch(agent_job, repo)
        (spool_root / "results").mkdir(parents=True, exist_ok=True)
        spool.atomic_json(
            spool_root / "results" / (agent_job.id + ".isolation"),
            {
                "job_id": agent_job.id,
                "backend": "docker-per-job",
                "image_id": "sha256:" + "a" * 64,
                "container_id": "b" * 64,
                "network": "none",
                "input_scope": "single-read-only-job",
                "scratch": "private-tmpfs",
            },
        )
        worker.process(agent_job.id)
        spool.collect(repo)
        assert repo.get_job(agent_job.id).status == JobStatus.DONE
        agent_analysis = repo.get_analysis(agent_job.id + "_analysis")

        assert all(analysis is not None for analysis in [api_analysis, legacy_analysis, agent_analysis])
        assert agent_analysis.osint == {}
        analyses = [api_analysis, legacy_analysis]
        if not populated_osint:
            analyses.append(agent_analysis)
        assert api_analysis.osint == osint
        baseline = api_analysis
        assert baseline.features["beacon_records"] == production_capture.beacon_records
        assert baseline.correlations and baseline.attack_timeline
        assert baseline.session_artifacts["ja3_coverage"] == ja3_coverage
        assert baseline.session_artifacts["ja3_records"] == expected_ja3_records
        assert (WARNING_ZEEK_LOG_SCRUB_FAILED in baseline.session_artifacts["pipeline_warnings"]) == partial_ja3
        if populated_osint:
            assert baseline.capture_metrics["perf"]["stages"]["osint"]["partial"] is False
        for analysis in analyses[1:]:
            assert analysis.features["beacon_records"] == baseline.features["beacon_records"]
            assert analysis.osint == baseline.osint
            assert analysis.attack_mapping == baseline.attack_mapping
            assert analysis.correlations == baseline.correlations
            assert analysis.attack_timeline == baseline.attack_timeline
            assert analysis.session_artifacts["ja3_records"] == baseline.session_artifacts["ja3_records"]
            assert analysis.session_artifacts["ja3_analysis"] == baseline.session_artifacts["ja3_analysis"]
            assert analysis.session_artifacts["ja3_coverage"] == baseline.session_artifacts["ja3_coverage"]
            # Runtime telemetry varies by worker and enabled stages.
            assert {k: v for k, v in analysis.capture_metrics.items() if k not in {"egress", "perf"}} == {
                k: v for k, v in baseline.capture_metrics.items() if k not in {"egress", "perf"}
            }

        rendered_html = []

        def capture_html(*, string, **_kwargs):
            rendered_html.append(string)
            document = SimpleNamespace(pages=[], write_pdf=lambda buffer: buffer.write(b"%PDF-test"))
            return SimpleNamespace(render=lambda **_kwargs: document)

        monkeypatch.setattr(pdf_generator, "WEASYPRINT_AVAILABLE", True)
        monkeypatch.setattr(pdf_generator, "HTML", capture_html, raising=False)
        monkeypatch.setattr(pdf_generator, "CSS", lambda **_kwargs: None, raising=False)
        monkeypatch.setattr(pdf_generator.PDFReportGenerator, "_render_charts_section", lambda *_a, **_kw: "")
        # Cross a second boundary on every render without slowing the test down.
        for second, analysis in enumerate(analyses):
            with patch.object(pdf_generator, "datetime", wraps=datetime) as report_clock:
                report_clock.now.side_effect = lambda tz=None, *, second=second: datetime(
                    2026, 1, 1, second=second, tzinfo=tz
                )
                response = build_case_report_response(analysis.case_id, repo)
            assert Path(response.path).read_bytes() == b"%PDF-test"

        sections = [
            {
                section_id: re.sub(r"\s+", " ", markup).strip()
                for markup, section_id in re.findall(r'(<section id="([^"]+)">.*?</section>)', html, re.DOTALL)
            }
            for html in rendered_html
        ]
        assert len(sections) == len(analyses)
        assert {"correlations", "iocs", "beacons", "flows", "appendix"} <= sections[0].keys()
        assert "beacon_score" in sections[0]["correlations"]
        assert "8.8.8.8" in sections[0]["beacons"]
        if populated_osint:
            assert "vt_detections" in sections[0]["correlations"]
        for section in sections:
            section["appendix"], count = re.subn(
                r"(<li>Generated: )\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC(</li>)",
                r"\1[timestamp] UTC\2",
                section["appendix"],
            )
            assert count == 1
        for section in sections[1:]:
            assert section == sections[0]
    finally:
        st.session_state.clear()
        queue.shutdown(wait=False)


def test_legacy_foreground_network_calls_use_current_egress_policy():
    import ast
    from collections import Counter

    tree = ast.parse(Path("app/main.py").read_text())
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    guarded = Counter()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in {"osint_enrich", "bulk_resolve_ips"}:
            kind = "OSINT" if node.func.id == "osint_enrich" else "RDNS"
            ancestor = parents.get(node)
            while ancestor is not None and not isinstance(ancestor, (ast.If, ast.IfExp)):
                ancestor = parents.get(ancestor)
            assert ancestor is not None
            assert ast.unparse(ancestor.test) == f"allows(_legacy_egress_policy(), EgressKind.{kind})"
            guarded[node.func.id] += 1
            if kind == "OSINT":
                assert ast.literal_eval(next(kw.value for kw in node.keywords if kw.arg == "resolve_ptr")) is False
        else:
            # The legacy UI's synthesis entry point has changed name over time (plain, cited and
            # dispatching variants); guard whichever one it calls rather than a single spelling.
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
            if called not in {"synthesize_report", "synthesize_cited_report", "synthesize_session_report"}:
                continue
            assert ast.unparse(next(kw.value for kw in node.keywords if kw.arg == "egress_policy")) == (
                "_legacy_egress_policy()"
            )
            guarded["synthesis"] += 1
    assert guarded == {"osint_enrich": 1, "bulk_resolve_ips": 2, "synthesis": 1}


@pytest.mark.parametrize(
    "requested,saved,expected_calls",
    [("full", "offline", []), ("offline", "full", []), ("full", "intel-only", ["osint", "rdns"])],
)
def test_legacy_single_capture_respects_saved_and_requested_ceiling(
    production_capture, tmp_path, monkeypatch, requested, saved, expected_calls
):
    import ast
    import logging
    import pathlib

    from app import config
    from app.api.queue import _effective_egress_policy
    from app.pipeline import runner
    from app.pipeline.batch import PCAPResult
    from app.pipeline.state import PhaseTracker
    from app.security.egress import EgressKind, EgressPolicy, allows
    from app.utils.config_manager import ConfigManager
    from app.utils.network_utils import is_public_ip

    manager = ConfigManager(tmp_path / "settings.json")
    manager.save({"cfg_egress_policy": saved})
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)
    monkeypatch.setattr("app.utils.config_manager.get_config_manager", lambda: manager)
    monkeypatch.setattr(runner, "run_pipeline", lambda **kwargs: production_capture.pipeline_result(kwargs["case_id"]))
    calls = []

    def osint(*_args, resolve_ptr, **_kwargs):
        assert resolve_ptr is False
        calls.append("osint")
        return {"ips": {"8.8.8.8": {}}}

    def rdns(*_args, **_kwargs):
        calls.append("rdns")
        return {"8.8.8.8": "dns.google"}

    monkeypatch.setattr("app.utils.network_utils.bulk_resolve_ips", rdns)
    # Load the two entry-point functions without running the top-level Streamlit UI.
    source = Path("app/main.py")
    selected = [
        node
        for node in ast.parse(source.read_text()).body
        if isinstance(node, ast.FunctionDef) and node.name in {"_legacy_egress_policy", "_run_single_pcap_pipeline"}
    ]
    namespace = {
        "st": SimpleNamespace(session_state={"cfg_egress_policy": requested}),
        "C": config,
        "pathlib": pathlib,
        "PhaseTracker": PhaseTracker,
        "PCAPResult": PCAPResult,
        "pd": pd,
        "logger": logging.getLogger(__name__),
        "allows": allows,
        "EgressKind": EgressKind,
        "EgressPolicy": EgressPolicy,
        "_effective_egress_policy": _effective_egress_policy,
        "is_public_ip": is_public_ip,
        "osint_enrich": osint,
    }
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(source), "exec"), namespace)
    tracker = SimpleNamespace(next_phase=lambda _title: SimpleNamespace(done=lambda _message: None))
    result = namespace["_run_single_pcap_pipeline"](
        str(production_capture.path),
        tracker,
        [],
        None,
        {"VT_KEY": "inert-test-key"},
        0,
        False,
        False,
        False,
        False,
        False,
    )

    assert result.error is None
    assert calls == expected_calls
    if expected_calls:
        assert result.osint["ips"]["8.8.8.8"]["ptr"] == "dns.google"
    else:
        assert result.rdns_map == {}


def test_saved_case_and_snapshot_agree_with_exported_zeek_hash_provenance(tmp_path):
    from app.pipeline.zeek_files import extract_file_hashes
    from app.utils.ioc_export import IOCExporter

    md5, sha1, shared, carved = "a" * 32, "b" * 40, "c" * 64, "d" * 64
    files = pd.DataFrame.from_records(
        [{"fuid": "F1", "md5": md5, "sha1": sha1, "sha256": shared, "conn_uids": ["C1"], "tx_hosts": ["10.0.0.1"]}]
    )
    features = {
        "artifacts": {"hashes": [md5, sha1, shared, carved]},
        "zeek_file_hashes": extract_file_hashes(files)["files"],
    }
    saved = _finalize(tmp_path, "hashes", [], features)
    assert {row.value for row in saved.iocs if row.ioc_type.value == "hash"} == {md5, sha1, shared, carved}
    contexts = {row.value: row.context for row in saved.iocs if row.ioc_type.value == "hash"}
    exported = {row.value: row.context for row in IOCExporter(features).extract_iocs() if row.ioc_type == "hash"}
    assert contexts == exported
    assert all(contexts[value].startswith("Zeek files.log fuid=F1 conn_uids=C1") for value in (md5, sha1, shared))
    assert contexts[carved] == "Carved file"
    repo = CaseRepository(str(tmp_path / "hashes.db"))
    with closing(repo._get_conn()) as conn, conn:
        records = conn.execute("SELECT record FROM evidence_records WHERE analysis_id=?", (saved.id,)).fetchall()
    assert {
        row["value"]: row["context"] for (record,) in records if (row := json.loads(record))["type"] == "hash"
    } == contexts


def test_finalized_ioc_severities_reach_saved_evidence_and_feed(tmp_path):
    from app.api.feed import IOCFilter, query_iocs
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis
    from app.web.state import _evidence_rows

    repo = CaseRepository(str(tmp_path / "severity.db"))
    case_id = repo.create_case(Case(title="IOC severity"))
    ip = "93.184.216.34"
    digest = "ab" * 32
    features = {
        "artifacts": {"ips": [ip, "192.0.2.11"], "domains": ["Example.TEST."], "hashes": [digest], "ja3": ["cd" * 16]},
        "notice_analysis": {
            "findings": [
                {
                    "src": ip,
                    "dst": "",
                    "note": "Example::Critical",
                    "severity": "critical",
                    "msg": "Confirmed",
                    "uid": "",
                    "ts": 1.0,
                }
            ]
        },
    }
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="example.pcap",
        pcap_hash="a" * 64,
        packet_count=1,
        features=features,
        osint={
            "domains": {"example.test": {"greynoise": {"classification": "malicious"}}},
            "ips": {ip: {"greynoise": {"classification": "malicious"}}},
        },
        yara_results={
            "matched": 1,
            "results": [{"file": "sample", "sha256": digest, "matches": [{"rule": "Example"}]}],
        },
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=[],
        warnings=[],
        duration_seconds=1,
        report="",
        provenance=None,
        rdns_map={},
    )
    analysis = finalize_analysis(source, repo=repo)
    saved = repo.get_analysis(analysis.id)
    expected = {
        ("ip", ip): "critical",
        ("ip", "192.0.2.11"): "medium",
        ("domain", "Example.TEST."): "high",
        ("hash", digest): "high",
        ("ja3", "cd" * 16): "medium",
    }
    assert {(item.ioc_type.value, item.value): item.severity.value for item in saved.iocs} == expected
    assert {(row["type"].lower(), row["value"]): row["status"].lower() for row in _evidence_rows(saved)} == expected
    assert {
        (row["type"], row["value"]): row["severity"] for row in query_iocs(repo, IOCFilter(case_id=case_id))
    } == expected


def test_finalized_ioc_feed_restores_after_benign_rule_expires(tmp_path, monkeypatch):
    from datetime import UTC, timedelta

    from app.api.feed import IOCFilter, query_iocs
    from app.database import finding_store

    # The existing finalizer helper runs the real HTTP detector.
    ip = "93.184.216.44"
    features = {
        "artifacts": {"ips": [ip]},
        "http_analysis": {
            "basic_auth": [
                {"src": ip, "dst": "192.0.2.45", "host": "lab.test", "uid": "uid-a", "uri": "/", "score": 0.9}
            ]
        },
    }
    analysis = _finalize(tmp_path, "expiry", [], features)
    repo = CaseRepository(str(tmp_path / "expiry.db"))
    finding = next(f for f in analysis.findings if f.detector == "http")
    now = datetime.now(UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    monkeypatch.setattr(finding_store, "datetime", Clock)

    def feed():
        (row,) = query_iocs(repo, IOCFilter(case_id=analysis.case_id))
        return row["severity"]

    original_id = repo.get_analysis(analysis.id).iocs[0].id
    assert feed() == "high"
    for _ in range(2):
        repo.mark_finding_benign(
            analysis_id=analysis.id,
            finding_id=finding.id,
            scope="finding",
            reason="Known service",
            actor="analyst",
            expires_at=now + timedelta(minutes=1),
        )
        assert feed() == "low"
    # Restart before expiry. The feed can be the first reader afterwards.
    repo = CaseRepository(str(tmp_path / "expiry.db"))
    now += timedelta(minutes=2)
    assert feed() == feed() == "high"
    restored = repo.get_analysis(analysis.id)
    assert restored.iocs[0].id == original_id
    assert not next(f for f in restored.findings if f.id == finding.id).suppressed
