"""Broker deadlines, launcher failure handling, trusted provenance and cancellation bookkeeping."""

import dataclasses
import errno
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.agents import spool
from app.agents.evidence import EvidenceService
from app.agents.registry import AgentRegistry
from app.agents.spool import atomic_json, collect, dispatch, request_stop
from app.agents.supervisor import (
    CleanupError,
    Docker,
    DockerError,
    DockerUnavailable,
    Supervisor,
    job_spec,
    run,
)
from app.database.models import Analysis, Case, Job, JobKind, JobStatus
from app.database.repository import CaseRepository

JOB_A = "j_000000000000000a"
JOB_B = "j_000000000000000b"
IMAGE = "sha256:" + "a" * 64
PCAP = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
OPTIONS = {
    "_agent_id": "a_test",
    "_max_wall_seconds": 600,
    "osint_enabled": False,
    "llm_enabled": False,
    "do_yara": True,
    "pyshark_packet_limit": 200000,
}


class Engine:
    """Docker client fake at the same seam as tests/test_agent_supervisor.py."""

    def __init__(self, stop_after=50):
        self.events, self.containers = [], []
        self.result = b'{"ok":true}'
        self.create_errors, self.start_errors = {}, {}
        self.pings, self.stop_after, self.stopping = 0, stop_after, None

    def json(self, method, path, payload=None):
        if path.startswith("/images/"):
            return {"Id": IMAGE, "Architecture": "arm64", "Os": "linux"}
        if path.startswith("/volumes/"):
            return {"Labels": {"com.docker.compose.project": "test"}}
        if path == "/info":
            return {"SecurityOptions": ["name=seccomp,profile=builtin"]}
        if path.startswith("/containers/create"):
            job_id = payload["Cmd"][1]
            self.events.append(("create", job_id, payload))
            if self.create_errors.get(job_id):
                raise self.create_errors[job_id]
            return {"Id": job_id[2:] * 4}
        if path.startswith("/containers/json"):
            return self.containers
        return {"State": {"Running": True}}

    def request(self, method, path):
        self.events.append((method, path))
        if path == "/_ping":
            self.pings += 1
            if self.pings >= self.stop_after:
                self.stopping.set()
        if path.endswith("/start"):
            container = path.split("/")[2]
            for job_id, error in self.start_errors.items():
                if container == job_id[2:] * 4:
                    raise error
        return b"OK"

    def read_file(self, *args):
        return self.result

    def creates(self, job_id):
        return [event for event in self.events if event[0] == "create" and event[1] == job_id]


@pytest.fixture
def launcher(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_AGENT_SPOOL", str(tmp_path))
    monkeypatch.delenv("PCAP_HUNTER_AGENT_INPUT", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_AGENT_OUTPUT", raising=False)
    for job_id in (JOB_A, JOB_B):
        folder = tmp_path / "inbox" / job_id
        folder.mkdir(parents=True)
        (folder / "request.json").write_text(json.dumps({"job_id": job_id, "case_id": "0123456789ab"}))
        (folder / "capture.pcap").write_bytes(b"P" * 24)
    (tmp_path / "results").mkdir()
    engine = Engine()
    supervisor = Supervisor(engine, "trusted-image", "input", "test", retry_delay=0)
    supervisor.poll = 0
    engine.stopping = supervisor.stopping
    return supervisor, engine, tmp_path / "results"


def test_create_failure_becomes_a_failed_job_and_the_next_job_still_runs(launcher):
    supervisor, engine, results = launcher
    engine.create_errors[JOB_A] = DockerError(500)
    engine.stop_after = 6
    supervisor.serve()
    # A trusted failure receipt written by the launcher, never parser bytes.
    assert json.loads((results / (JOB_A + ".json")).read_text()) == {
        "ok": False,
        "error_code": "agent_launcher_failed",
    }
    assert not (results / (JOB_A + ".isolation")).exists()
    assert len(engine.creates(JOB_A)) == 3  # bounded: no fourth attempt, no wedge
    assert (results / (JOB_B + ".json")).read_bytes() == engine.result
    assert json.loads((results / (JOB_B + ".isolation")).read_text())["job_id"] == JOB_B
    order = [event[1] for event in engine.events if event[0] == "create"]
    assert order.index(JOB_B) < len(order) - 1 - order[::-1].index(JOB_A)  # B ran before A was given up on
    # Every attempt used the unchanged, fully restricted container specification.
    assert all(event[2] == job_spec(JOB_A, IMAGE, "input", "test") for event in engine.creates(JOB_A))


def test_start_failure_removes_the_container_before_reporting(launcher):
    supervisor, engine, results = launcher
    engine.start_errors[JOB_A] = DockerError(500)
    engine.stop_after = 6
    supervisor.serve()
    assert json.loads((results / (JOB_A + ".json")).read_text())["error_code"] == "agent_launcher_failed"
    container = JOB_A[2:] * 4
    starts = [index for index, event in enumerate(engine.events) if event == ("POST", f"/containers/{container}/start")]
    assert len(starts) == 3
    for index in starts:
        assert engine.events[index + 1] == ("DELETE", f"/containers/{container}?force=1&v=0")
    assert (results / (JOB_B + ".json")).exists()


def test_failed_job_backs_off_instead_of_retrying_every_pass(launcher):
    supervisor, engine, results = launcher
    supervisor.retry_delay = 1000
    engine.create_errors[JOB_A] = DockerUnavailable("connection reset")
    engine.stop_after = 5
    supervisor.serve()
    assert len(engine.creates(JOB_A)) == 1
    assert not (results / (JOB_A + ".json")).exists()
    assert supervisor.failures[JOB_A][0] == 1
    assert (results / (JOB_B + ".json")).exists()
    # A retry first removes any container the failed create left behind, and only its own.
    labels = {"org.pcap-hunter.runner": "test", "org.pcap-hunter.agent-job": "1"}
    engine.containers = [
        {"Id": "c" * 64, "Labels": labels | {"org.pcap-hunter.job": JOB_A}, "Names": ["/ph-test-" + JOB_A]},
        {"Id": "d" * 64, "Labels": labels | {"org.pcap-hunter.job": JOB_B}, "Names": ["/ph-test-" + JOB_B]},
        {"Id": "e" * 64, "Labels": labels | {"org.pcap-hunter.job": JOB_A}, "Names": ["/unrelated"]},
    ]
    engine.events.clear()
    supervisor.failures[JOB_A] = (1, 0.0)
    engine.create_errors.clear()
    engine.pings, engine.stop_after = 0, 2
    supervisor.stopping.clear()
    supervisor.recover = lambda job_id=None, original=supervisor.recover: job_id and original(job_id)
    supervisor.serve()
    deletes = [event[1] for event in engine.events if event[0] == "DELETE"]
    assert deletes[0] == "/containers/" + "c" * 64 + "?force=1&v=0"
    assert not any("d" * 64 in path or "e" * 64 in path for path in deletes)
    assert (results / (JOB_A + ".json")).read_bytes() == engine.result and JOB_A not in supervisor.failures


def test_launcher_publishes_trusted_liveness_after_each_docker_ping(launcher):
    supervisor, engine, results = launcher
    engine.stop_after = 1
    supervisor.serve()
    assert abs(json.loads((results / "launcher.heartbeat").read_text())["heartbeat"] - time.time()) < 5


def test_unreachable_daemon_is_typed_and_backs_off_without_exiting(tmp_path):
    with pytest.raises(DockerUnavailable):
        Docker(str(tmp_path / "missing.sock")).request("GET", "/_ping")

    stopping, calls, waits = threading.Event(), [], []

    class Flaky:
        def serve(self):
            calls.append("serve")
            if calls.count("serve") == 1:
                raise DockerUnavailable("down")
            if calls.count("serve") == 2:
                raise CleanupError("parser may be alive")
            if calls.count("serve") == 3:
                raise DockerError(500)
            stopping.set()

    original = stopping.wait
    stopping.wait = lambda delay: (waits.append(delay), original(0))[1]

    def create():
        calls.append("create")
        if calls == ["create"]:
            raise DockerUnavailable("starting")
        return Flaky()

    run(create, stopping, first_delay=0.25, limit=1.0)
    # One supervisor is kept; serve() (which starts with container recovery) is re-entered.
    assert calls == ["create", "create", "serve", "serve", "serve", "serve"]
    assert waits == [0.25, 0.5, 1.0, 1.0]  # exponential and capped: never a hot spin


def test_configuration_and_programming_errors_still_stop_the_launcher():
    for error in (DockerError(404), ValueError("Input volume belongs to a different Compose project")):

        def create(error=error):
            raise error

        with pytest.raises(type(error)):
            run(create, threading.Event(), first_delay=0)

    class Broken:
        def serve(self):
            raise AttributeError("bug")

    with pytest.raises(AttributeError):
        run(Broken, threading.Event(), first_delay=0)


# ---------------------------------------------------------------- broker side


def test_agent_spool_paths_follow_resolved_data_root(tmp_path, monkeypatch):
    root = tmp_path / "custom-data"
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root))
    monkeypatch.delenv("PCAP_HUNTER_AGENT_SPOOL", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_AGENT_INPUT", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_AGENT_OUTPUT", raising=False)

    assert spool.spool_root() == (root / "agent-spool").resolve()
    assert spool.input_root() == (root / "agent-spool" / "inbox").resolve()
    assert spool.output_root() == (root / "agent-spool" / "results").resolve()


@pytest.fixture
def broker(tmp_path, monkeypatch):
    root = tmp_path / "spool"
    monkeypatch.setenv("PCAP_HUNTER_AGENT_SPOOL", str(root))
    monkeypatch.delenv("PCAP_HUNTER_AGENT_INPUT", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_AGENT_OUTPUT", raising=False)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="0123456789ab", title="Synthetic"))
    source = tmp_path / "capture.pcap"
    source.write_bytes(PCAP)
    job = Job(
        id=JOB_A,
        case_id="0123456789ab",
        pcap_path=str(source),
        options_json=json.dumps(OPTIONS),
        kind=JobKind.AGENT_ANALYSIS,
    )
    repo.create_job(job)
    dispatch(job, repo)
    (root / "results").mkdir()
    return repo, root, source, job


def isolation(root, job_id):
    atomic_json(
        root / "results" / (job_id + ".isolation"),
        {
            "job_id": job_id,
            "backend": "docker-per-job",
            "image_id": IMAGE,
            "container_id": "b" * 64,
            "network": "none",
            "input_scope": "single-read-only-job",
            "scratch": "private-tmpfs",
        },
    )


def success(root, source, job_id, **extra):
    isolation(root, job_id)
    payload = {
        "ok": True,
        "input_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "result": {"packet_count": 1, "features": {"flows": [], "artifacts": {"ips": ["192.0.2.1"]}}},
    }
    atomic_json(root / "results" / (job_id + ".json"), payload | extra)


@pytest.mark.parametrize(
    "field,value",
    [
        ("packet_count", 2**63),
        ("packet_count", -1),
        ("packet_count", True),
        ("packet_count", "10"),
    ],
)
def test_invalid_worker_evidence_is_confined_to_one_job(broker, field, value):
    from app.pipeline.runner import PipelineResult

    repo, root, source, job = broker
    later = Job(id=JOB_B, case_id=job.case_id, pcap_path=str(source), options_json=job.options_json, kind=job.kind)
    repo.create_job(later)
    result = PipelineResult(case_id=job.case_id, packet_count=1).to_dict() | {"features": {}, field: value}
    success(root, source, job.id, result=result)
    success(root, source, later.id)
    collect(repo)
    assert repo.get_job(job.id).error_code == "worker_result_invalid"
    assert repo.get_analysis(job.id + "_analysis") is None
    assert repo.get_job(later.id).status == JobStatus.DONE
    assert repo.get_analysis(later.id + "_analysis").packet_count == 1
    assert not (root / "inbox" / job.id).exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("dns_analysis", {"alerts": [], "records": 1}),
        ("zeek_tables", {"conn.log": ["incomplete row", {"uid": "Ctest"}]}),
        (
            "ja3",
            {
                "records": [{"ja3": "sample", "ja3s": ""}, {"ja3": "missing peer key"}],
                "summary": {"total_tls_sessions": 2, "unique_ja3": 2, "malware_detected": False},
                "coverage": "complete",
            },
        ),
        ("yara_results", {"results": [{"matches": [{"rule_name": []}]}]}),
    ],
)
def test_broker_preserves_evidence_after_dropping_invalid_rows(broker, field, value):
    repo, root, source, job = broker
    result = {"features": {}, "packet_count": 1, field: value}
    success(root, source, job.id, result=result)
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert repo.get_job(job.id).status == JobStatus.DONE and saved.packet_count == 1
    assert "parser_invalid_rows_dropped:1" in saved.session_artifacts["pipeline_warnings"]
    if field == "dns_analysis":
        assert saved.dns_analysis["records"] == 1 and "alerts" not in saved.dns_analysis
    elif field == "zeek_tables":
        assert saved.session_artifacts["zeek_tables"]["conn.log"] == [{"uid": "Ctest"}]
    elif field == "ja3":
        assert saved.session_artifacts["ja3_records"] == [{"ja3": "sample", "ja3s": ""}]
        assert saved.session_artifacts["ja3_coverage"] == "unavailable"
        assert saved.session_artifacts["ja3_analysis"] == {}
    else:
        assert saved.yara_results["results"][0]["matches"] == []


@pytest.mark.parametrize("section", ["dns_analysis", "http_analysis"])
def test_broker_applies_production_text_limit_to_individual_worker_rows(broker, section):
    repo, root, source, job = broker
    if section == "dns_analysis":
        key, field, row = "top_queried", "domain", {"count": 1}
    else:
        key, field = "suspicious_user_agents", "host"
        row = {"src": "192.0.2.1", "dst": "192.0.2.2", "user_agent": "curl/8.4.0"}
    within_limit = row | {field: "a" * 256}
    beyond_limit = row | {field: "a" * 257}
    success(
        root, source, job.id, result={"packet_count": 1, "features": {}, section: {key: [within_limit, beyond_limit]}}
    )
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert repo.get_job(job.id).status == JobStatus.DONE and saved.packet_count == 1
    evidence = saved.dns_analysis if section == "dns_analysis" else saved.features[section]
    assert evidence[key] == [within_limit]
    assert "parser_invalid_rows_dropped:1" in saved.session_artifacts["pipeline_warnings"]


def _detector_rows(section):
    """Real producer output for the two detectors that index rows by key."""
    import pandas as pd

    from app.pipeline.http_analysis import analyze_http
    from app.pipeline.zeek_notice import analyze_notices

    endpoints = {"id.orig_h": "192.0.2.10", "id.resp_h": "198.51.100.20"}
    if section == "notice_analysis":
        notice = {"ts": 1_700_000_000.0, "uid": "CScan1", "note": "Scan::Port_Scan", "msg": "port scan"}
        result = analyze_notices(pd.DataFrame([notice | endpoints]))
        return result, "findings", "notice"
    posts = [
        {
            "ts": 1_700_000_100.0 + index * 60,
            "uid": f"CPost{index}",
            "method": "POST",
            "host": "updates.service.test",
            "uri": "/gate",
            "user_agent": "Mozilla/5.0 (compatible; SyntheticBrowser/1.0)",
        }
        | endpoints
        for index in range(8)
    ]
    return analyze_http(pd.DataFrame(posts)), "periodic_posts", "http"


@pytest.mark.parametrize(
    ("section", "crafted"),
    [
        ("notice_analysis", {"drop": "msg"}),
        ("notice_analysis", {"drop": "ts"}),
        ("notice_analysis", {"drop": "uid"}),
        ("notice_analysis", {"drop": "src"}),
        ("notice_analysis", {"severity": "info"}),  # a finding severity the finding contract rejects
        ("http_analysis", {"drop": "host"}),
        ("http_analysis", {"drop": "uri"}),
    ],
)
def test_rows_missing_detector_keys_are_dropped_before_detection(broker, section, crafted):
    repo, root, source, job = broker
    analysis, bucket, detector = _detector_rows(section)
    valid = analysis[bucket][0]
    bad = {key: value for key, value in valid.items() if key != crafted.get("drop")}
    bad.update({key: value for key, value in crafted.items() if key != "drop"})
    bad["dst"] = "198.51.100.99"  # a separate observation, so only its own row is at stake
    analysis[bucket].append(bad)
    success(root, source, job.id, result={"packet_count": 1, "features": {}, section: analysis})
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert repo.get_job(job.id).status == JobStatus.DONE
    warnings = saved.session_artifacts["pipeline_warnings"]
    assert "parser_invalid_rows_dropped:1" in warnings
    assert not [warning for warning in warnings if warning.startswith("detector_failed")]
    assert saved.features[section][bucket] == [valid]
    found = [finding for finding in saved.findings if finding.detector == detector]
    assert len(found) == 1 and found[0].entities["ips"] == ["192.0.2.10", "198.51.100.20"]


@pytest.mark.parametrize("field,value", [("first_ts", -1e18), ("last_ts", 253402300800.0), ("pkt_times", [1e18])])
def test_out_of_range_flow_time_is_dropped_instead_of_failing_the_job(broker, field, value):
    repo, root, source, job = broker
    flow = {
        "src": "192.0.2.10",
        "dst": "198.51.100.20",
        "sport": "49152",
        "dport": "443",
        "proto": "tls",
        "transport": "tcp",
        "count": 1,
        "bytes": 104,
        "first_ts": 1_700_000_000.125,
        "last_ts": 1_700_000_000.125,
        "pkt_times": [1_700_000_000.125],
        "pkt_lens": [104],
    }
    hostile = flow | {"src": "192.0.2.11", field: value}
    success(root, source, job.id, result={"packet_count": 2, "features": {"flows": [flow, hostile]}})
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert repo.get_job(job.id).status == JobStatus.DONE
    assert saved.features["flows"] == [flow]
    assert "parser_invalid_rows_dropped:1" in saved.session_artifacts["pipeline_warnings"]
    assert saved.capture_metrics["first_seen"] == "2023-11-14T22:13:20.125000+00:00"


def test_capture_times_at_the_calendar_limits_reach_saved_evidence(broker):
    from app.pipeline.carve import CarveAccumulator

    repo, root, source, job = broker
    flow = {
        "src": "192.0.2.10",
        "dst": "198.51.100.20",
        "sport": "49152",
        "dport": "443",
        "proto": "tls",
        "transport": "tcp",
        "count": 1,  # The fixture capture is tiny, which bounds the packets a result may claim.
        "bytes": 104,
        "first_ts": -62135596800.0,  # 0001-01-01T00:00:00Z
        "last_ts": 253402300799.99997,  # the last float before year 10000
        "pkt_times": [-1.0],
        "pkt_lens": [104],
    }
    carver = CarveAccumulator(str(root))
    carver.consume_line("253402300799.999999\t0\ttext/plain\t3\t616263\t192.0.2.10\t198.51.100.20\n")
    carve = carver.results[0]
    result = {"packet_count": 1, "features": {"flows": [flow]}, "carved_items": [carve]}
    success(root, source, job.id, result=result)
    collect(repo)
    assert repo.get_job(job.id).status == JobStatus.DONE
    saved = repo.get_analysis(job.id + "_analysis")
    assert saved.features["flows"] == [flow]
    assert saved.session_artifacts["carved"] == [{k: v for k, v in carve.items() if k != "path"}]
    assert saved.capture_metrics["first_seen"] == "0001-01-01T00:00:00+00:00"
    assert saved.capture_metrics["last_seen"].startswith("9999-12-31T23:59:59.99")


def test_broker_recomputes_mapping_without_trusting_worker_claims(broker):
    repo, root, source, job = broker
    success(root, source, job.id, result={"features": {}, "attack_mapping": 1, "mitre_techniques": {"x": 1}})
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert saved is not None and isinstance(saved.attack_mapping, dict)
    assert not any(w.startswith("parser_invalid_rows_dropped:") for w in saved.session_artifacts["pipeline_warnings"])


@pytest.mark.parametrize("optional", [{}, {"dns_analysis": None, "tls_analysis": None, "duration_seconds": None}])
def test_legacy_worker_feature_evidence_is_validated_and_preserved(broker, optional):
    repo, root, source, job = broker
    http = {"alerts": {"basic_auth": 1}}
    success(root, source, job.id, result={"features": {"http_analysis": http}, **optional})
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert saved.features["http_analysis"] == http
    assert saved.dns_analysis is None and saved.tls_analysis is None
    assert saved.session_artifacts["duration_seconds"] is None


@pytest.mark.skipif(not (shutil.which("zeek") and shutil.which("tshark")), reason="requires Zeek and TShark")
@pytest.mark.parametrize(
    "capture,section",
    [("e2e_small.pcap", None), ("worker-dns.pcap", "dns_analysis"), ("worker-http.pcap", "http_analysis")],
)
def test_real_worker_result_reaches_saved_evidence(broker, monkeypatch, capture, section):
    from types import SimpleNamespace

    from app.agents import worker

    repo, root, source, job = broker
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root / "work"))

    monkeypatch.setattr("app.agents.provenance.get_config_manager", lambda: SimpleNamespace(load_saved=dict))
    fixture = Path(__file__).parent / "fixtures" / capture
    for destination in (source, root / "inbox" / job.id / "capture.pcap"):
        shutil.copyfile(fixture, destination)
    worker.process(job.id)
    isolation(root, job.id)
    output = json.loads((root / "results" / (job.id + ".json")).read_bytes())["result"]
    assert output["packet_count"] and output["features"]["flows"]
    if section:
        # Keep a small fixture while exercising the same per-row drop path as a large capture.
        key, cap = (
            ("top_queried", "MAX_TOP_QUERIED")
            if section == "dns_analysis"
            else ("suspicious_user_agents", "MAX_HTTP_FINDINGS")
        )
        rows = output[section][key]
        assert len(rows) >= 2
        monkeypatch.setattr("app.services.capture_schema." + cap, len(rows) - 1)
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert repo.get_job(job.id).status == JobStatus.DONE and saved is not None
    assert saved.packet_count == output["packet_count"]
    assert saved.features["flows"] == output["features"]["flows"]
    assert saved.session_artifacts["zeek_tables"] == output["zeek_tables"]
    assert saved.session_artifacts["ja3_records"] == output["ja3"]["records"]
    if section:
        preserved = saved.dns_analysis if section == "dns_analysis" else saved.features["http_analysis"]
        assert preserved[key] == rows[:-1]
        assert "parser_invalid_rows_dropped:1" in saved.session_artifacts["pipeline_warnings"]


def test_broker_keeps_carve_and_yara_metadata_without_worker_paths(broker):
    from app.pipeline.carve import CarveAccumulator
    from app.pipeline.runner import PipelineResult
    from app.pipeline.yara_scan import YARAMatch, YARAScanResult

    repo, root, source, job = broker
    carver = CarveAccumulator(str(root))
    carver.consume_line("1.25\t0\ttext/plain\t3\t616263\n")
    carve = carver.results[0]
    match = YARAMatch("fixture", [], {}, [], carve["path"], carve["sha256"])
    row = YARAScanResult(carve["path"], carve["sha256"], 3, matches=[match]).to_dict()
    yara = {"scanned": 1, "matched": 1, "results": [row]}
    result = PipelineResult(packet_count=1).to_dict() | {"features": {}, "carved_items": [carve], "yara_results": yara}
    success(root, source, job.id, result=result)
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert saved.session_artifacts["carved"] == [{k: v for k, v in carve.items() if k != "path"}]
    assert saved.yara_results["results"][0]["file_path"] == ""
    assert saved.yara_results["results"][0]["matches"][0]["file_path"] == ""
    assert saved.yara_results["scanned"] == yara["scanned"]


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (sqlite3.IntegrityError("constraint"), "evidence_persistence_failed"),
        (IndexError("stage"), "worker_result_invalid"),
    ],
)
def test_broker_finishes_later_result_after_one_fails(broker, monkeypatch, error, reason):
    repo, root, source, job = broker
    later = Job(id=JOB_B, case_id=job.case_id, pcap_path=str(source), options_json=job.options_json, kind=job.kind)
    repo.create_job(later)
    for pending in (job, later):
        success(root, source, pending.id)
    save = repo.save_analysis
    order = []

    def save_one(analysis, **kwargs):
        order.append(analysis.id)
        if analysis.id == job.id + "_analysis":
            raise error
        return save(analysis, **kwargs)

    glob = Path.glob
    monkeypatch.setattr(Path, "glob", lambda path, pattern: iter(sorted(glob(path, pattern))))
    monkeypatch.setattr(repo, "save_analysis", save_one)
    collect(repo)
    assert order == [job.id + "_analysis", later.id + "_analysis"]
    assert repo.get_job(job.id).error_code == reason
    assert not (root / "inbox" / job.id).exists()
    assert repo.get_job(later.id).status == JobStatus.DONE


@pytest.mark.parametrize("recovers", [True, False])
def test_broker_bounds_retries_and_skips_result_reads_during_backoff(broker, monkeypatch, recovers):
    repo, root, source, job = broker
    success(root, source, job.id)
    save = repo.save_analysis
    read = spool.read_output
    reads = []

    def read_counted(name, maximum):
        if name == job.id + ".json":
            reads.append(name)
        return read(name, maximum)

    monkeypatch.setattr(spool, "read_output", read_counted)
    monkeypatch.setattr(repo, "save_analysis", locked)
    now = time.time()
    collect(repo, now)
    collect(repo, now + 2)
    assert len(reads) == 1
    assert (root / "inbox" / job.id).exists()
    if recovers:
        monkeypatch.setattr(repo, "save_analysis", save)
    for offset in (30, 60, 90, 120):
        collect(repo, now + offset)
    if recovers:
        assert repo.get_job(job.id).status == JobStatus.DONE and len(reads) == 2
    else:
        assert repo.get_job(job.id).error_code == "evidence_persistence_failed" and len(reads) == 3
    assert not (root / "inbox" / job.id).exists()


def test_broker_retries_only_the_terminal_write_after_sqlite_budget_is_spent(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    now = time.time()
    close = spool.fail_active
    reads = []
    read = spool.read_output

    def track(name, maximum):
        if name == job.id + ".json":
            reads.append(name)
        return read(name, maximum)

    monkeypatch.setattr(spool, "read_output", track)
    monkeypatch.setattr(repo, "save_analysis", locked)
    monkeypatch.setattr(spool, "fail_active", locked)
    for offset in (0, 30, 60, 90):
        collect(repo, now + offset)
    assert repo.get_job(job.id).status in spool.ACTIVE and len(reads) == 3
    monkeypatch.setattr(spool, "fail_active", close)
    collect(repo, now + 120)
    assert repo.get_job(job.id).error_code == "evidence_persistence_failed" and len(reads) == 3
    assert not (root / "inbox" / job.id).exists()


def locked(*args, **kwargs):
    """What a SQLite write raises once its busy timeout expires."""
    raise sqlite3.OperationalError("database is locked")


@pytest.mark.parametrize("after_restart", ["intact", "capture_unavailable", "result_moved"])
def test_refused_completion_saves_nothing_so_no_failure_sits_beside_saved_evidence(broker, monkeypatch, after_restart):
    repo, root, source, job = broker
    success(root, source, job.id)
    save, analysis_id = repo.save_analysis, job.id + "_analysis"
    saves = []

    def track(analysis, **kwargs):
        saves.append(analysis.id)
        return save(analysis, **kwargs)

    monkeypatch.setattr(repo, "save_analysis", track)
    now = time.time()
    with monkeypatch.context() as inner:
        inner.setattr(repo, "_finish_job", locked)  # The job's done state is written inside the save.
        collect(repo, now)
    # The analysis and the job's completion share one transaction, so neither landed.
    assert saves == [analysis_id] and count(repo, "SELECT count(*) FROM analyses") == 0
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    monkeypatch.setattr(spool, "_collection_retries", {})  # A fresh broker process remembers nothing.
    later = now
    if after_restart == "capture_unavailable":
        source.rename(source.with_suffix(".unavailable"))
        collect(repo, later)  # The capture may be on a briefly unavailable volume: the result waits.
        assert repo.get_job(job.id).status == JobStatus.QUEUED
        later = now + spool.MAX_ACTIVE_SECONDS + 60
    elif after_restart == "result_moved":
        (root / "results" / (job.id + ".json")).rename(root / "results" / "moved")
        later = now + spool.MAX_ACTIVE_SECONDS + 10
        collect(repo, later)
        later += spool.DEADLINE_CONFIRM_SECONDS + 1
    collect(repo, later)
    finished = repo.get_job(job.id)
    if after_restart == "intact":
        assert finished.status == JobStatus.DONE and finished.error_code is None
        assert json.loads(finished.result_json)["analysis_id"] == analysis_id
        assert count(repo, "SELECT count(*) FROM analyses WHERE id=?", analysis_id) == 1
    else:
        # The job can still fail, but never beside saved evidence.
        assert finished.status == JobStatus.FAILED
        assert count(repo, "SELECT count(*) FROM analyses") == 0
        if after_restart == "capture_unavailable":
            assert finished.error_code == spool.RESULT_UNREADABLE


@pytest.mark.parametrize("after_restart", ["intact", "capture_unavailable", "result_moved"])
def test_saved_analysis_completes_its_job_before_dispatch_or_deadline(broker, monkeypatch, after_restart):
    repo, root, source, job = broker
    success(root, source, job.id)
    save, analysis_id = repo.save_analysis, job.id + "_analysis"

    def save_then_crash(analysis, **kwargs):
        save(analysis)  # Older brokers committed the analysis on its own ...
        raise SystemExit("restart")  # ... and could stop before the job's completion write.

    now = time.time()
    with monkeypatch.context() as inner:
        inner.setattr(repo, "save_analysis", save_then_crash)
        with pytest.raises(SystemExit, match="restart"):
            collect(repo, now)
    assert repo.get_analysis(analysis_id) is not None and repo.get_job(job.id).status == JobStatus.QUEUED
    monkeypatch.setattr(spool, "_collection_retries", {})  # A fresh broker process remembers nothing.
    saves = []
    monkeypatch.setattr(repo, "save_analysis", lambda analysis, **kwargs: saves.append(analysis.id))
    later = now
    if after_restart == "capture_unavailable":
        source.rename(source.with_suffix(".unavailable"))
    elif after_restart == "result_moved":
        (root / "results" / (job.id + ".json")).rename(root / "results" / "moved")
        later = now + spool.MAX_ACTIVE_SECONDS + 10
        collect(repo, later)
        later += spool.DEADLINE_CONFIRM_SECONDS + 1
    collect(repo, later)
    finished = repo.get_job(job.id)
    assert finished.status == JobStatus.DONE and finished.error_code is None
    receipt = json.loads(finished.result_json)
    assert receipt["analysis_id"] == analysis_id and receipt["case_id"] == job.case_id and receipt["evidence_saved"]
    # The stored analysis is the receipt: nothing is read or saved again.
    assert saves == [] and count(repo, "SELECT count(*) FROM analyses WHERE id=?", analysis_id) == 1
    assert not (root / "inbox" / job.id).exists()


def test_job_closed_during_collection_keeps_its_decision_and_no_analysis(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    extract = repo.extract_iocs

    def other_verdict_first(analysis):
        # Another broker records its own terminal verdict on this result while this one finalizes it.
        assert spool.fail_active(repo, job.id, "evidence_persistence_failed")
        return extract(analysis)

    monkeypatch.setattr(repo, "extract_iocs", other_verdict_first)
    collect(repo)
    closed = repo.get_job(job.id)
    assert closed.status == JobStatus.FAILED and closed.error_code == "evidence_persistence_failed"
    assert count(repo, "SELECT count(*) FROM analyses") == 0


def test_deadline_never_fails_a_job_whose_result_is_published(broker):
    repo, root, source, job = broker
    success(root, source, job.id)
    assert not spool.fail_active(repo, job.id, spool.DEADLINE_EXCEEDED)
    assert not spool.fail_active(repo, job.id, spool.INPUT_UNAVAILABLE)
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    # A verdict on the result itself still closes the job.
    assert spool.fail_active(repo, job.id, "worker_result_invalid")


def queued(repo, source, job_id=JOB_B, case_id="0123456789ab"):
    """Persist an agent job the broker has not staged yet, as the submission route does."""
    job = Job(
        id=job_id,
        case_id=case_id,
        pcap_path=str(source),
        options_json=json.dumps(OPTIONS),
        kind=JobKind.AGENT_ANALYSIS,
    )
    repo.create_job(job)
    return job


def test_locked_dispatch_stays_queued_while_published_results_finish(broker, monkeypatch):
    repo, root, source, finished = broker
    waiting = queued(repo, source)
    inbox = root / "inbox" / waiting.id
    inbox.mkdir()  # An earlier pass created the inbox and stopped before publishing the request.
    success(root, source, finished.id)
    fence, stage = spool._dispatchable, spool.dispatch
    staged = []

    @contextmanager
    def busy(repo_, job):
        if job.id == waiting.id:
            # What BEGIN IMMEDIATE raises once SQLite's busy timeout expires.
            raise sqlite3.OperationalError("database is locked")
        with fence(repo_, job) as active:
            yield active

    def tracked(job, repo_):
        staged.append(job.id)
        return stage(job, repo_)

    monkeypatch.setattr(spool, "_dispatchable", busy)
    monkeypatch.setattr(spool, "dispatch", tracked)
    collect(repo)
    assert repo.get_job(finished.id).status == JobStatus.DONE
    assert repo.get_analysis(finished.id + "_analysis").packet_count == 1
    assert staged == [waiting.id]  # A job with a published output is never dispatched again.
    held = repo.get_job(waiting.id)
    assert held.status == JobStatus.QUEUED and held.error_code is None
    assert inbox.is_dir() and list(inbox.iterdir()) == []
    monkeypatch.setattr(spool, "_dispatchable", fence)
    collect(repo)
    assert (inbox / "capture.pcap").read_bytes() == PCAP
    assert json.loads((inbox / "request.json").read_text())["job_id"] == waiting.id
    assert repo.get_job(waiting.id).status == JobStatus.QUEUED


@pytest.mark.parametrize("fault", ["request_disk_full", "fence_corrupt"])
def test_dispatch_failure_fails_only_its_job_after_the_fence_rolls_back(broker, monkeypatch, fault):
    repo, root, source, finished = broker
    waiting = queued(repo, source)
    success(root, source, finished.id)
    if fault == "request_disk_full":
        publish = spool.atomic_json

        def full(path, payload):
            if path.name == "request.json":
                raise OSError(errno.ENOSPC, "No space left on device")  # inside the publication fence
            return publish(path, payload)

        monkeypatch.setattr(spool, "atomic_json", full)
    else:
        fence = spool._dispatchable

        @contextmanager
        def corrupt(repo_, job):
            if job.id == waiting.id:
                raise sqlite3.DatabaseError("database disk image is malformed")
            with fence(repo_, job) as active:
                yield active

        monkeypatch.setattr(spool, "_dispatchable", corrupt)
    # The failure is settled under its own write fence. A dispatch fence this thread left open
    # would still hold the write lock, so that fence would time out and leave the job queued.
    monkeypatch.setattr(spool, "STATUS_WRITE_BUSY_MS", 0)
    collect(repo)
    failed = repo.get_job(waiting.id)
    assert failed.status == JobStatus.FAILED and failed.error_code == "worker_input_unavailable"
    assert not (root / "inbox" / waiting.id).exists() and source.is_file()
    assert repo.get_job(finished.id).status == JobStatus.DONE


def test_dispatch_racing_case_deletion_skips_the_deleted_job(broker, monkeypatch, caplog):
    repo, root, source, finished = broker
    repo.create_case(Case(id="fedcba987654", title="Deleted during dispatch"))
    waiting = queued(repo, source, case_id="fedcba987654")
    success(root, source, finished.id)
    copy = shutil.copyfile

    def delete_case_then_copy(source_path, destination, *args, **kwargs):
        if Path(destination).parent.name == waiting.id:
            # The analyst deletes the case while the broker copies the capture outside its fence.
            assert repo.delete_idle_case(waiting.case_id, retire_inputs=spool.quarantine_inputs)
        return copy(source_path, destination, *args, **kwargs)

    monkeypatch.setattr(shutil, "copyfile", delete_case_then_copy)
    collect(repo)
    assert repo.get_job(waiting.id) is None and repo.get_case(waiting.case_id) is None
    assert not (root / "inbox" / waiting.id).exists()
    assert repo.get_job(finished.id).status == JobStatus.DONE
    assert not [record for record in caplog.records if record.levelno >= logging.ERROR]


def test_refused_dispatch_failure_write_is_retried_without_restaging(broker, monkeypatch):
    repo, root, source, _ = broker
    waiting = queued(repo, source)
    stage, fence = spool.dispatch, spool._staging_fence
    staged = []

    def unstageable(job, repo_):
        if job.id != waiting.id:
            return stage(job, repo_)
        staged.append(job.id)
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(spool, "dispatch", unstageable)
    monkeypatch.setattr(spool, "_staging_fence", locked)
    now = time.time()
    collect(repo, now)
    assert repo.get_job(waiting.id).status == JobStatus.QUEUED
    monkeypatch.setattr(spool, "_staging_fence", fence)
    collect(repo, now + 1)  # still backing off: neither the write nor another dispatch runs
    assert repo.get_job(waiting.id).status == JobStatus.QUEUED
    collect(repo, now + spool._COLLECTION_BACKOFF_SECONDS + 1)
    assert repo.get_job(waiting.id).error_code == "worker_input_unavailable"
    assert staged == [waiting.id]
    assert not (root / "inbox" / waiting.id).exists()


@pytest.mark.parametrize("cause", ["concurrent_publisher", "post_publication_cleanup"])
def test_staging_error_never_fails_or_removes_a_published_request(broker, monkeypatch, cause):
    repo, root, source, finished = broker
    waiting = queued(repo, source)
    success(root, source, finished.id)
    inbox = root / "inbox" / waiting.id
    if cause == "concurrent_publisher":
        copy = shutil.copyfile

        def lose_to_the_submission_route(*args, **kwargs):
            with monkeypatch.context() as inner:
                inner.setattr(shutil, "copyfile", copy)
                dispatch(waiting, repo)  # The request handler publishes while the broker still copies.
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(shutil, "copyfile", lose_to_the_submission_route)
    else:
        unlink = Path.unlink

        def failed_cleanup(path, *args, **kwargs):
            if path.parent == inbox and path.name.startswith(".capture-") and (inbox / "request.json").is_file():
                raise OSError(errno.EIO, "Input/output error")  # after the rename published the request
            return unlink(path, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", failed_cleanup)
    collect(repo)
    held = repo.get_job(waiting.id)
    assert held.status == JobStatus.QUEUED and held.error_code is None
    assert (inbox / "capture.pcap").read_bytes() == PCAP
    assert json.loads((inbox / "request.json").read_text())["job_id"] == waiting.id
    assert repo.get_job(finished.id).status == JobStatus.DONE


def test_refused_staging_failure_write_never_overrides_a_later_publication_or_result(broker, monkeypatch):
    repo, root, source, _ = broker
    waiting = queued(repo, source)
    writers = []

    def full_while_locked(*args, **kwargs):
        writer = sqlite3.connect(repo._db_path)
        writer.execute("BEGIN IMMEDIATE")  # Another writer holds SQLite while the failure is recorded.
        writers.append(writer)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(spool, "STATUS_WRITE_BUSY_MS", 50)
    now = time.time()
    with monkeypatch.context() as inner:
        inner.setattr(shutil, "copyfile", full_while_locked)
        try:
            collect(repo, now)
        finally:
            for writer in writers:
                writer.close()
    assert writers and repo.get_job(waiting.id).status == JobStatus.QUEUED
    dispatch(waiting, repo)  # The submission route's retry publishes the request meanwhile.
    collect(repo, now + spool._COLLECTION_BACKOFF_SECONDS + 1)
    held = repo.get_job(waiting.id)
    assert held.status == JobStatus.QUEUED and held.error_code is None
    assert (root / "inbox" / waiting.id / "request.json").is_file()
    success(root, source, waiting.id)  # The launcher answers the published request.
    collect(repo, now + 2 * spool._COLLECTION_BACKOFF_SECONDS + 2)
    assert repo.get_job(waiting.id).status == JobStatus.DONE
    assert repo.get_analysis(waiting.id + "_analysis") is not None


def test_unreadable_job_after_a_staging_error_stays_for_the_next_pass(broker, monkeypatch):
    repo, root, source, finished = broker
    waiting = queued(repo, source)
    success(root, source, finished.id)
    stage, get, fence = spool.dispatch, repo.get_job, spool._staging_fence

    def unreadable(job_id):
        if job_id == waiting.id:
            raise sqlite3.DatabaseError("cannot read job page")
        return get(job_id)

    @contextmanager
    def unreadable_fence(repo_, job_id):
        if job_id == waiting.id:
            raise sqlite3.DatabaseError("cannot read job page")
        with fence(repo_, job_id) as conn:
            yield conn

    def staging(job, repo_):
        if job.id != waiting.id:
            return stage(job, repo_)
        # The staging operation fails, and so does every later read of this job's row.
        monkeypatch.setattr(repo, "get_job", unreadable)
        monkeypatch.setattr(spool, "_staging_fence", unreadable_fence)
        raise sqlite3.DatabaseError("cannot read job page")

    monkeypatch.setattr(spool, "dispatch", staging)
    now = time.time()
    collect(repo, now)
    assert get(finished.id).status == JobStatus.DONE
    assert get(waiting.id).status == JobStatus.QUEUED
    monkeypatch.setattr(repo, "get_job", get)
    monkeypatch.setattr(spool, "_staging_fence", fence)
    collect(repo, now + spool._COLLECTION_BACKOFF_SECONDS + 1)
    assert get(waiting.id).error_code == "worker_input_unavailable"


def test_indeterminate_request_lookup_keeps_a_published_job(broker, monkeypatch):
    repo, root, source, sibling = broker
    waiting = queued(repo, source)
    success(root, source, sibling.id)
    inbox = root / "inbox" / waiting.id
    request = inbox / "request.json"
    copy, lstat, faults = shutil.copyfile, os.lstat, []

    def lose_then_lose_metadata(*args, **kwargs):
        with monkeypatch.context() as inner:
            inner.setattr(shutil, "copyfile", copy)
            dispatch(waiting, repo)  # The submission route publishes while the broker still copies.

        def unreadable(path, *args, **kwargs):
            if Path(path) == request and not faults:
                faults.append(path)
                raise OSError(errno.EIO, "Input/output error")  # The settlement's lookup cannot tell.
            return lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", unreadable)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(shutil, "copyfile", lose_then_lose_metadata)
    now = time.time()
    collect(repo, now)
    assert faults and repo.get_job(waiting.id).status == JobStatus.QUEUED
    assert (inbox / "capture.pcap").read_bytes() == PCAP and request.is_file()
    assert repo.get_job(sibling.id).status == JobStatus.DONE
    collect(repo, now + spool._COLLECTION_BACKOFF_SECONDS + 1)  # The lookup works again: still published.
    held = repo.get_job(waiting.id)
    assert held.status == JobStatus.QUEUED and held.error_code is None and request.is_file()


def test_result_published_during_a_failed_restage_goes_to_the_collector(broker, monkeypatch):
    repo, root, source, sibling = broker
    waiting = queued(repo, source)
    success(root, source, sibling.id)
    dispatch(waiting, repo)
    inbox = root / "inbox" / waiting.id
    inbox.rename(root / "moved-inbox")  # The published inbox disappears, so the broker stages it again.

    def answered_while_copying(*args, **kwargs):
        success(root, source, waiting.id)  # The launcher had already run the request it read.
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(shutil, "copyfile", answered_while_copying)
    collect(repo)
    finished = repo.get_job(waiting.id)
    assert finished.status == JobStatus.DONE and finished.error_code is None
    assert count(repo, "SELECT count(*) FROM analyses WHERE id=?", waiting.id + "_analysis") == 1
    assert repo.get_job(sibling.id).status == JobStatus.DONE


def test_result_published_at_the_deadline_goes_to_the_collector(broker, monkeypatch):
    repo, root, source, job = broker
    later = time.time() + 2 * spool.MAX_ACTIVE_SECONDS
    collect(repo, later)  # The first pass sees the deadline expired.
    close, decisions = spool.fail_active, []

    def published_before_the_write(repo_, job_id, reason, **kwargs):
        # The launcher publishes after the broker's own check and before the failure write.
        success(root, source, job_id)
        decisions.append(close(repo_, job_id, reason, **kwargs))
        return decisions[-1]

    monkeypatch.setattr(spool, "fail_active", published_before_the_write)
    collect(repo, later + spool.DEADLINE_CONFIRM_SECONDS + 1)
    assert decisions == [False]
    finished = repo.get_job(job.id)
    assert finished.status == JobStatus.DONE and finished.error_code is None
    assert count(repo, "SELECT count(*) FROM analyses WHERE id=?", job.id + "_analysis") == 1


def test_older_broker_save_is_completed_without_a_second_snapshot(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    save, analysis_id = repo.save_analysis, job.id + "_analysis"
    older = []

    def older_broker_commits_first(analysis, **kwargs):
        # Another broker, of the previous version, saves this result after our enumeration.
        save(dataclasses.replace(analysis, analyzed_at=analysis.analyzed_at - timedelta(seconds=5)))
        older.append(
            (
                repo.get_analysis(analysis_id).analyzed_at,
                count(repo, "SELECT count(*) FROM evidence_snapshots WHERE analysis_id=?", analysis_id),
                count(repo, "SELECT count(*) FROM evidence_records WHERE analysis_id=?", analysis_id),
            )
        )
        return save(analysis, **kwargs)

    monkeypatch.setattr(repo, "save_analysis", older_broker_commits_first)
    collect(repo)
    stamp, snapshots, records = older[0]
    assert snapshots == 1 and records > 0
    assert repo.get_job(job.id).status == JobStatus.DONE
    # The existing analysis is the receipt: no UPSERT, no second snapshot, the same evidence.
    assert repo.get_analysis(analysis_id).analyzed_at == stamp
    assert count(repo, "SELECT count(*) FROM evidence_snapshots WHERE analysis_id=?", analysis_id) == 1
    assert count(repo, "SELECT count(*) FROM evidence_records WHERE analysis_id=?", analysis_id) == records


@pytest.mark.parametrize("mismatch", ["analysis_id", "case", "receipt", "job_kind"])
def test_completion_must_name_the_agent_job_its_analysis_belongs_to(broker, mismatch):
    repo, root, source, job = broker
    analysis = Analysis(id=job.id + "_analysis", case_id=job.case_id, pcap_path=str(source))
    receipt = spool.completion_receipt(job.id, job.case_id)
    if mismatch == "analysis_id":
        analysis.id = "different_analysis"
    elif mismatch == "case":
        repo.create_case(Case(id="fedcba987654", title="Other"))
        analysis.case_id = "fedcba987654"
    elif mismatch == "receipt":
        receipt = spool.completion_receipt(JOB_B, job.case_id)
    else:
        with closing(repo._get_conn()) as conn:
            conn.execute("UPDATE jobs SET kind='analysis' WHERE id=?", (job.id,))
            conn.commit()
    with pytest.raises(ValueError, match="does not match"):
        repo.save_analysis(analysis, complete_job=(job.id, receipt))
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    assert count(repo, "SELECT count(*) FROM analyses") == 0


@pytest.mark.parametrize("step", ["retire_case_inputs", "_recover_quarantine", "reap_inputs"])
def test_persistent_cleanup_error_never_escapes_a_pass_and_warns_once(broker, monkeypatch, caplog, step):
    repo, root, source, job = broker
    success(root, source, job.id)
    inbox = root / "inbox"
    # Reaped in sorted order: an interrupted discard, an interrupted case deletion, an orphan inbox.
    leftover = inbox / (".discard-" + JOB_B + "-" + "1" * 32)
    leftover.mkdir()
    (inbox / (".retire-" + JOB_B + "-" + "2" * 32)).mkdir()
    orphan = inbox / "j_000000000000000c"
    orphan.mkdir()
    monkeypatch.setattr(spool, step, locked)
    now = time.time()
    for offset in (0, 2, 4):
        collect(repo, now + offset)
    assert repo.get_job(job.id).status == JobStatus.DONE
    # Only the failing step is skipped; the rest of the reaper still runs on every pass.
    assert leftover.exists() == orphan.exists() == (step == "reap_inputs")
    warnings = [r for r in caplog.records if r.name == spool.__name__ and r.levelno >= logging.WARNING]
    assert len(warnings) == 1 and "database is locked" in warnings[0].getMessage()


def test_cold_start_lock_defers_the_backfill_and_still_collects(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    legacy = queued(repo, source)
    with closing(repo._get_conn()) as conn:
        conn.execute("UPDATE jobs SET status='cancelled', finished_at=NULL WHERE id=?", (legacy.id,))
        conn.commit()
    connect = repo._get_conn

    def impatient():
        conn = connect()
        conn.execute("PRAGMA busy_timeout=0")
        return conn

    monkeypatch.setattr(repo, "_get_conn", impatient)
    now = time.time()
    with closing(connect()) as writer:
        writer.execute("BEGIN IMMEDIATE")  # Another process holds the write lock as the broker starts.
        collect(repo, now)
        assert repo.get_job(job.id).status == JobStatus.QUEUED
    assert repo.get_job(legacy.id).finished_at is None
    collect(repo, now + 60)
    assert repo.get_job(job.id).status == JobStatus.DONE
    assert repo.get_job(legacy.id).finished_at is not None  # The deferred backfill ran once the lock cleared.


def test_locked_job_enumeration_ends_the_pass_for_a_retry(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    with monkeypatch.context() as inner:
        inner.setattr(repo, "_get_conn", locked)
        collect(repo)
    collect(repo)
    assert repo.get_job(job.id).status == JobStatus.DONE


@pytest.mark.parametrize("stage", ["dispatch", "heartbeat", "failure"])
def test_contended_broker_bookkeeping_never_holds_up_the_next_result(broker, monkeypatch, stage):
    repo, root, source, sibling = broker
    success(root, source, sibling.id)
    waiting = queued(repo, source)
    if stage == "heartbeat":
        dispatch(waiting, repo)
        atomic_json(root / "results" / (waiting.id + ".heartbeat"), {"heartbeat": time.time()})
    elif stage == "failure":
        failed_result(root, waiting.id)
    spool.ensure_once(repo, "agent_cancel_backfill", lambda: spool._backfill_cancelled(repo))
    glob, read = Path.glob, spool.read_output
    monkeypatch.setattr(Path, "glob", lambda path, pattern: iter(sorted(glob(path, pattern), reverse=True)))
    monkeypatch.setattr(spool, "STATUS_WRITE_BUSY_MS", 100)
    ready, release, reads = threading.Event(), threading.Event(), []

    def writer():
        with closing(sqlite3.connect(repo._db_path)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            ready.set()
            release.wait(1.6)

    def timed(name, maximum):
        if name == sibling.id + ".json":
            reads.append(time.monotonic() - started)
        return read(name, maximum)

    monkeypatch.setattr(spool, "read_output", timed)
    thread = threading.Thread(target=writer)
    thread.start()
    assert ready.wait(5)
    started = time.monotonic()
    try:
        collect(repo)
    finally:
        release.set()
        thread.join(5)
    # Each bookkeeping write gives up after the short timeout; only the sibling's own save waits.
    assert len(reads) == 1 and reads[0] < 1.0
    assert repo.get_job(sibling.id).status == JobStatus.DONE
    assert repo.get_job(waiting.id).status == JobStatus.QUEUED


def test_due_expiry_maintenance_never_extends_a_status_write(broker, monkeypatch):
    repo, root, source, job = broker
    with closing(sqlite3.connect(repo._db_path)) as seed:
        seed.execute("INSERT INTO agent_state(name,value) VALUES('ioc_expiry:123456','2001-01-01')")
        seed.commit()
    monkeypatch.setattr(spool, "STATUS_WRITE_BUSY_MS", 100)
    with closing(sqlite3.connect(repo._db_path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        started = time.monotonic()
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            spool.fail_active(repo, job.id, spool.DEADLINE_EXCEEDED)
        waited = time.monotonic() - started
    assert waited < 1.0 and repo.get_job(job.id).status == JobStatus.QUEUED


def test_late_heartbeat_never_moves_a_closed_jobs_progress(broker, monkeypatch):
    repo, root, source, job = broker
    atomic_json(root / "results" / (job.id + ".heartbeat"), {"heartbeat": time.time()})
    read, competing = spool.read_output, []

    def another_collector_finishes(name, maximum):
        if name == job.id + ".heartbeat" and not competing:
            competing.append(name)
            success(root, source, job.id)
            collect(repo)  # A second collector completes the job between this one's checks and its relay.
            assert repo.get_job(job.id).progress_percent == 100
        return read(name, maximum)

    monkeypatch.setattr(spool, "read_output", another_collector_finishes)
    collect(repo)
    finished = repo.get_job(job.id)
    assert competing and finished.status == JobStatus.DONE
    assert finished.progress_percent == 100 and finished.progress_stage == "Complete"


def fail_opening(monkeypatch, name, times):
    """Fail ``times`` opens of one spool output the way the broker opens it, with EIO."""
    real_open, faults = os.open, []

    def intermittent(path, flags, *args, **kwargs):
        if path == name and kwargs.get("dir_fd") is not None and len(faults) < times:
            faults.append(path)
            raise OSError(errno.EIO, "Input/output error")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", intermittent)
    return faults


def test_provenance_reuses_the_capture_size_already_read(broker, monkeypatch):
    """One capture-size read per collection: a fault on a second read can't fail a validated result."""
    repo, root, source, job = broker
    success(root, source, job.id)
    real_getsize, reads = os.path.getsize, []

    def size_once(path):
        if os.fspath(path) == os.fspath(job.pcap_path):
            reads.append(path)
            if len(reads) > 1:
                raise OSError(errno.EIO, "Input/output error")
        return real_getsize(path)

    monkeypatch.setattr(os.path, "getsize", size_once)
    collect(repo)
    done = repo.get_job(job.id)
    assert done.status == JobStatus.DONE and done.error_code is None
    assert len(reads) == 1
    analysis = repo.get_analysis(job.id + "_analysis")
    assert analysis.session_artifacts["evidence_provenance"]["input_bytes"] == real_getsize(job.pcap_path)


@pytest.mark.parametrize("unreadable", [".json", ".isolation"])
def test_transient_result_read_error_keeps_a_valid_result_for_a_later_pass(broker, monkeypatch, unreadable):
    repo, root, source, job = broker
    sibling = queued(repo, source)
    for pending in (job.id, sibling.id):
        success(root, source, pending)
    output = root / "results" / (job.id + ".json")
    published = output.read_bytes()
    assert published == (root / "results" / (sibling.id + ".json")).read_bytes()

    with monkeypatch.context() as inner:
        faults = fail_opening(inner, job.id + unreadable, 1)
        collect(repo)
    assert faults == [job.id + unreadable]
    held = repo.get_job(job.id)
    assert held.status == JobStatus.QUEUED and held.error_code is None  # Not "worker_result_invalid".
    assert output.read_bytes() == published and (root / "inbox" / job.id / "request.json").is_file()
    assert repo.get_job(sibling.id).status == JobStatus.DONE

    collect(repo, time.time() + 60)  # The read works again after the backoff.
    assert repo.get_job(job.id).status == JobStatus.DONE
    for done in (job.id, sibling.id):
        analysis_id = done + "_analysis"
        assert count(repo, "SELECT count(*) FROM analyses WHERE id=?", analysis_id) == 1
        assert count(repo, "SELECT count(*) FROM evidence_snapshots WHERE analysis_id=?", analysis_id) == 1


def test_result_unreadable_until_the_hard_deadline_fails_with_its_own_code(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    output = root / "results" / (job.id + ".json")
    published = output.read_bytes()
    faults = fail_opening(monkeypatch, output.name, 10**6)
    now = time.time()
    collect(repo, now)
    collect(repo, now + spool._COLLECTION_BACKOFF_SECONDS + 1)
    assert len(faults) == 2 and repo.get_job(job.id).status == JobStatus.QUEUED
    collect(repo, now + spool.MAX_ACTIVE_SECONDS + 60)
    failed = repo.get_job(job.id)
    assert failed.status == JobStatus.FAILED and failed.error_code == spool.RESULT_UNREADABLE
    assert output.read_bytes() == published and count(repo, "SELECT count(*) FROM analyses") == 0


def test_result_read_retries_back_off_within_a_bound(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    faults = fail_opening(monkeypatch, job.id + ".json", 10**6)
    # Passes take no simulated time, so the real duration of each pass cannot shift a retry by a second.
    monkeypatch.setattr(spool, "_monotonic", lambda: 0.0)
    now, attempts = time.time(), []
    for second in range(0, 600, 1):
        before = len(faults)
        collect(repo, now + second)
        if len(faults) > before:
            attempts.append(second)
    # The published contract (docs/AGENT_USAGE.md): 5 s, doubling, at most 60 s, retried until the 24-hour
    # hard deadline. These are the contract's own numbers, not production constants, so a changed cap or a
    # skipped retry fails: the read is tried every 60 s for the rest of the 600 s window, last at 555 s.
    assert spool.MAX_ACTIVE_SECONDS > 600
    assert attempts == [0, 5, 15, 35, 75, *range(135, 600, 60)]
    assert repo.get_job(job.id).status == JobStatus.QUEUED


def test_linked_result_is_invalid_without_a_retry(broker):
    repo, root, source, job = broker
    success(root, source, job.id)
    output = root / "results" / (job.id + ".json")
    target = root / "elsewhere.json"
    output.rename(target)
    output.symlink_to(target)  # A worker-controlled link is content that fails validation, not a read fault.
    collect(repo)
    assert repo.get_job(job.id).error_code == "worker_result_invalid"


def failed_result(root, job_id):
    atomic_json(root / "results" / (job_id + ".json"), {"ok": False, "error_code": "offline_worker_failed"})


def test_contended_status_write_waits_briefly_and_the_next_result_proceeds(broker, monkeypatch):
    repo, root, source, first = broker
    second = queued(repo, source)
    failed_result(root, first.id)
    success(root, source, second.id)
    glob, close = Path.glob, spool.fail_active
    monkeypatch.setattr(Path, "glob", lambda path, pattern: iter(sorted(glob(path, pattern))))
    monkeypatch.setattr(spool, "STATUS_WRITE_BUSY_MS", 100)
    waited = []

    def contended(repo_, job_id, reason):
        with closing(sqlite3.connect(repo_._db_path)) as writer:
            writer.execute("BEGIN IMMEDIATE")  # A real writer holds SQLite for the whole attempt.
            started = time.monotonic()
            try:
                return close(repo_, job_id, reason)
            finally:
                waited.append(time.monotonic() - started)

    monkeypatch.setattr(spool, "fail_active", contended)
    collect(repo)
    assert repo.get_job(first.id).status == JobStatus.QUEUED  # retried on a later pass
    assert repo.get_job(second.id).status == JobStatus.DONE
    # The default busy timeout is 30 seconds; a status write gives up far sooner.
    assert len(waited) == 1 and waited[0] < 2


def test_retry_backoff_counts_from_the_end_of_each_attempt(broker, monkeypatch):
    repo, root, source, job = broker
    failed_result(root, job.id)
    clock = [1000.0]
    monkeypatch.setattr(spool, "_monotonic", lambda: clock[0])
    close, attempts = spool.fail_active, []

    def slow_refusal(*args):
        clock[0] += 4  # SQLite waited four seconds before refusing the write.
        locked()

    def tracked(*args):
        attempts.append(args[1])
        return close(*args)

    now = time.time()
    with monkeypatch.context() as inner:
        inner.setattr(spool, "fail_active", slow_refusal)
        collect(repo, now)
    monkeypatch.setattr(spool, "fail_active", tracked)
    collect(repo, now + spool._COLLECTION_BACKOFF_SECONDS)  # five seconds after the pass, one after the attempt
    assert attempts == [] and repo.get_job(job.id).status == JobStatus.QUEUED
    collect(repo, now + 4.5 + spool._COLLECTION_BACKOFF_SECONDS)
    assert attempts == [job.id] and repo.get_job(job.id).error_code == "offline_worker_failed"


def test_broker_persists_complete_ja3_rows_from_isolated_worker(broker):
    from app.pipeline.ja3 import derive_ja3_evidence

    repo, root, source, job = broker
    isolation(root, job.id)
    ssl_log = root / "ssl.log"
    ssl_log.write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "8.8.8.8",
                "id.orig_p": 54321,
                "id.resp_p": 443,
                "server_name": "example.com",
                "ja3": "51c64c77e60f3980eea90869b68c58a8",
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
            }
        )
        + "\n"
    )
    evidence = derive_ja3_evidence({"ssl.log": str(ssl_log)})
    ja3_record = evidence.records[0]
    atomic_json(
        root / "results" / (job.id + ".json"),
        {
            "ok": True,
            "input_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "result": {
                "packet_count": 1,
                "features": {"flows": [], "artifacts": {"ips": ["8.8.8.8"], "ja3": [ja3_record["ja3"]]}},
                "beacon_df_records": [
                    {"src": "10.0.0.1", "dst": "8.8.8.8", "dport": "443", "score": 0.9, "cv": 0.1, "pkts": 20}
                ],
                "ja3": {"records": evidence.records, "summary": evidence.summary, "coverage": evidence.coverage},
            },
        },
    )
    collect(repo)
    saved = repo.get_analysis(job.id + "_analysis")
    assert saved is not None
    assert saved.session_artifacts["ja3_records"] == [ja3_record]
    assert saved.session_artifacts["ja3_analysis"]["total_tls_sessions"] == 1
    assert saved.features["beacon_records"] == saved.session_artifacts["beacon_records"]
    assert saved.capture_metrics["detectors"]["correlation"] == "available"


@pytest.mark.parametrize(
    ("perf", "valid"),
    [
        ({"yara_scan": {"wall_seconds": 0.25, "partial": True, "extra": "dropped field"}}, True),
        ({"yara_scan": {"wall_seconds": 10**400}}, False),
        ("bad block", False),
    ],
)
def test_broker_saves_evidence_with_sanitized_optional_perf(broker, caplog, perf, valid):
    repo, root, source, job = broker
    success(
        root,
        source,
        job.id,
        result={
            "packet_count": 1,
            "features": {"flows": [], "artifacts": {"ips": ["192.0.2.1"]}},
            "capture_metrics": {"perf": perf},
        },
    )
    collect(repo)
    assert repo.get_job(job.id).status == JobStatus.DONE
    saved = repo.get_analysis(job.id + "_analysis")
    assert saved.packet_count == 1
    if valid:
        stage = saved.capture_metrics["perf"]["stages"]["yara_scan"]
        assert stage["wall_seconds"] == 0.25
        assert stage["partial"] is True
        assert "extra" not in stage
    else:
        assert "perf" not in saved.capture_metrics
        assert "dropping invalid perf block" in caplog.text


def test_agent_submission_then_collection_persists_broker_trusted_offline_run_profile(tmp_path, monkeypatch):
    from pathlib import Path

    from fastapi.testclient import TestClient

    from app.api.app import create_app
    from app.api.deps import get_key_repo, get_queue, get_repo, get_settings

    root = tmp_path / "spool"
    monkeypatch.setenv("PCAP_HUNTER_AGENT_SPOOL", str(root))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "admin")
    for getter in (get_key_repo, get_queue, get_repo, get_settings):
        getter.cache_clear()

    class Queue:
        def dispatch(self, _job_id):
            pass

    from types import SimpleNamespace

    from app.detectors import profiles

    default = profiles.load_detection_profile()
    monkeypatch.setattr(profiles, "_ROOT", tmp_path)
    (tmp_path / "triage.yaml").write_text(default.path.read_text().replace("name: default", "name: triage"))
    monkeypatch.setattr(
        "app.agents.submission.get_config_manager",
        lambda: SimpleNamespace(load_saved=lambda: {"cfg_detection_profile": "triage"}),
    )
    monkeypatch.setattr("app.agents.submission.get_queue", lambda: Queue())
    try:
        repo = get_repo()
        credential = AgentRegistry(repo).create("Submitter", ["captures:submit"], [], rpm=600)
        response = TestClient(create_app()).post(
            "/api/v1/agent/captures",
            headers={"Authorization": "Bearer " + credential["key"], "Idempotency-Key": "profile-submit-0001"},
            files={"pcap": ("capture.pcap", PCAP)},
        )
        assert response.status_code == 202, response.text
        job = repo.get_job(response.json()["job_id"])
        assert job.kind == JobKind.AGENT_ANALYSIS
        assert json.loads(job.options_json)["detection_profile"] == "triage"
        dispatch(job, repo)
        request = json.loads((root / "inbox" / job.id / "request.json").read_text())
        assert request["detection_profile"] == "triage"
        source = Path(job.pcap_path)
        (root / "results").mkdir(parents=True, exist_ok=True)
        success(
            root,
            source,
            job.id,
            provenance={
                "run_profile": {"egress_policy": "full", "profile_sha256": "spoofed"},
                "tool_versions": {"zeek": "parser-asserted"},
                "rules_sha256": "parser-asserted",
            },
        )

        collect(repo)

        saved = repo.get_analysis(job.id + "_analysis")
        assert saved is not None
        provenance = saved.session_artifacts["evidence_provenance"]
        profile = provenance["run_profile"]
        assert profile["detection_profile"] == "triage"
        assert profile["detection_profile_hash"] == profiles.load_detection_profile("triage").sha256
        assert profile["egress_policy"] == "offline"
        assert profile["osint_enabled"] is False
        assert profile["llm_enabled"] is False
        assert profile["pyshark_packet_limit"] == OPTIONS["pyshark_packet_limit"]
        assert profile["tool_versions"] == {"agent_image_id": IMAGE}
        assert profile["rules_sha256"] is None
        assert len(profile["profile_sha256"]) == 64
        assert "run_profile" not in provenance.get("parser_asserted", {})
        assert provenance["parser_asserted"]["tool_versions"] == {"zeek": "parser-asserted"}
        assert provenance["parser_asserted"]["rules_sha256"] == "parser-asserted"
    finally:
        for getter in (get_key_repo, get_queue, get_repo, get_settings):
            getter.cache_clear()


@pytest.mark.parametrize("fault", ["dispatch_fence", "job_read"])
def test_admitted_submission_returns_its_receipt_while_staging_is_contended(tmp_path, monkeypatch, fault):
    from fastapi.testclient import TestClient

    from app.api.app import create_app
    from app.api.deps import get_key_repo, get_queue, get_repo, get_settings
    from app.services.jobs import DurableJobQueue

    root = tmp_path / "spool"
    monkeypatch.setenv("PCAP_HUNTER_AGENT_SPOOL", str(root))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "admin")
    for getter in (get_key_repo, get_queue, get_repo, get_settings):
        getter.cache_clear()
    try:
        repo = get_repo()
        queue = DurableJobQueue(repo, 10)
        monkeypatch.setattr("app.agents.submission.get_queue", lambda: queue)
        credential = AgentRegistry(repo).create("Submitter", ["captures:submit"], [], rpm=600)
        headers = {"Authorization": "Bearer " + credential["key"], "Idempotency-Key": "contended-submit-0001"}
        client = TestClient(create_app(), raise_server_exceptions=False)
        with monkeypatch.context() as inner:
            # Both fail the way SQLite does once a busy timeout expires after admission committed.
            if fault == "dispatch_fence":
                inner.setattr(spool, "_dispatchable", locked)
            else:
                inner.setattr(repo, "get_job", locked)
            first = client.post("/api/v1/agent/captures", headers=headers, files={"pcap": ("capture.pcap", PCAP)})
            replay = client.post("/api/v1/agent/captures", headers=headers, files={"pcap": ("capture.pcap", PCAP)})
        assert first.status_code == replay.status_code == 202, (first.text, replay.text)
        job_id = first.json()["job_id"]
        assert replay.json()["job_id"] == job_id and first.json()["status"] == "queued"
        assert count(repo, "SELECT count(*) FROM jobs") == 1 and repo.get_job(job_id).status == JobStatus.QUEUED
        assert not (root / "inbox" / job_id / "request.json").exists()
        collect(repo)  # The broker stages the committed job on its next pass.
        assert json.loads((root / "inbox" / job_id / "request.json").read_text())["job_id"] == job_id
    finally:
        for getter in (get_key_repo, get_queue, get_repo, get_settings):
            getter.cache_clear()


def test_upload_cleanup_failure_keeps_the_admission_outcome(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api.app import create_app
    from app.api.deps import get_key_repo, get_queue, get_repo, get_settings

    uploads = tmp_path / "uploads"
    monkeypatch.setenv("PCAP_HUNTER_AGENT_SPOOL", str(tmp_path / "spool"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "cases.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "admin")
    for getter in (get_key_repo, get_queue, get_repo, get_settings):
        getter.cache_clear()

    class Queue:
        def dispatch(self, _job_id):
            pass

    monkeypatch.setattr("app.agents.submission.get_queue", lambda: Queue())
    try:
        repo = get_repo()
        credential = AgentRegistry(repo).create("Submitter", ["captures:submit"], [], rpm=600, daily_submissions=1)
        headers = {"Authorization": "Bearer " + credential["key"], "Idempotency-Key": "cleanup-submit-0001"}
        client = TestClient(create_app(), raise_server_exceptions=False)

        def submit(content=PCAP):
            return client.post("/api/v1/agent/captures", headers=headers, files={"pcap": ("capture.pcap", content)})

        first = submit()
        assert first.status_code == 202, first.text
        unlink = Path.unlink

        def refuse_cleanup(path, *args, **kwargs):
            if path.parent == uploads and path.name.startswith("agent_"):
                raise OSError(errno.EIO, "Input/output error")
            return unlink(path, *args, **kwargs)

        with monkeypatch.context() as inner:
            inner.setattr(Path, "unlink", refuse_cleanup)
            replay, conflict = submit(), submit(PCAP + b"changed")
        assert replay.status_code == 202 and replay.json()["job_id"] == first.json()["job_id"]
        assert conflict.status_code == 409, conflict.text
        assert count(repo, "SELECT count(*) FROM jobs") == 1
    finally:
        for getter in (get_key_repo, get_queue, get_repo, get_settings):
            getter.cache_clear()


def test_broker_rejects_truncated_ja3_claim(broker):
    repo, root, source, job = broker
    isolation(root, job.id)
    atomic_json(
        root / "results" / (job.id + ".json"),
        {
            "ok": True,
            "input_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "result": {
                "features": {"flows": [], "artifacts": {"ips": []}},
                "ja3": {
                    "records": [],
                    "summary": {"total_tls_sessions": 1, "unique_ja3": 1, "malware_detected": False},
                    "coverage": "complete",
                },
            },
        },
    )
    collect(repo)
    assert repo.get_job(job.id).error_code == "worker_result_invalid"
    assert repo.get_case(job.case_id).analyses == []


def test_over_bound_isolated_worker_result_fails_without_saved_analysis(broker):
    repo, root, source, job = broker
    isolation(root, job.id)
    atomic_json(
        root / "results" / (job.id + ".json"),
        {
            "ok": False,
            "input_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "error_code": "agent_result_too_large",
        },
    )
    collect(repo)
    assert repo.get_job(job.id).error_code == "agent_result_too_large"
    assert repo.get_case(job.case_id).analyses == []


def test_worker_rejects_oversized_complete_ja3_before_publishing(tmp_path, monkeypatch):
    from app.agents import worker
    from app.contracts.analysis import Ja3Evidence
    from app.pipeline.runner import PipelineResult

    job_id = JOB_A
    case_id = "0123456789ab"
    inbox = tmp_path / "inbox" / job_id
    inbox.mkdir(parents=True)
    (inbox / "request.json").write_text(json.dumps({"job_id": job_id, "case_id": case_id}))
    (inbox / "capture.pcap").write_bytes(PCAP)
    results = tmp_path / "results"
    results.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_AGENT_INPUT", str(tmp_path / "inbox"))
    monkeypatch.setenv("PCAP_HUNTER_AGENT_OUTPUT", str(results))
    monkeypatch.setattr(worker, "MAX_WORKER_RESULT_BYTES", 512)
    monkeypatch.setattr(
        "app.pipeline.runner.run_pipeline",
        lambda *a, **kw: PipelineResult(
            case_id=case_id, features={"flows": [], "artifacts": {"ips": [], "domains": []}}
        ),
    )
    monkeypatch.setattr(
        "app.pipeline.ja3.derive_ja3_evidence",
        lambda *_: Ja3Evidence(
            records=[{"src": "10.0.0.1", "dst": "8.8.8.8", "ja3": "a" * 32, "server_name": "example.com" * 50}],
            summary={
                "total_tls_sessions": 1,
                "unique_ja3": 1,
                "malware_detected": False,
                "malware_ja3": [],
                "unknown_ja3": 1,
                "top_clients": {},
            },
            coverage="complete",
        ),
    )
    monkeypatch.setattr("app.agents.provenance.capture_provenance", lambda *a, **kw: {})

    with pytest.raises(worker.AgentResultTooLarge):
        worker.process(job_id)
    assert not (results / (job_id + ".json")).exists()


def count(repo, sql, *params):
    conn = repo._get_conn()
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


def test_job_without_a_launcher_fails_at_its_deadline_and_frees_the_queue(broker, monkeypatch):
    repo, root, _, job = broker
    monkeypatch.setattr(spool, "reap_inputs", lambda *args: None)
    now = time.time()
    collect(repo, now + 600 + 290)  # inside wall budget + queue-wait allowance
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    assert count(repo, "SELECT count(*) FROM jobs WHERE status IN ('queued','running')") == 1
    collect(repo, now + 600 + 310)
    # One stale-looking pass (for example right after a host resume) is not enough.
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    collect(repo, now + 600 + 310 + spool.DEADLINE_CONFIRM_SECONDS)
    failed = repo.get_job(job.id)
    assert failed.status == JobStatus.FAILED and failed.error_code == "agent_job_deadline_exceeded"
    assert failed.finished_at is not None  # reapable by job retention
    assert count(repo, "SELECT count(*) FROM jobs WHERE status IN ('queued','running')") == 0  # depth released
    # A launcher that appears later is told not to start the parser.
    assert json.loads((root / "inbox" / job.id / "cancel.json").read_text()) == {"cancelled": True}
    assert repo.get_case(job.case_id).analyses == []


def test_launcher_activity_extends_the_deadline_until_the_absolute_backstop(broker):
    repo, root, _, job = broker
    later = time.time() + 5000
    heartbeat = root / "results" / "launcher.heartbeat"
    atomic_json(heartbeat, {"heartbeat": later})
    os.utime(heartbeat, (later - 60, later - 60))
    collect(repo, later)  # the launcher is alive and busy with other jobs
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    # Another job's fresh heartbeat is launcher activity too (older launcher builds).
    heartbeat.unlink()
    other = root / "results" / (JOB_B + ".heartbeat")
    atomic_json(other, {"heartbeat": later})
    os.utime(other, (later - 60, later - 60))
    collect(repo, later)
    assert repo.get_job(job.id).status == JobStatus.QUEUED
    # A link is never trusted as a liveness signal.
    other.unlink()
    target = root / "elsewhere"
    target.write_text("{}")
    os.utime(target, (later, later))
    heartbeat.symlink_to(target)
    assert spool.launcher_last_seen(root / "results") is None
    heartbeat.unlink()
    # Alive but never reaching the job: the absolute backstop still ends it.
    far = time.time() + spool.MAX_ACTIVE_SECONDS + 100
    atomic_json(heartbeat, {"heartbeat": far})
    os.utime(heartbeat, (far - 5, far - 5))
    collect(repo, far)
    collect(repo, far + spool.DEADLINE_CONFIRM_SECONDS)
    assert repo.get_job(job.id).error_code == "agent_job_deadline_exceeded"


def test_one_stale_observation_is_forgotten_when_the_launcher_reappears(broker):
    repo, root, _, job = broker
    resumed = time.time() + 7200  # every timestamp looks two hours old after a suspend
    collect(repo, resumed)
    heartbeat = root / "results" / "launcher.heartbeat"
    atomic_json(heartbeat, {"heartbeat": resumed})
    os.utime(heartbeat, (resumed + 1, resumed + 1))
    collect(repo, resumed + spool.DEADLINE_CONFIRM_SECONDS)
    assert repo.get_job(job.id).status == JobStatus.QUEUED and not spool._overdue


def test_published_result_is_collected_even_long_after_the_deadline(broker):
    repo, root, source, job = broker
    success(root, source, job.id)
    collect(repo, time.time() + 100000)
    assert repo.get_job(job.id).status == JobStatus.DONE


def test_launcher_failure_code_is_trusted_only_without_parser_output(broker):
    repo, root, source, job = broker
    atomic_json(root / "results" / (job.id + ".json"), {"ok": False, "error_code": "agent_launcher_failed"})
    collect(repo)
    failed = repo.get_job(job.id)
    assert failed.status == JobStatus.FAILED and failed.error_code == "agent_launcher_failed"
    assert not (root / "inbox" / job.id).exists() and source.is_file()


def test_parser_cannot_claim_a_launcher_failure(broker):
    repo, root, _, job = broker
    isolation(root, job.id)  # parser bytes are only ever published beside this receipt
    atomic_json(root / "results" / (job.id + ".json"), {"ok": False, "error_code": "agent_launcher_failed"})
    collect(repo)
    assert repo.get_job(job.id).error_code == "offline_worker_failed"


def test_forged_future_completed_at_cannot_become_the_latest_analysis(broker):
    repo, root, source, job = broker
    forged = {
        "completed_at": "2999-01-01T00:00:00+00:00",
        "options": {"pyshark_packet_limit": 1, "osint_enabled": True},
        "tool_versions": {"tshark": "forged"},
        "rules_sha256": "f" * 64,
        "input_bytes": 1,
        "isolation": {"network": "host"},
        "unexpected": "x" * 100,
    }
    success(root, source, job.id, provenance=forged)
    before = datetime.now(UTC)
    collect(repo)
    result = json.loads(repo.get_job(job.id).result_json)
    analysis = repo.get_analysis(result["analysis_id"])
    assert analysis.analyzed_at.utcoffset() == timedelta(0)
    assert before - timedelta(seconds=5) <= analysis.analyzed_at <= datetime.now(UTC)
    stored = count(repo, "SELECT analyzed_at FROM analyses WHERE id=?", analysis.id)
    assert stored.endswith("+00:00") and not stored.startswith("2999")
    receipt = analysis.session_artifacts["evidence_provenance"]
    assert receipt["completed_at"] == analysis.analyzed_at.isoformat()
    # Broker-held facts at the top level ...
    assert receipt["options"] == {key: value for key, value in OPTIONS.items() if key != "_agent_id"}
    assert receipt["input_bytes"] == len(PCAP) and receipt["isolation"]["network"] == "none"
    assert "tool_versions" not in receipt and "rules_sha256" not in receipt
    # ... and parser claims only under an explicit, bounded key.
    assert receipt["parser_asserted"] == {key: forged[key] for key in forged if key not in {"isolation", "unexpected"}}
    manifest = EvidenceService(repo).manifest(analysis)
    assert manifest["coverage"]["provenance"] == "ingest_receipt"
    assert manifest["coverage"]["parser_limit"] == 200000  # what the broker submitted, not the parser's 1
    assert manifest["analyzed_at"] == analysis.analyzed_at.isoformat()


def test_oversized_parser_claims_are_dropped_not_stored(broker):
    repo, root, source, job = broker
    success(root, source, job.id, provenance={"tool_versions": {"tshark": "v" * 20000}})
    collect(repo)
    analysis = repo.get_analysis(job.id + "_analysis")
    assert analysis.session_artifacts["evidence_provenance"]["parser_asserted"] == {"omitted": "oversized"}


def test_old_receipt_shape_remains_readable(broker):
    repo, _, source, job = broker
    legacy = {"schema_version": "1", "options": {"pyshark_packet_limit": 7}, "tool_versions": {"tshark": "4"}}
    analysis = Analysis(
        id="legacy", case_id=job.case_id, pcap_path=str(source), session_artifacts={"evidence_provenance": legacy}
    )
    repo.save_analysis(analysis)
    manifest = EvidenceService(repo).manifest(analysis)
    assert manifest["coverage"]["parser_limit"] == 7 and manifest["provenance"]["tool_versions"] == {"tshark": "4"}


def cancel_like_the_route(repo, job_id):
    with AgentRegistry(repo).connection(write=True) as conn:
        conn.execute(
            "UPDATE jobs SET status='cancelled',finished_at=? WHERE id=? AND status IN ('queued','running')",
            (datetime.now().isoformat(), job_id),
        )
    request_stop(job_id, create=True)


def test_cancel_landing_during_collection_never_persists_an_analysis(broker, monkeypatch):
    repo, root, source, job = broker
    success(root, source, job.id)
    original = repo.extract_iocs

    def cancel_then_extract(analysis):
        # collect() already read the job as active; the cancel commits just before persistence.
        cancel_like_the_route(repo, job.id)
        return original(analysis)

    monkeypatch.setattr(repo, "extract_iocs", cancel_then_extract)
    collect(repo)
    assert repo.get_job(job.id).status == JobStatus.CANCELLED
    assert count(repo, "SELECT count(*) FROM analyses") == 0
    assert count(repo, "SELECT count(*) FROM iocs") == 0
    assert count(repo, "SELECT count(*) FROM evidence_snapshots") == 0
    assert count(repo, "SELECT count(*) FROM evidence_records") == 0
    # The output is the launcher's acknowledgement, so the disposable input goes too.
    assert not (root / "inbox" / job.id).exists() and source.is_file()
    collect(repo)  # and nothing is revived on a later pass
    assert repo.get_job(job.id).status == JobStatus.CANCELLED and count(repo, "SELECT count(*) FROM analyses") == 0


def test_database_refuses_an_analysis_for_a_cancelled_agent_job_only(broker):
    repo, _, source, job = broker
    cancel_like_the_route(repo, job.id)
    with pytest.raises(sqlite3.IntegrityError, match="agent_job_cancelled"):
        repo.save_analysis(Analysis(id=job.id + "_analysis", case_id=job.case_id, pcap_path=str(source)))
    # Ordinary analyses, and ones for jobs that are not cancelled, are unaffected.
    assert repo.save_analysis(Analysis(id="plain", case_id=job.case_id, pcap_path=str(source))) == "plain"
    other = JOB_B + "_analysis"
    assert repo.save_analysis(Analysis(id=other, case_id=job.case_id, pcap_path=str(source))) == other
    assert repo.save_analysis(Analysis(id=other, case_id=job.case_id, pcap_path=str(source), packet_count=2)) == other
    # An analysis saved before its job was cancelled can still be re-saved by an analyst.
    repo.create_job(
        Job(
            id=JOB_B,
            case_id=job.case_id,
            pcap_path=str(source),
            options_json=json.dumps(OPTIONS),
            kind=JobKind.AGENT_ANALYSIS,
        )
    )
    cancel_like_the_route(repo, JOB_B)
    assert repo.save_analysis(Analysis(id=other, case_id=job.case_id, pcap_path=str(source), packet_count=3)) == other
    assert repo.get_analysis(other).packet_count == 3


def test_cancelled_job_that_was_never_dispatched_is_cleaned_after_a_grace(broker):
    repo, root, source, job = broker
    cancel_like_the_route(repo, job.id)
    assert repo.get_job(job.id).finished_at is not None
    folder = root / "inbox" / job.id
    collect(repo)  # a live launcher still gets a moment to acknowledge it
    assert (folder / "cancel.json").exists() and (folder / "capture.pcap").exists()
    stale = root / "inbox" / (".discard-" + JOB_B + "-leftover")
    stale.mkdir()
    (stale / "capture.pcap").write_bytes(PCAP)
    collect(repo, time.time() + spool.UNDISPATCHED_GRACE_SECONDS + 5)
    assert not folder.exists() and not stale.exists()
    assert list((root / "inbox").iterdir()) == []
    assert source.is_file()  # only the disposable copy is removed


def test_cancelled_job_a_launcher_started_waits_for_its_acknowledgement(broker):
    repo, root, _, job = broker
    heartbeat = root / "results" / (job.id + ".heartbeat")
    atomic_json(heartbeat, {"heartbeat": time.time()})
    collect(repo)
    assert repo.get_job(job.id).status == JobStatus.RUNNING
    cancel_like_the_route(repo, job.id)
    folder = root / "inbox" / job.id
    collect(repo, time.time() + spool.UNDISPATCHED_GRACE_SECONDS + 5)
    assert (folder / "cancel.json").exists()  # a parser may still be attached to this input
    atomic_json(root / "results" / (job.id + ".json"), {"ok": False, "error_code": "cancelled"})
    collect(repo)
    assert not folder.exists() and repo.get_job(job.id).status == JobStatus.CANCELLED


def test_input_removal_never_follows_a_link(broker, tmp_path):
    repo, root, _, job = broker
    protected = tmp_path / "protected"
    protected.mkdir()
    (protected / "keep.txt").write_text("keep")
    cancel_like_the_route(repo, job.id)
    folder = root / "inbox" / job.id
    for child in folder.iterdir():
        child.unlink()
    folder.rmdir()
    folder.symlink_to(protected, target_is_directory=True)
    request_stop(job.id)  # must not write through the link
    collect(repo, time.time() + 100000)
    spool.discard_input(job.id)
    spool.discard_input("../protected")
    assert sorted(path.name for path in protected.iterdir()) == ["keep.txt"]


def test_legacy_cancellations_gain_a_finish_time_for_retention(broker):
    repo, _, _, job = broker
    conn = repo._get_conn()
    conn.execute("UPDATE jobs SET status='cancelled',finished_at=NULL WHERE id=?", (job.id,))
    conn.commit()
    conn.close()
    collect(repo)
    assert repo.get_job(job.id).finished_at is not None


def test_workbench_job_mentioning_agent_id_is_never_touched_by_the_broker(broker, tmp_path):
    repo, root, source, _ = broker
    # Production shape of a workbench submission: the upload name is stored as display_name.
    workbench = {"display_name": "useragent_ids.pcap", "osint_enabled": False, "note": "x_agent_id y"}
    queued = Job(id=JOB_B, case_id="0123456789ab", pcap_path=str(source), options_json=json.dumps(workbench))
    repo.create_job(queued)
    cancelled = Job(
        id="j_000000000000000c", case_id="0123456789ab", pcap_path=str(source), options_json=json.dumps(workbench)
    )
    repo.create_job(cancelled)
    broken = Job(id="j_000000000000000d", case_id="0123456789ab", pcap_path=str(source), options_json="{_agent_id")
    repo.create_job(broken)
    conn = repo._get_conn()
    conn.execute("UPDATE jobs SET status='cancelled',finished_at=NULL WHERE id=?", (cancelled.id,))
    conn.commit()
    conn.close()
    # A stray folder that looks like an agent input must not be reaped for a workbench job.
    stray = root / "inbox" / cancelled.id
    stray.mkdir()
    (stray / "capture.pcap").write_bytes(PCAP)

    far = time.time() + spool.MAX_ACTIVE_SECONDS + 100
    collect(repo, far)
    collect(repo, far + spool.DEADLINE_CONFIRM_SECONDS)

    assert repo.get_job(JOB_A).error_code == "agent_job_deadline_exceeded"  # the real agent job still is
    for job_id in (queued.id, broken.id):
        untouched = repo.get_job(job_id)
        assert untouched.status == JobStatus.QUEUED and untouched.error_code is None
        assert not (root / "inbox" / job_id).exists()  # the capture was never copied to the parser inbox
    assert repo.get_job(cancelled.id).finished_at is None  # the legacy backfill is for agent jobs only
    assert (stray / "capture.pcap").exists()


def test_transport_failure_after_the_parser_started_fails_the_job_once(launcher):
    supervisor, engine, results = launcher
    container = JOB_A[2:] * 4
    original = engine.read_file

    def starved(target, *args):
        if target == container:
            raise DockerUnavailable("timed out")  # a parser starving the exec call
        return original(target, *args)

    engine.read_file = starved
    engine.stop_after = 6
    supervisor.serve()
    assert len(engine.creates(JOB_A)) == 1  # no second and third full run for a started parser
    assert json.loads((results / (JOB_A + ".json")).read_text()) == {
        "ok": False,
        "error_code": "agent_launcher_failed",
    }
    assert not (results / (JOB_A + ".isolation")).exists()  # trusted: written without parser output
    start = engine.events.index(("POST", f"/containers/{container}/start"))
    assert ("DELETE", f"/containers/{container}?force=1&v=0") in engine.events[start:]
    assert JOB_A not in supervisor.failures
    assert (results / (JOB_B + ".json")).read_bytes() == engine.result


def test_inspect_failure_after_start_is_not_retried_either(launcher):
    supervisor, engine, results = launcher
    original = engine.json

    def inspect_fails(method, path, payload=None):
        if path == f"/containers/{JOB_A[2:] * 4}/json":
            raise DockerUnavailable("connection reset")
        return original(method, path, payload)

    engine.json = inspect_fails
    engine.stop_after = 6
    supervisor.serve()
    assert len(engine.creates(JOB_A)) == 1
    assert json.loads((results / (JOB_A + ".json")).read_text())["error_code"] == "agent_launcher_failed"


def test_cleanup_failure_after_a_started_job_still_publishes_nothing(launcher):
    supervisor, engine, results = launcher
    container = JOB_A[2:] * 4
    engine.read_file = lambda *args: (_ for _ in ()).throw(DockerUnavailable("timed out"))
    original = engine.request

    def request(method, path):
        if method == "DELETE" and container in path:
            raise DockerUnavailable("timed out")
        return original(method, path)

    engine.request = request
    with pytest.raises(CleanupError):
        supervisor.serve()
    assert not (results / (JOB_A + ".json")).exists()  # a parser that may be alive is never acknowledged


def test_case_inbox_quarantine_rolls_back_and_recovers_after_interruption(broker):
    repo, root, _, job = broker
    inbox = root / "inbox" / job.id
    with pytest.raises(RuntimeError, match="commit failed"), spool.quarantine_inputs([job.id]):
        assert not inbox.exists()
        raise RuntimeError("commit failed")
    assert (inbox / "request.json").is_file()
    hidden = inbox.with_name(".retire-" + job.id + "-" + "1" * 32)
    inbox.rename(hidden)
    spool.reap_inputs(repo, time.time())
    assert (inbox / "request.json").is_file() and not hidden.exists()


@pytest.mark.parametrize("legacy_orphan", [False, True])
def test_stuck_retired_inbox_does_not_block_other_cleanup_or_repeat_warnings(
    broker, monkeypatch, caplog, legacy_orphan
):
    repo, root, _, job = broker
    repo.delete_case(job.case_id)
    other = root / "inbox" / JOB_B
    other.mkdir()
    atomic_json(other / "request.json", {"job_id": JOB_B, "case_id": "retired-case"})
    with closing(repo._get_conn()) as conn, conn:
        if legacy_orphan:
            conn.execute("DELETE FROM agent_capture_inputs WHERE job_id=?", (job.id,))
        conn.execute("INSERT INTO agent_capture_inputs(job_id,case_id,retired) VALUES (?, 'retired-case', 1)", (JOB_B,))
    orphan = root / "inbox" / "j_000000000000000c"
    orphan.mkdir()
    stuck = root / "inbox" / job.id
    rename = os.rename

    def busy(source, destination, **kwargs):
        if source == stuck:
            raise PermissionError("inbox is busy")
        return rename(source, destination, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", busy)
        for _ in range(3):
            spool.reap_inputs(repo, time.time())
        assert stuck.exists() and (stuck / "cancel.json").is_file()
        assert not other.exists() and not orphan.exists()
        with closing(repo._get_conn()) as conn, conn:
            expected = [] if legacy_orphan else [job.id]
            assert [r[0] for r in conn.execute("SELECT job_id FROM agent_capture_inputs")] == expected
        warnings = [r for r in caplog.records if r.levelname == "WARNING" and job.id in r.getMessage()]
        assert len(warnings) == 1
    spool.reap_inputs(repo, time.time())
    assert not stuck.exists()
    with closing(repo._get_conn()) as conn, conn:
        assert not conn.execute("SELECT job_id FROM agent_capture_inputs").fetchall()
