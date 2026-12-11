"""StageTimer measurements, the versioned perf block, and digest stability."""

from __future__ import annotations

import json
import logging
import sqlite3
import subprocess
from contextlib import closing

import pytest

from app.analysis.correlation import CorrelationResult, CorrelationSignal
from app.contracts.blobs import decode_blob, encode_blob
from app.contracts.perf import PERF_SCHEMA_VERSION, attach_perf, copy_perf, upgrade_perf
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.pipeline.perf import PerfCollector, normalize_peak_rss, rss_to_bytes
from app.pipeline.runner import PipelineResult
from scripts.bench_pipeline import compare_reports, detection_digest, perf_table


def test_rss_high_water_is_bytes_on_macos_and_kib_on_linux() -> None:
    """ru_maxrss is bytes on macOS and kibibytes on Linux. Both become bytes."""
    assert rss_to_bytes(2048, platform_name="darwin") == 2048
    assert rss_to_bytes(2048, platform_name="linux") == 2048 * 1024
    assert normalize_peak_rss(1000, 2500, "darwin") == 2500
    assert normalize_peak_rss(1000, 2500, "linux") == 2500 * 1024


def test_stage_timer_records_wall_when_platform_has_no_resource_module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.pipeline.perf.resource", None)
    monkeypatch.setattr("app.pipeline.perf.time.perf_counter", iter((1.0, 1.5)).__next__)

    collector = PerfCollector()
    with collector.stage("beacon"):
        pass

    stage = collector.to_block()["stages"]["beacon"]
    assert stage["wall_seconds"] == 0.5
    assert stage["child_cpu_seconds"] is None
    assert stage["peak_rss_bytes"] is None


def test_stage_timer_records_wall_child_cpu_rss_bytes_and_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    """One stage records a wall delta, a child-CPU delta, and the caller's byte counts."""
    ticks = iter((10.0, 10.25))
    child = iter((1.0, 1.4))
    monkeypatch.setattr("app.pipeline.perf.time.perf_counter", lambda: next(ticks))
    monkeypatch.setattr("app.pipeline.perf.child_cpu_seconds", lambda: next(child))
    monkeypatch.setattr("app.pipeline.perf.peak_rss_bytes", lambda: 4096)

    collector = PerfCollector()
    with collector.stage("carve", bytes_read=32) as sample:
        sample.mark_partial()
        sample.set_bytes(written=12)

    stage = collector.to_block()["stages"]["carve"]
    assert stage == {
        "wall_seconds": 0.25,
        "child_cpu_seconds": 0.4,
        "peak_rss_bytes": 4096,
        "bytes_read": 32,
        "bytes_written": 12,
        "partial": True,
    }


def test_stage_timer_clamps_a_negative_child_cpu_delta(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.pipeline.perf.time.perf_counter", lambda: 1.0)
    monkeypatch.setattr("app.pipeline.perf.child_cpu_seconds", iter((5.0, 4.0)).__next__)
    monkeypatch.setattr("app.pipeline.perf.peak_rss_bytes", lambda: 1)

    collector = PerfCollector()
    with collector.stage("beacon"):
        pass

    assert collector.to_block()["stages"]["beacon"]["child_cpu_seconds"] == 0.0


def test_stage_timer_orders_samples_canonically() -> None:
    collector = PerfCollector()
    with collector.stage("carve"):
        pass
    with collector.stage("pcap_count"):
        pass

    assert list(collector.to_block()["stages"]) == ["pcap_count", "carve"]


def test_timer_error_is_logged_and_dropped(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """A broken sampler must not fail the stage, and the stage error still propagates."""

    def explode() -> float:
        raise OSError("rusage unavailable")

    monkeypatch.setattr("app.pipeline.perf.child_cpu_seconds", explode)
    collector = PerfCollector()
    ran = False
    with caplog.at_level(logging.WARNING), collector.stage("zeek"):
        ran = True
    assert ran is True
    assert collector.to_block()["stages"] == {}
    assert "zeek" in caplog.text

    with pytest.raises(RuntimeError, match="detector failed"), collector.stage("dns_analysis"):
        raise RuntimeError("detector failed")


def test_real_peak_rss_read_is_nonnegative() -> None:
    """The host getrusage path returns bytes and does not raise."""
    assert peak_rss_bytes_nonnegative() >= 0


def peak_rss_bytes_nonnegative() -> int:
    from app.pipeline.perf import peak_rss_bytes

    return peak_rss_bytes()


def test_upgrade_on_read_fills_version_zero_and_drops_a_future_block() -> None:
    """An unversioned stage map becomes the current block. A newer version leaves the other metrics readable."""
    legacy = {
        "schema_version": 1,
        "kind": "capture_metrics",
        "data": {
            "packet_count": 4,
            "flow_count": 1,
            "perf": {"pcap_count": {"wall_seconds": 0.5, "child_cpu_seconds": 0.25, "peak_rss_bytes": 100}},
        },
    }
    decoded = decode_blob("capture_metrics", json.dumps(legacy))
    assert decoded["packet_count"] == 4
    assert decoded["flow_count"] == 1
    assert decoded["perf"]["schema_version"] == 1
    assert decoded["perf"]["stages"] == {
        "pcap_count": {
            "wall_seconds": 0.5,
            "child_cpu_seconds": 0.25,
            "peak_rss_bytes": 100,
            "bytes_read": None,
            "bytes_written": None,
            "partial": False,
        }
    }

    current = {"packet_count": 4, "perf": decoded["perf"]}
    assert (
        decode_blob("capture_metrics", encode_blob("capture_metrics", current, gzip_bytes=True))["perf"]
        == decoded["perf"]
    )

    untouched = {"packet_count": 4, "limitations": ["none"]}
    assert decode_blob("capture_metrics", encode_blob("capture_metrics", untouched)) == untouched

    future = {
        "schema_version": 1,
        "kind": "capture_metrics",
        "data": {"packet_count": 1, "perf": {"schema_version": 99, "stages": {}}},
    }
    assert decode_blob("capture_metrics", json.dumps(future)) == {"packet_count": 1}


@pytest.mark.parametrize(
    "perf",
    [
        {"schema_version": 2, "stages": {}},
        {"pcap_count": {"wall_seconds": 10**400}},
        {"pcap_count": {"wall_seconds": 0.1, "bytes_written": 2**63}},
        {"pcap_count": {"wall_seconds": 0.1, "partial": "yes"}},
        {"unrecognized": {"wall_seconds": 0.1}},
    ],
)
def test_bad_optional_perf_cannot_break_analysis_or_case_reads(tmp_path, caplog, perf):
    path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(path))
    case_id = repo.create_case(Case(title="perf"))
    metrics = {"packet_count": 4}
    attach_perf(metrics, perf)
    assert metrics == {"packet_count": 4}

    analysis_id = repo.save_analysis(
        Analysis(case_id=case_id, pcap_path="capture.pcap", capture_metrics=metrics | {"perf": perf})
    )
    assert repo.get_analysis(analysis_id).capture_metrics == metrics
    # Reproduce a historical writer which stored the invalid nested block.
    old = json.dumps({"schema_version": 1, "kind": "capture_metrics", "data": metrics | {"perf": perf}})
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE analyses SET capture_metrics_json = ? WHERE id = ?", (old, analysis_id))
    assert repo.get_analysis(analysis_id).capture_metrics == metrics
    assert repo.get_case(case_id).analysis_count == 1
    assert "dropping invalid perf block" in caplog.text


def test_perf_normalizes_only_recognized_fields():
    metrics = {"packet_count": 4}
    attach_perf(metrics, {"pcap_count": {"wall_seconds": 0.5, "extra": {"note": object()}}})
    assert "extra" not in metrics["perf"]["stages"]["pcap_count"]
    raw = {"pcap_count": {"wall_seconds": 0.5, "extra": {"note": object()}}}
    saved = encode_blob("capture_metrics", {"packet_count": 4, "perf": raw})
    assert decode_blob("capture_metrics", saved) == metrics


def test_upgrade_perf_is_idempotent_for_the_current_block() -> None:
    block = upgrade_perf({"beacon": {"wall_seconds": 1, "child_cpu_seconds": 0, "partial": False}})
    assert upgrade_perf(block) == block
    assert block["schema_version"] == PERF_SCHEMA_VERSION


def _detector_result() -> tuple[PipelineResult, list[dict], list[CorrelationResult]]:
    """Production-shaped detector outputs the digest actually hashes."""
    result = PipelineResult(
        dns_analysis={
            "dga_detections": [{"domain": "a.example", "score": 0.8}],
            "tunneling_detections": [],
            "fast_flux_detections": [],
            "nxdomain_analysis": {"rate": 0.1},
            "query_velocity": {"per_sec": 1.5},
            "alerts": {"dga_count": 1},
            "high_risk_domains": ["a.example"],
        },
        beacon_df_records=[{"src": "10.0.0.1", "dst": "192.0.2.1", "score": 0.5, "first_ts": 1_700_000_000.0}],
        tls_analysis={
            "alerts": {"high_risk_count": 1},
            "certificate_alerts": [{"dst_ip": "192.0.2.1", "type": "expired"}],
        },
        carved_items=[{"sha256": "ab" * 32, "content_length": 12}],
        capture_metrics={"packet_count": 10, "flow_count": 1, "detectors": {"dns": "available"}},
    )
    ja3_matches = [{"ja3": "769babcde1234567890abcde12345678", "src_ip": "10.0.0.1"}]
    correlations = [
        CorrelationResult(
            indicator="192.0.2.1",
            indicator_type="ip",
            signals=[CorrelationSignal(name="beacon_score", value=0.9, score=0.5, source="beacon")],
            composite_score=0.5,
            verdict="high",
        )
    ]
    return result, ja3_matches, correlations


def test_detection_digest_is_identical_with_and_without_the_perf_block() -> None:
    """Timing metadata must not change the digest. A real finding still does."""
    result, ja3_matches, correlations = _detector_result()
    without = detection_digest(result, ja3_matches=ja3_matches, correlations=correlations)
    result.capture_metrics = {
        **result.capture_metrics,
        "perf": {
            "schema_version": 1,
            "stages": {
                "pyshark_pass": {
                    "wall_seconds": 1.25,
                    "child_cpu_seconds": 0.5,
                    "peak_rss_bytes": 1024,
                    "bytes_read": 100,
                    "bytes_written": None,
                    "partial": True,
                }
            },
        },
    }
    with_perf = detection_digest(result, ja3_matches=ja3_matches, correlations=correlations)
    assert with_perf == without
    assert with_perf.encode("ascii") == without.encode("ascii")

    result.dns_analysis["dga_detections"][0]["score"] = 0.1
    assert detection_digest(result, ja3_matches=ja3_matches, correlations=correlations) != without


def test_saved_analysis_keeps_perf_through_the_metrics_blob(tmp_path) -> None:
    """The finalizer stores the block, and a reopen upgrades it in place."""
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="perf"))
    flow = {
        "src": "10.0.0.1",
        "dst": "192.0.2.1",
        "sport": "54321",
        "dport": "443",
        "proto": "tcp",
        "count": 4,
        "bytes": 400,
        "first_ts": 1_700_000_000,
        "last_ts": 1_700_000_010,
    }
    perf = {"pcap_count": {"wall_seconds": 0.2, "child_cpu_seconds": 0.1, "peak_rss_bytes": 2048, "bytes_read": 400}}
    base = dict(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="a" * 64,
        packet_count=4,
        features={"flows": [flow], "artifacts": {"ips": ["10.0.0.1"], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pcap_count"],
        warnings=[],
        duration_seconds=0.2,
        report="",
        provenance={"egress": {"policy": "offline"}},
        rdns_map={},
    )
    plain = finalize_analysis(FinalizationInput(**base), repo=repo)
    marked = finalize_analysis(FinalizationInput(**base, perf=perf), repo=repo)
    assert plain.capture_metrics.keys() - {"perf"} == marked.capture_metrics.keys() - {"perf"}
    for key, value in plain.capture_metrics.items():
        assert marked.capture_metrics[key] == value

    reloaded = repo.get_analysis(marked.id)
    assert reloaded.capture_metrics["perf"]["schema_version"] == 1
    assert reloaded.capture_metrics["perf"]["stages"]["pcap_count"]["wall_seconds"] == 0.2
    assert reloaded.capture_metrics["perf"]["stages"]["pcap_count"]["partial"] is False
    assert reloaded.capture_metrics["egress"] == {"policy": "offline"}


def test_copy_perf_keeps_the_block_when_metrics_are_rebuilt() -> None:
    rebuilt = {"packet_count": 1}
    copy_perf(
        {"packet_count": 9, "perf": {"schema_version": 1, "stages": {}}, "egress": {"policy": "offline"}}, rebuilt
    )
    assert rebuilt["perf"]["stages"] == {}
    assert "egress" not in rebuilt
    fresh: dict = {"packet_count": 1}
    attach_perf(fresh, {"schema_version": 99, "stages": {}})
    assert "perf" not in fresh


def test_run_pipeline_persists_partial_stage_samples(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Stubbed stages still produce a versioned perf block and keep their own results."""
    import pandas as pd

    import app.pipeline.runner as runner
    from app.pipeline.carve import CarveResults
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"0123456789abcdef")
    dns_log = tmp_path / "dns.log"
    http_log = tmp_path / "http.log"
    dns_log.write_bytes(b'{"query":"a.example"}\n')
    http_log.write_bytes(b'{"host":"a.example"}\n')
    zeek_bytes = dns_log.stat().st_size + http_log.stat().st_size
    features = {
        "flows": [
            {
                "src": "10.0.0.1",
                "dst": "192.0.2.1",
                "sport": "1",
                "dport": "443",
                "proto": "tcp",
                "count": 1,
                "bytes": 60,
                "pkt_times": [1.0],
                "pkt_lens": [60],
            }
        ],
        "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": [], "macs": []},
        "parse_stats": {"timed_out": True, "limit_reached": True, "lines_read": 1, "packet_limit": 1},
    }
    dns_result = {"alerts": {"dga_count": 2}, "dga_detections": [{"domain": "a.example", "score": 0.8}]}

    def truncated(_path, max_rows=None):
        frame = pd.DataFrame({"query": ["a.example"]})
        frame.attrs[runner.ATTR_TRUNCATED] = True
        frame.attrs[runner.ATTR_TOTAL_ROWS] = 10
        frame.attrs[runner.ATTR_BAD_LINES] = 0
        return frame

    monkeypatch.setattr(runner, "count_packets_fast", lambda _path, **_kwargs: 10)
    monkeypatch.setattr(runner, "parse_pcap_pyshark", lambda _path, **_kwargs: features)
    monkeypatch.setattr(
        runner, "run_zeek", lambda _path, _out, phase=None: {"dns.log": str(dns_log), "http.log": str(http_log)}
    )
    monkeypatch.setattr(runner, "load_zeek_any", truncated)
    monkeypatch.setattr(runner, "merge_zeek_dns", lambda _tables, current: current)
    monkeypatch.setattr(runner, "analyze_dns", lambda *_args, **_kwargs: dns_result)
    monkeypatch.setattr(
        runner, "analyze_certificates", lambda *_args, **_kwargs: {"timed_out": True, "certificate_alerts": []}
    )
    monkeypatch.setattr(runner, "rank_beaconing", lambda *_args, **_kwargs: pd.DataFrame())
    monkeypatch.setattr(
        runner,
        "carve_http_payloads",
        lambda *_args, **_kwargs: CarveResults([{"sha256": "ab" * 32, "content_length": "12"}], timed_out=True),
    )

    result = run_pipeline(
        str(pcap),
        "perf-case",
        PipelineOptions(osint_enabled=False, llm_enabled=False, do_yara=False),
        CallbackProgress(lambda _event: None),
    )

    assert result.dns_analysis == dns_result
    perf = result.capture_metrics["perf"]
    assert perf["schema_version"] == 1
    stages = perf["stages"]
    assert stages["pyshark_pass"]["partial"] is True
    assert stages["pyshark_pass"]["bytes_read"] is None
    assert stages["zeek"]["partial"] is True
    assert stages["zeek"]["bytes_read"] == 16
    assert stages["zeek"]["bytes_written"] == zeek_bytes
    assert stages["dns_analysis"]["partial"] is True
    assert stages["tls_certs"]["partial"] is True
    assert stages["tls_certs"]["bytes_read"] is None
    assert stages["carve"]["partial"] is True
    assert stages["carve"]["bytes_read"] is None
    assert stages["carve"]["bytes_written"] is None
    assert stages["http_analysis"]["partial"] is True
    assert stages["pcap_count"]["partial"] is False
    assert "attack_mapping" in stages
    assert list(stages).index("pcap_count") < list(stages).index("carve")


@pytest.mark.parametrize("exit_code", [None, 2, 0], ids=["missing", "failed", "complete"])
def test_parser_bytes_require_confirmed_capture_scan(monkeypatch, tmp_path, exit_code):
    from app.pipeline import pyshark_pass, runner, tls_certs
    from app.pipeline.progress import CallbackProgress
    from tests.test_pyshark_robustness import FakePopen, _line

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    ssl_log = tmp_path / "ssl.log"
    ssl_log.write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "192.0.2.3",
                "id.resp_p": 443,
                "subject": "CN=example.com",
            }
        )
        + "\n"
    )
    monkeypatch.setattr(runner, "run_zeek", lambda *_a, **_kw: {"ssl.log": str(ssl_log)})

    def find_tshark(*_a, **_kw):
        return "tshark" if exit_code is not None else None

    monkeypatch.setattr(pyshark_pass, "find_bin", find_tshark)
    monkeypatch.setattr(tls_certs, "find_bin", find_tshark)
    for module in (pyshark_pass, tls_certs):
        monkeypatch.setattr(module, "parser_command", lambda argv: (argv, {}))

    commands = []

    def popen(argv, **_kwargs):
        commands.append(argv)
        fields = [_line(1)] if "frame.len" in argv else []
        return FakePopen(fields, exit_code=exit_code)

    monkeypatch.setattr(subprocess, "Popen", popen)
    result = runner.run_pipeline(
        str(pcap),
        "capture-byte-coverage",
        # The one record is under the limit, so TShark's exit shows it read to the end.
        runner.PipelineOptions(pre_count=False, do_carve=False, pyshark_packet_limit=2),
        CallbackProgress(lambda _event: None),
    )

    assert len(commands) == (0 if exit_code is None else 2)
    assert result.tls_analysis["zeek_ssl_summary"]["total"] == 1
    assert len(result.features["flows"]) == (0 if exit_code is None else 1)
    expected = pcap.stat().st_size if exit_code == 0 else None
    stages = result.capture_metrics["perf"]["stages"]
    assert stages["pyshark_pass"]["bytes_read"] == expected
    assert stages["tls_certs"]["bytes_read"] == expected
    if exit_code == 0:
        assert stages["pyshark_pass"]["partial"] is False


@pytest.mark.parametrize("pre_count", [False, True])
def test_a_parse_that_used_its_packet_limit_reads_part_of_the_capture(monkeypatch, tmp_path, pre_count):
    # TShark's -c 1 printed one record and exited 0; the capture holds 2 packets.
    from app.pipeline import pyshark_pass, runner, tls_certs
    from app.pipeline.progress import CallbackProgress
    from tests.test_pyshark_robustness import FakePopen, _line

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    monkeypatch.setattr(tls_certs, "find_bin", lambda *_a, **_kw: None)
    monkeypatch.setattr(runner, "count_packets_fast", lambda _path, **_kwargs: 2)
    monkeypatch.setattr(pyshark_pass, "find_bin", lambda *_a, **_kw: "tshark")
    monkeypatch.setattr(pyshark_pass, "parser_command", lambda argv: (argv, {}))
    monkeypatch.setattr(pyshark_pass, "frame_fields", lambda _binary: frozenset())
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **_kw: FakePopen([_line(1)] if "frame.len" in argv else []))
    result = runner.run_pipeline(
        str(pcap),
        "limited-parse",
        runner.PipelineOptions(pre_count=pre_count, do_zeek=False, do_carve=False, pyshark_packet_limit=1),
        CallbackProgress(lambda _event: None),
    )

    stats = result.features["parse_stats"]
    assert (stats["limit_reached"], stats["scan_complete"]) == (True, False)
    stage = result.capture_metrics["perf"]["stages"]["pyshark_pass"]
    assert (stage["partial"], stage["bytes_read"]) == (True, None)


def test_zeek_timeout_marks_stage_partial(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from app.pipeline import runner
    from app.pipeline.progress import CallbackProgress

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")

    def timed_out(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(["zeek"], timeout=3)

    monkeypatch.setattr(runner, "run_zeek", timed_out)
    result = runner.run_pipeline(
        str(pcap),
        "zeek-timeout",
        runner.PipelineOptions(pre_count=False, do_pyshark=False, do_carve=False),
        CallbackProgress(lambda _event: None),
    )

    assert "zeek_failed" in result.warnings
    stage = result.capture_metrics["perf"]["stages"]["zeek"]
    assert stage["partial"] is True
    assert stage["bytes_read"] is None


@pytest.mark.parametrize("file_cap,scan_complete", [(2, False), (3, True)])
def test_carve_counts_only_retained_wrapped_bytes(monkeypatch, tmp_path, file_cap, scan_complete):
    """Drive the carve loop with verbatim tshark fields and a duplicate payload."""
    from pathlib import Path

    from app.pipeline import runner
    from app.pipeline.progress import CallbackProgress
    from tests.test_carve_streaming import FakePopen

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap-bytes")
    line = "1700000000.0\t3\ttext/html\t999\t68656c6c6f\t192.0.2.1\t192.0.2.2\t\n"
    proc = FakePopen([line, line, line])
    monkeypatch.setattr(runner.C, "CARVE_MAX_FILES", file_cap)
    monkeypatch.setattr("app.utils.common.find_bin", lambda *_a, **_kw: "tshark")
    monkeypatch.setattr("app.security.parser_exec.parser_command", lambda argv: (argv, {}))
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: proc)
    result = runner.run_pipeline(
        str(pcap),
        "carve-cap",
        runner.PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=False, do_carve=True, do_yara=False),
        CallbackProgress(lambda _event: None),
    )
    stage = result.capture_metrics["perf"]["stages"]["carve"]
    retained = {Path(item["path"]) for item in result.carved_items}
    assert len(retained) == 1
    assert stage["bytes_written"] == next(iter(retained)).stat().st_size
    assert stage["bytes_read"] == (pcap.stat().st_size if scan_complete else None)
    assert stage["partial"] is not scan_complete
    assert ("carve_truncated" in result.warnings) is not scan_complete
    assert proc.killed is not scan_complete


def test_carve_deadline_between_runner_check_and_parser_start(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from app.pipeline import progress, runner

    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    deadline = progress.JobDeadline.after(1.0)

    def find_parser(*_args, **_kwargs):
        clock.now = deadline.expires_at
        return "tshark"

    def unexpected(*_args, **_kwargs):
        pytest.fail("expired carve must skip the parser")

    monkeypatch.setattr("app.utils.common.find_bin", find_parser)
    monkeypatch.setattr(subprocess, "Popen", unexpected)
    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    result = runner.run_pipeline(
        str(pcap),
        "carve-deadline",
        runner.PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=False, deadline=deadline),
        progress.CallbackProgress(lambda _event: None),
    )
    stage = result.capture_metrics["perf"]["stages"]["carve"]
    assert stage["partial"] is True
    assert "job_deadline" in result.warnings


@pytest.mark.parametrize("fallback", ["success", "timeout", "error", "both_errors"])
def test_packet_count_timing_reflects_only_incomplete_timeouts(monkeypatch, tmp_path, fallback):
    from app.pipeline import pcap_count, runner
    from app.pipeline.progress import CallbackProgress

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv[0])
        if fallback == "both_errors" or (argv[0] == "tshark" and fallback == "error"):
            raise subprocess.CalledProcessError(1, argv, stderr="bad capture")
        if argv[0] == "capinfos" or fallback == "timeout":
            raise subprocess.TimeoutExpired(argv, 1)
        return subprocess.CompletedProcess(argv, 0, stdout="1\t1\n2\t1\n")  # frame.number, frame.encap_type

    monkeypatch.setattr(pcap_count, "find_bin", lambda name, **_kwargs: name)
    monkeypatch.setattr(pcap_count, "parser_command", lambda argv: (argv, {}))
    monkeypatch.setattr(subprocess, "run", run)
    result = runner.run_pipeline(
        str(pcap),
        "count-timeout",
        runner.PipelineOptions(do_pyshark=False, do_zeek=False, do_carve=False),
        CallbackProgress(lambda _event: None),
    )
    assert calls == ["capinfos", "tshark"]
    assert result.packet_count == (2 if fallback == "success" else 0)
    stage = result.capture_metrics["perf"]["stages"]["pcap_count"]
    assert stage["partial"] is (fallback in {"timeout", "error"})
    assert stage["bytes_read"] == (4 if fallback == "success" else None)


def test_timer_failure_does_not_fail_the_pipeline(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap")

    def explode() -> float:
        raise OSError("rusage unavailable")

    monkeypatch.setattr("app.pipeline.perf.child_cpu_seconds", explode)
    result = run_pipeline(
        str(pcap),
        "perf-case",
        PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=False, do_carve=False, do_yara=False),
        CallbackProgress(lambda _event: None),
    )
    assert result.capture_metrics["perf"]["stages"] == {}
    assert result.warnings == []


def test_benchmark_row_includes_persisted_perf(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from scripts.bench_pipeline import _one_run, benchmark_capture

    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"pcap")
    perf = {
        "schema_version": 1,
        "stages": {
            "pcap_count": {
                "wall_seconds": 0.2,
                "child_cpu_seconds": 0.1,
                "peak_rss_bytes": 4096,
                "bytes_read": 4,
                "bytes_written": None,
                "partial": False,
            },
            "zeek": {
                "wall_seconds": 0.4,
                "child_cpu_seconds": 0.3,
                "peak_rss_bytes": 8192,
                "bytes_read": 4,
                "bytes_written": 8,
                "partial": True,
            },
        },
    }

    def fake_run(*_args, **_kwargs):
        return PipelineResult(
            packet_count=3,
            features={"flows": [], "parse_stats": {"packet_limit": 10, "lines_read": 3}},
            capture_metrics={"packet_count": 3, "perf": perf},
            stages_run=["pcap_count", "zeek"],
        )

    monkeypatch.setattr("scripts.bench_pipeline.run_pipeline", fake_run)
    reloaded_metrics = []
    get_analysis = CaseRepository.get_analysis

    def read_analysis(repo, analysis_id):
        saved = get_analysis(repo, analysis_id)
        reloaded_metrics.append(saved.capture_metrics)
        return saved

    monkeypatch.setattr(CaseRepository, "get_analysis", read_analysis)
    row, _result = _one_run(capture, None)
    assert row["perf"] == reloaded_metrics[0]["perf"] == upgrade_perf(perf)
    assert row["perf"]["stages"]["zeek"]["partial"] is True

    entry = benchmark_capture(capture, runs=1, packet_limit=10)
    assert entry["summary"]["perf_stage_wall_median_seconds"]["pcap_count"] == 0.2
    assert entry["summary"]["perf_stage_child_cpu_median_seconds"]["zeek"] == 0.3
    assert entry["summary"]["perf_stage_peak_rss_max_bytes"]["zeek"] == 8192
    assert entry["summary"]["perf_stage_partial"]["zeek"] is True
    assert entry["summary"]["perf_stage_bytes_written_median"]["zeek"] == 8


def test_perf_table_reports_persisted_stage_numbers() -> None:
    report = {
        "benchmarks": {
            "10MB": {
                "input": {"packets": 10, "flows": 2},
                "detection_digest": "sha256:" + "ab" * 32,
                "runs": [],
                "summary": {
                    "wall_median_seconds": 1.0,
                    "peak_rss_max_bytes": 1024,
                    "stored_evidence_median_bytes": 10,
                    "perf_stage_wall_median_seconds": {"pcap_count": 0.2, "zeek": 0.4},
                    "perf_stage_child_cpu_median_seconds": {"pcap_count": 0.1, "zeek": 0.3},
                    "perf_stage_peak_rss_max_bytes": {"pcap_count": 4096, "zeek": 8192},
                    "perf_stage_bytes_read_median": {"pcap_count": 100, "zeek": 100},
                    "perf_stage_bytes_written_median": {"pcap_count": None, "zeek": 40},
                    "perf_stage_partial": {"pcap_count": False, "zeek": True},
                },
            }
        }
    }
    text = perf_table(report)
    assert "pcap_count" in text
    assert "zeek" in text
    assert "0.200s" in text
    assert "Partial" in text
    assert "yes" in text


def test_parallel_cpu_is_measured_once_and_labelled_shared(monkeypatch):
    from scripts.bench_pipeline import _perf_summary

    cpu = 0.1
    monkeypatch.setattr("app.pipeline.perf.child_cpu_seconds", lambda: cpu)
    monkeypatch.setattr("app.pipeline.perf.peak_rss_bytes", lambda: None)
    collector = PerfCollector()
    with collector.parallel("post_parse"), collector.stage("dns_analysis"), collector.stage("tls_certs"):
        cpu += 0.125
    block = upgrade_perf(collector.to_block())
    assert block["child_cpu_scope"] == "process_wide_interval"
    assert block["rss_scope"] == "process_and_children_high_water"
    assert block["stages"]["dns_analysis"]["child_cpu_seconds"] == 0.125
    assert block["stages"]["tls_certs"]["child_cpu_seconds"] == 0.125
    assert block["parallel_groups"]["post_parse"]["child_cpu_seconds"] == 0.125
    summary = _perf_summary([{"perf": block}])
    assert summary["perf_stage_child_cpu_median_seconds"]["dns_analysis"] is None
    assert summary["perf_stage_child_cpu_median_seconds"]["tls_certs"] is None
    assert summary["perf_parallel_child_cpu_median_seconds"] == {"post_parse": 0.125}
    assert summary["perf_stage_peak_rss_max_bytes"]["tls_certs"] is None
    table = perf_table({"benchmarks": {"10MB": {"summary": summary}}})
    assert "high-water" in table
    assert "shared" in table
    assert "unavailable" in table
    assert table.count("0.125s") == 1


def test_legacy_parallel_cpu_without_a_group_sample_is_unavailable():
    stages = {
        "pyshark_pass": {"wall_seconds": 0.1, "child_cpu_seconds": 0.03},
        "zeek": {"wall_seconds": 0.4, "child_cpu_seconds": 0.02},
    }
    from scripts.bench_pipeline import _perf_summary

    summary = _perf_summary([{"perf": upgrade_perf(stages)}])
    assert summary["perf_stage_child_cpu_median_seconds"] == {"pyshark_pass": None, "zeek": None}
    assert summary["perf_parallel_child_cpu_median_seconds"] == {"parse": None}


def test_perf_comparison_distinguishes_missing_and_rounded_zero_samples():
    def report(wall):
        return {
            "benchmarks": {
                "10MB": {
                    "detection_digest": "same",
                    "summary": {"wall_median_seconds": 1.0, "perf_stage_wall_median_seconds": wall},
                }
            }
        }

    lines = compare_reports(
        report({"new": 0.2, "same": 0.06, "zero": 0.000001}),
        report({"dropped": 0.4, "same": 0.03, "zero": 0.0}),
    )
    assert "10MB / perf dropped: 0.400s -> missing" in lines
    assert "10MB / perf new: missing -> 0.200s" in lines
    assert "10MB / perf same: 0.030s -> 0.060s (+100.0%)" in lines
    assert "10MB / perf zero: 0.000s -> 0.000s" in lines
    assert all("nan" not in line for line in lines)
