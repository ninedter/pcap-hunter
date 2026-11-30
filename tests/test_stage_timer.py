"""StageTimer measurements, the versioned perf block, and digest stability."""

from __future__ import annotations

import json
import logging
import subprocess

import pytest

from app.analysis.correlation import CorrelationResult, CorrelationSignal
from app.contracts.blobs import UnsupportedBlobVersion, decode_blob, encode_blob
from app.contracts.perf import PERF_SCHEMA_VERSION, attach_perf, copy_perf, upgrade_perf
from app.database.models import Case
from app.database.repository import CaseRepository
from app.pipeline.perf import PerfCollector, normalize_peak_rss, rss_to_bytes
from app.pipeline.runner import PipelineResult
from scripts.bench_pipeline import detection_digest, perf_table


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
    assert stage["child_cpu_seconds"] == 0.0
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
    with caplog.at_level(logging.WARNING):
        with collector.stage("zeek"):
            ran = True
    assert ran is True
    assert collector.to_block() == {"schema_version": PERF_SCHEMA_VERSION, "stages": {}}
    assert "zeek" in caplog.text

    with pytest.raises(RuntimeError, match="detector failed"):
        with collector.stage("dns_analysis"):
            raise RuntimeError("detector failed")


def test_real_peak_rss_read_is_nonnegative() -> None:
    """The host getrusage path returns bytes and does not raise."""
    assert peak_rss_bytes_nonnegative() >= 0


def peak_rss_bytes_nonnegative() -> int:
    from app.pipeline.perf import peak_rss_bytes

    return peak_rss_bytes()


def test_upgrade_on_read_fills_version_zero_and_rejects_a_future_block() -> None:
    """An unversioned stage map becomes the current block. A newer version does not load."""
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
    assert decoded["perf"] == {
        "schema_version": 1,
        "stages": {
            "pcap_count": {
                "wall_seconds": 0.5,
                "child_cpu_seconds": 0.25,
                "peak_rss_bytes": 100,
                "bytes_read": None,
                "bytes_written": None,
                "partial": False,
            }
        },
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
    with pytest.raises(UnsupportedBlobVersion):
        decode_blob("capture_metrics", json.dumps(future))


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
    dns_log.write_bytes(b"12345678")
    http_log.write_bytes(b"1234")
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

    monkeypatch.setattr(runner, "count_packets_fast", lambda _path: 10)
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
    assert stages["zeek"]["bytes_written"] == 12
    assert stages["dns_analysis"]["partial"] is True
    assert stages["tls_certs"]["partial"] is True
    assert stages["tls_certs"]["bytes_read"] is None
    assert stages["carve"]["partial"] is True
    assert stages["carve"]["bytes_read"] is None
    assert stages["carve"]["bytes_written"] == 12
    assert stages["http_analysis"]["partial"] is True
    assert stages["pcap_count"]["partial"] is False
    assert "attack_mapping" in stages
    assert list(stages).index("pcap_count") < list(stages).index("carve")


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


def test_carve_cap_marks_the_stage_partial(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A carve that stops at its file cap is partial even when tshark itself finished."""
    import app.pipeline.runner as runner
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    pcap = tmp_path / "input.pcap"
    pcap.write_bytes(b"pcap-bytes")

    def capped(*_args, **kwargs):
        kwargs["warnings"].append("carve_truncated")
        return [{"sha256": "cd" * 32, "content_length": 4}]

    monkeypatch.setattr(runner, "carve_http_payloads", capped)
    result = run_pipeline(
        str(pcap),
        "carve-cap",
        PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=False, do_carve=True, do_yara=False),
        CallbackProgress(lambda _event: None),
    )
    assert result.capture_metrics["perf"]["stages"]["carve"]["partial"] is True
    assert result.capture_metrics["perf"]["stages"]["carve"]["bytes_written"] == 4
    assert "carve_truncated" in result.warnings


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
    assert result.capture_metrics["perf"] == {"schema_version": 1, "stages": {}}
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
    assert row["perf"] == reloaded_metrics[0]["perf"] == perf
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
