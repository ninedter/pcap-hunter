"""Contract checks for the reproducible, offline pipeline benchmark."""

from __future__ import annotations

import gc
import hashlib
import shutil
import struct
import subprocess
import weakref
from pathlib import Path

import pytest

from app.database.repository import CaseRepository
from app.pipeline.runner import PipelineResult
from scripts import bench_pipeline
from scripts.bench_pipeline import _one_run, _stored_evidence_size, benchmark_capture, compare_reports, detection_digest
from scripts.make_bench_capture import write_capture


def test_seeded_capture_is_byte_identical_and_exact_size(tmp_path: Path) -> None:
    """The fixture generator must be repeatable without retaining a large fixture."""
    first = tmp_path / "first.pcap"
    second = tmp_path / "second.pcap"
    stats = write_capture(first, size_bytes=1024 * 1024, seed=42)
    write_capture(second, size_bytes=1024 * 1024, seed=42)

    assert first.stat().st_size == second.stat().st_size == 1024 * 1024
    assert hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(second.read_bytes()).digest()
    assert stats["packets"] > 100
    assert stats["flows"] > 100
    with first.open("rb") as capture:
        assert struct.unpack("<I", capture.read(4))[0] == 0xA1B2C3D4


@pytest.mark.skipif(not shutil.which("tshark") or not shutil.which("zeek"), reason="tshark and zeek required")
def test_generated_capture_exercises_each_detector_family(tmp_path: Path) -> None:
    capture = tmp_path / "synthetic.pcap"
    write_capture(capture, size_bytes=1024 * 1024, seed=42)
    _, result = _one_run(capture, packet_limit=5000)

    assert result.dns_analysis["alerts"]["tunneling_count"] > 0
    assert result.tls_analysis["total_certificates"] > 0
    assert result.tls_analysis["certificate_alerts"]
    assert result.carved_items
    assert result.beacon_df_records
    assert "ssl.log" in result.zeek_tables
    assert any(":" in flow["src"] for flow in result.features["flows"])
    fingerprint = subprocess.run(
        ["tshark", "-r", str(capture), "-Y", "tls.handshake.type == 1", "-T", "fields", "-e", "tls.handshake.ja3"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert fingerprint.stdout.strip()


def test_detection_digest_ignores_result_order_but_not_findings() -> None:
    """A timing-only change cannot change the digest; a detection change must."""
    result = PipelineResult(
        dns_analysis={"dga_detections": [{"domain": "b.example", "score": 0.7}, {"domain": "a.example", "score": 0.8}]},
        beacon_df_records=[{"src": "10.0.0.1", "dst": "192.0.2.1", "score": 0.5}],
        tls_analysis={
            "alerts": {"high_risk_count": 1},
            "certificate_alerts": [{"dst_ip": "192.0.2.1", "type": "expired"}],
        },
        carved_items=[{"sha256": "ab" * 32}],
    )
    first = detection_digest(result)
    result.duration_seconds = 1000
    result.dns_analysis["dga_detections"].reverse()
    assert detection_digest(result) == first
    result.dns_analysis["dga_detections"][0]["score"] = 0.1
    assert detection_digest(result) != first


@pytest.mark.skipif(not shutil.which("tshark") or not shutil.which("zeek"), reason="tshark and zeek required")
def test_harness_runs_twice_on_committed_capture_with_stable_digest() -> None:
    """Exercise the real pipeline and repository-shaped evidence serialization."""
    capture = Path(__file__).parent / "fixtures" / "e2e_small.pcap"
    entry = benchmark_capture(capture, runs=2, packet_limit=5000)

    assert entry["input"]["bytes"] == capture.stat().st_size
    assert entry["input"]["packets"] == 100
    assert entry["detection_digest"].startswith("sha256:")
    assert len(entry["runs"]) == 2
    for run in entry["runs"]:
        assert run["detection_digest"] == entry["detection_digest"]
        assert run["wall_seconds"] > 0
        assert run["stage_wall_seconds"]["Parsing Packets"] > 0
        assert run["child_cpu_seconds"] >= 0
        assert run["peak_rss_bytes"] > 0
        assert run["subprocess_count"] >= 4
        assert run["stored_evidence_bytes"] > 0
        assert run["warnings"] == []


def test_baseline_comparison_fails_on_changed_digest() -> None:
    baseline = {"benchmarks": {"10MB": {"detection_digest": "sha256:old", "summary": {"wall_median_seconds": 2}}}}
    current = {"benchmarks": {"10MB": {"detection_digest": "sha256:new", "summary": {"wall_median_seconds": 1}}}}
    differences = compare_reports(current, baseline)
    assert any("DIGEST CHANGED" in line for line in differences)


def test_repeated_runs_release_previous_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keeping old feature tables alive would inflate later RSS samples."""
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(b"sample")
    first_ref = None
    calls = 0

    def fake_run(_capture: Path, _packet_limit: int | None) -> tuple[dict, PipelineResult]:
        nonlocal first_ref, calls
        if calls:
            gc.collect()
            assert first_ref() is None
        result = PipelineResult(packet_count=1, features={"flows": [], "parse_stats": {"packet_limit": 5000}})
        if not calls:
            first_ref = weakref.ref(result)
        calls += 1
        row = {
            "detection_digest": "sha256:fixed",
            "wall_seconds": 1.0,
            "peak_rss_bytes": 1024,
            "stored_evidence_bytes": 128,
            "stage_wall_seconds": {"Parsing Packets": 0.5},
        }
        return row, result

    monkeypatch.setattr(bench_pipeline, "_one_run", fake_run)
    assert benchmark_capture(capture, runs=2)["input"]["packets"] == 1


def test_stored_size_includes_new_repository_fields_and_strict_numbers(tmp_path: Path) -> None:
    """The size estimate must track the current saved Analysis fields."""
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    result = PipelineResult(
        features={"flows": [], "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []}},
        capture_metrics={"perf": {"rss": float("nan")}},
    )
    correlations = [{"indicator": "198.51.100.1", "type": "ip", "composite_score": 0.5, "signals": []}]
    timeline = [{"timestamp": "2026-01-01T00:00:00+00:00", "event_type": "alert", "severity": "high"}]

    full_size = _stored_evidence_size(result, correlations=correlations, attack_timeline=timeline)
    result.capture_metrics = None
    empty_size = _stored_evidence_size(result, correlations=[], attack_timeline=[])
    expected_extra = sum(
        len(repo._compress_json(value)) for value in (correlations, timeline, {"perf": {"rss": float("nan")}})
    )
    assert full_size - empty_size == expected_extra
