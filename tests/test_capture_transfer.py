"""Defensive controls for the parser-to-worker transfer."""

import json

import pytest

from app import config as C
from app.contracts.analysis import Ja3Evidence
from app.pipeline.perf import PerfCollector
from app.pipeline.progress import CallbackProgress
from app.pipeline.runner import PipelineResult
from app.pipeline.yara_scan import YARA_AVAILABLE, scan_carved_files
from app.services import capture_transfer
from app.services.capture_job import _publish_result, _stage_rules
from app.services.capture_transfer import ParserProgressReader, ParserProgressWriter


@pytest.mark.parametrize(
    ("setting", "limit", "raw", "message"),
    [
        ("MAX_RECORDS", 2, b'{"records":[{},{},{}]}', "record limit"),
        ("MAX_CAPTURE_RESULT", 10, b'{"metadata": "sample"}', "encoding or size"),
        ("MAX_STRING", 7, b'{"body":"too long"}', "JSON token"),
    ],
)
def test_result_limits_reject_before_json_decode(monkeypatch, setting, limit, raw, message):
    monkeypatch.setattr(capture_transfer, setting, limit)
    monkeypatch.setattr(capture_transfer.json, "loads", lambda *_: pytest.fail("JSON decoder must not run"))
    with pytest.raises(ValueError, match=message):
        capture_transfer.decode_result(raw)


def test_result_rejects_malformed_flow_record(tmp_path):
    _publish_result(
        tmp_path,
        PipelineResult(features={"flows": [17]}),
        Ja3Evidence([], {}, "not_run"),
        None,
    )
    with pytest.raises(ValueError, match="feature records"):
        capture_transfer.decode_result((tmp_path / "result.json").read_bytes())


def _flow(index: int) -> dict:
    return {
        "src": f"10.{(index >> 16) & 255}.{(index >> 8) & 255}.{index & 255}",
        "dst": "192.0.2.1",
        "sport": "49152",
        "dport": "443",
        "proto": "tls",
        "transport": "tcp",
        "count": 1,
        "bytes": 104,
        "first_ts": 1700000000.125,
        "last_ts": 1700000000.125,
        "pkt_times": [1700000000.125],
        "pkt_lens": [104],
        "mac_src": "02:11:22:33:44:55",
        "mac_dst": "02:11:22:33:44:56",
        "frame_min": index + 1,
        "frame_max": index + 1,
        "frames": [index + 1],
    }


def test_default_limit_transfers_200k_distinct_packet_flows(tmp_path):
    packet_limit = C.DEFAULT_PYSHARK_LIMIT
    assert packet_limit >= 200_000
    _publish_result(
        tmp_path,
        PipelineResult(
            packet_count=packet_limit,
            stages_run=["pyshark_pass"],
            features={"flows": [_flow(index) for index in range(packet_limit)]},
        ),
        Ja3Evidence([], {}, "not_run"),
        None,
    )
    decoded, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    flows = decoded["features"]["flows"]
    assert decoded["packet_count"] == len(flows) == packet_limit
    assert flows[0] == _flow(0) and flows[-1] == _flow(packet_limit - 1)


@pytest.mark.parametrize("field,invalid", [("pkt_times", {}), ("pkt_lens", ["104"]), ("frames", [False])])
def test_result_rejects_invalid_nested_flow_samples(tmp_path, field, invalid):
    result = PipelineResult(features={"flows": [_flow(0) | {field: invalid}]})
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    with pytest.raises(ValueError, match="feature records"):
        capture_transfer.decode_result((tmp_path / "result.json").read_bytes())


def test_parser_timing_round_trips_through_validated_transfer(tmp_path):
    timing = PerfCollector()
    with timing.stage("pcap_count") as sample:
        sample.set_bytes(read=128)
    result = PipelineResult(capture_metrics={"perf": timing.to_block()})
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    decoded, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert decoded["capture_metrics"]["perf"] == result.capture_metrics["perf"]


def test_result_checks_escaped_section_keys_before_decode(monkeypatch):
    monkeypatch.setitem(capture_transfer._ARRAY_LIMITS, "carved_items", 1)
    monkeypatch.setattr(capture_transfer.json, "loads", lambda *_: pytest.fail("JSON decoder must not run"))
    with pytest.raises(ValueError, match="section record limit"):
        capture_transfer.decode_result(rb'{"result":{"carved_\u0069tems":[{},{}]}}')


def test_progress_replays_valid_updates_once(tmp_path):
    recorder = CallbackProgress(ParserProgressWriter(tmp_path))
    events = []
    receiver = ParserProgressReader(CallbackProgress(events.append))
    phase = recorder.start_phase("Parsing Packets")
    receiver.poll(tmp_path)
    phase.done("Parsed 12 packets")
    receiver.poll(tmp_path)
    receiver.poll(tmp_path)
    (tmp_path / "progress.json").write_text(
        json.dumps([{"title": "Unrecognized", "kind": "phase_set", "percent": 90, "message": "", "sequence": 100}])
    )
    receiver.poll(tmp_path)
    assert [(event.kind, event.title, event.message) for event in events] == [
        ("phase_start", "Parsing Packets", ""),
        ("phase_done", "Parsing Packets", "Parsed 12 packets"),
    ]


@pytest.mark.skipif(not YARA_AVAILABLE, reason="YARA runtime required for rule compilation")
def test_staged_yara_preserves_nested_includes_and_warns_per_bad_rule(tmp_path):
    source = tmp_path / "original"
    (source / "nested").mkdir(parents=True)
    (source / "good.yar").write_text('include "nested/outer.inc"')
    (source / "nested" / "outer.inc").write_text('include "inner.inc"')
    (source / "nested" / "inner.inc").write_text("rule NonemptyArtifact { condition: filesize > 0 }")
    (source / "missing.yar").write_text('include "missing.inc"')
    staged = tmp_path / "staged"
    complete, fingerprint = _stage_rules(source, staged)
    assert complete and fingerprint is not None
    assert (staged / "nested" / "inner.inc").is_file()

    artifact = tmp_path / "synthetic-carve"
    artifact.write_bytes(b"sample")
    result = scan_carved_files([{"path": str(artifact)}], [str(staged)], isolated_rules=True)
    assert result["warnings"] == ["yara_rule_compile_failed"]
    assert result["rule_errors"] == ["missing"]
    assert result["matched"] == 1
    assert result["results"][0]["matches"][0]["rule_name"] == "NonemptyArtifact"


def test_yara_staging_limits_do_not_prevent_other_rules(tmp_path):
    source = tmp_path / "rules"
    source.mkdir()
    with (source / "large.inc").open("wb") as stream:
        stream.truncate(4 * 1024**2 + 1)
    (source / "good.yar").write_text("rule Test { condition: true }")
    staged = tmp_path / "staged"
    complete, fingerprint = _stage_rules(source, staged)
    assert not complete
    assert fingerprint is not None
    assert list(staged.iterdir()) == [staged / "good.yar"]


@pytest.mark.skipif(not YARA_AVAILABLE, reason="YARA runtime required for rule compilation")
def test_isolated_yara_preserves_same_include_name_in_different_directories(tmp_path):
    source = tmp_path / "original"
    for name in ("left", "right"):
        directory = source / name
        directory.mkdir(parents=True)
        (directory / "branch.inc").write_text('include "shared.inc"')
        (directory / "shared.inc").write_text(f"rule {name} {{ condition: filesize > 0 }}")
    (source / "good.yar").write_text('include "left/branch.inc"\ninclude "right/branch.inc"')
    (source / "bad.yar").write_text('include "missing.inc"')
    staged = tmp_path / "staged"
    complete, _ = _stage_rules(source, staged)
    assert complete
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"fixture")
    result = scan_carved_files([{"path": str(artifact)}], [str(staged)], isolated_rules=True)
    assert result["rule_errors"] == ["bad"]
    assert {match["rule_name"] for row in result["results"] for match in row["matches"]} == {"left", "right"}
