"""Defensive controls for the parser-to-worker transfer."""

import json
import shutil
from dataclasses import asdict

import pandas as pd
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
from tests.corpus.harness import case_dirs


@pytest.mark.parametrize(
    ("setting", "limit", "raw", "message"),
    [
        ("max_records", 2, b'{"records":[{},{},{}]}', "record limit"),
        ("max_bytes", 10, b'{"metadata": "sample"}', "encoding or size"),
        ("max_decode_bytes", 200, b'{"records":[{},{},{}]}', "memory budget"),
        ("MAX_STRING", 7, b'{"body":"too long"}', "JSON token"),
    ],
)
def test_result_limits_reject_before_json_decode(monkeypatch, setting, limit, raw, message):
    owner = capture_transfer if setting == "MAX_STRING" else capture_transfer.TransferLimits
    monkeypatch.setattr(owner, setting, limit)
    monkeypatch.setattr(capture_transfer.json, "loads", lambda *_: pytest.fail("JSON decoder must not run"))
    with pytest.raises(ValueError, match=message):
        capture_transfer.decode_result(raw)


def test_result_drops_malformed_flow_record(tmp_path):
    _publish_result(
        tmp_path,
        PipelineResult(features={"flows": [17]}),
        Ja3Evidence([], {}, "not_run"),
        None,
    )
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["features"]["flows"] == []
    assert fields["warnings"] == ["parser_invalid_rows_dropped:1"]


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


def test_transfer_accepts_more_than_250k_flows_when_requested(tmp_path):
    packet_count = 250_001
    constrained = capture_transfer.TransferLimits.for_capture(packet_count, packet_count * 64)
    unlimited = capture_transfer.TransferLimits.for_capture(0, packet_count * 64)
    assert constrained.flow_rows == packet_count <= unlimited.flow_rows

    def ipv6_flow(index):
        return _flow(index) | {
            "src": f"2001:db8:abcd:1234:5678:9abc:{index // 65536:x}:{index % 65536:x}",
            "dst": "2001:db8:fedc:4321:ca98:7654:3210:1234",
        }

    _publish_result(
        tmp_path,
        PipelineResult(
            packet_count=packet_count, features={"flows": [ipv6_flow(index) for index in range(packet_count)]}
        ),
        Ja3Evidence([], {}, "not_run"),
        None,
        limits=constrained,
    )
    raw = (tmp_path / "result.json").read_bytes()
    fields, _, _ = capture_transfer.decode_result(raw, limits=constrained)
    assert len(fields["features"]["flows"]) == packet_count
    assert fields["features"]["flows"][-1] == ipv6_flow(packet_count - 1)
    assert not fields["warnings"]


@pytest.mark.parametrize("field,invalid", [("pkt_times", {}), ("pkt_lens", ["104"]), ("frames", [False])])
def test_result_rejects_invalid_nested_flow_samples(tmp_path, field, invalid):
    result = PipelineResult(features={"flows": [_flow(0) | {field: invalid}, _flow(1)]})
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["features"]["flows"] == [_flow(1)]
    assert fields["warnings"] == ["parser_invalid_rows_dropped:1"]


@pytest.mark.parametrize(
    ("field", "value", "kept"),
    [
        ("first_ts", -1e18, False),
        ("first_ts", -62135596800.5, False),  # before 0001-01-01T00:00:00Z
        ("last_ts", 253402300800.0, False),  # 10000-01-01T00:00:00Z
        ("pkt_times", [1e18], False),
        ("evidence", [{"source": "zeek.conn", "uid": "C1", "t0": 1e18, "t1": 1e18}], False),
        ("first_ts", -62135596800.0, True),
        ("first_ts", 0, True),
        ("pkt_times", [-0.5], True),  # a signed capture clock can predate 1970
        ("last_ts", 253402300799.99997, True),  # the last float before year 10000
        ("evidence", [{"source": "zeek.conn", "uid": "C1", "t0": 1700000000.125, "t1": None}], True),
    ],
)
def test_flow_timestamps_must_fall_within_calendar_dates(tmp_path, field, value, kept):
    flow = _flow(0) | {field: value}
    _publish_result(
        tmp_path, PipelineResult(features={"flows": [flow, _flow(1)]}), Ja3Evidence([], {}, "not_run"), None
    )
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["features"]["flows"] == ([flow] if kept else []) + [_flow(1)]
    assert fields["warnings"] == ([] if kept else ["parser_invalid_rows_dropped:1"])


def test_detector_timestamps_outside_calendar_dates_drop_only_their_rows(tmp_path):
    from app.pipeline.beacon import rank_beaconing
    from app.pipeline.carve import CarveAccumulator
    from app.pipeline.dns_analysis import analyze_dns
    from app.pipeline.zeek_notice import analyze_notices

    src, dst = "192.0.2.10", "198.51.100.20"
    notice = analyze_notices(
        pd.DataFrame(
            [{"ts": 1_700_000_000.0, "uid": "C1", "id.orig_h": src, "id.resp_h": dst, "note": "Scan::Port_Scan"}]
        )
    )
    finding = notice["findings"][0]
    notice["findings"].append(finding | {"dst": "198.51.100.21", "ts": -1e18})
    dns = analyze_dns(
        {"dns.log": pd.DataFrame([{"ts": 1, "query": "kx9qwv8z3jy2x7v5qw4k.com", "id.orig_h": src, "id.resp_h": dst}])}
    )
    dga = dns["dga_detections"][0]
    dns["dga_detections"].append(dga | {"domain": "zq8v7x6w5k4j3h2g1f.com", "last_seen": 1e18})
    flow = _flow(0) | {"count": 20, "pkt_times": [1_700_000_000.0 + i * 60 for i in range(20)], "pkt_lens": [104] * 20}
    beacon = json.loads(rank_beaconing([flow]).to_json(orient="records"))[0]
    carver = CarveAccumulator(str(tmp_path))
    carver.consume_line(f"1700000000.25\t0\ttext/plain\t3\t616263\t{src}\t{dst}\n")
    carved = carver.results[0]
    result = PipelineResult(
        dns_analysis=dns,
        notice_analysis=notice,
        beacon_df_records=[beacon, beacon | {"dst": "198.51.100.21", "first_ts": -1e12}],
        carved_items=[carved, carved | {"sha256": "f" * 64, "time": "-99999999999.5"}],
    )
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["warnings"] == ["parser_invalid_rows_dropped:4"]
    assert fields["notice_analysis"]["findings"] == [finding]
    assert fields["dns_analysis"]["dga_detections"] == [dga]
    assert fields["beacon_df_records"] == [beacon]
    assert fields["carved_items"] == [{key: value for key, value in carved.items() if key != "path"}]


@pytest.mark.parametrize(
    ("time", "kept"),
    [
        ("253402300799.999999", True),  # the last microsecond of year 9999; a float would round it up
        ("253402300800", False),
        ("253402300800.000000", False),  # the first instant of year 10000
        ("-62135596800", True),  # 0001-01-01T00:00:00Z
        ("-62135596800.000001", False),
        ("-1.5", True),
    ],
)
def test_text_epochs_are_compared_exactly_at_the_calendar_limits(tmp_path, time, kept):
    from app.pipeline.carve import CarveAccumulator

    carver = CarveAccumulator(str(tmp_path))
    carver.consume_line("1700000000.25\t0\ttext/plain\t3\t616263\t192.0.2.10\t198.51.100.20\n")
    carved = {key: value for key, value in carver.results[0].items() if key != "path"}
    edge = carved | {"sha256": "f" * 64, "time": time}
    result = PipelineResult(carved_items=[carved, edge])
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["carved_items"] == [carved] + ([edge] if kept else [])
    assert fields["warnings"] == ([] if kept else ["parser_invalid_rows_dropped:1"])


@pytest.mark.skipif(not shutil.which("tshark"), reason="requires TShark")
def test_capture_with_a_negative_interface_offset_keeps_its_flow(tmp_path):
    import struct
    from pathlib import Path

    from app.pipeline.pyshark_pass import parse_pcap_pyshark

    capture = Path(__file__).parent / "fixtures" / "worker-http.pcap"
    raw = capture.read_bytes()
    _, _, length, wire = struct.unpack_from("<IIII", raw, 24)
    packet = raw[40 : 40 + length]

    def block(kind, body):
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    section = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    # if_tsoffset (option 14) of -2 seconds; the packet itself is stamped +1 second.
    interface = block(1, struct.pack("<HHIHHqHH", 1, 0, 65535, 14, 8, -2, 0, 0))
    enhanced = block(6, struct.pack("<IIIII", 0, 0, 1_000_000, length, wire) + packet + bytes(-length % 4))
    pcapng = tmp_path / "offset.pcapng"
    pcapng.write_bytes(section + interface + enhanced)

    features = parse_pcap_pyshark(str(pcapng), None, None, None)
    assert len(features["flows"]) == 1 and features["flows"][0]["first_ts"] == -1
    _publish_result(tmp_path, PipelineResult(features=features, packet_count=1), Ja3Evidence([], {}, "not_run"), None)
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["features"]["flows"] == features["flows"]
    assert fields["warnings"] == []


def test_transfer_keeps_more_than_2000_extracted_file_hashes(tmp_path):
    from app.pipeline.zeek_files import extract_file_hashes
    from app.services.capture_job import _collect_parser_result

    files = extract_file_hashes(
        pd.DataFrame([{"fuid": f"F{i}", "sha256": f"{i:064x}", "source": "HTTP"} for i in range(1, 2002)])
    )["files"]
    result = PipelineResult(packet_count=20_000, zeek_file_hashes=files, stages_run=["zeek_files"])
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    with (tmp_path / "result.json").open("rb") as payload:
        (fields, _, _), selected = _collect_parser_result({"result.json": payload})
    assert selected == "result.json"
    assert fields["zeek_file_hashes"] == files
    assert not fields["warnings"]


def test_missing_carve_file_keeps_other_artifacts(tmp_path):
    from app.pipeline.carve import CarveAccumulator
    from app.services.capture_job import _restore_carves
    from app.services.paths import DataPaths

    output = tmp_path / "parser-output"
    output.mkdir()
    accumulator = CarveAccumulator(str(output))
    accumulator.consume_line("1.25\t0\tapplication/octet-stream\t3\t616263\n")
    kept = accumulator.results[0]
    lost = {**kept, "sha256": "0" * 64}
    paths = DataPaths.resolve(root=tmp_path / "data")
    restored = _restore_carves([lost, kept], output, paths)
    assert [item["sha256"] for item in restored] == [kept["sha256"]]
    assert paths.carved.is_dir()


@pytest.mark.parametrize("count,valid", [(2**63 - 1, True), (2**63, False), (-1, False), (True, False)])
def test_checkpoint_packet_count_fits_sqlite(tmp_path, count, valid):
    from io import BytesIO

    from app.services.capture_job import _collect_parser_result

    _publish_result(tmp_path, PipelineResult(packet_count=count), Ja3Evidence([], {}, "not_run"), None)
    raw = (tmp_path / "result.json").read_bytes()
    if valid:
        assert capture_transfer.decode_result(raw)[0]["packet_count"] == count
    else:
        with pytest.raises(ValueError):
            capture_transfer.decode_result(raw)
    recovered, _ = _collect_parser_result({"packet-count.json": BytesIO(json.dumps(count).encode())})
    assert recovered == (count if valid else None)


@pytest.mark.parametrize("fault", ["digest", "header", "truncated", "file_limit", "total_limit", "empty_gzip"])
def test_restore_carves_checks_decoded_artifact_before_publication(tmp_path, monkeypatch, fault):
    from pathlib import Path

    from app.pipeline.carve import WRAPPED_CARVE_HEADER, CarveAccumulator, read_carved
    from app.services.capture_job import _restore_carves
    from app.services.paths import DataPaths

    carver = CarveAccumulator(str(tmp_path))
    for payload in ("ab", "second"):
        carver.consume_line(f"1.25\t0\ttext/plain\t{len(payload)}\t{payload.encode().hex()}\n")
    kept, bad = carver.results
    source = Path(bad["path"])
    raw = source.read_bytes()
    if fault == "digest":
        bad = bad | {"sha256": "a" * 64}
        (tmp_path / (bad["sha256"] + ".carved.gz")).write_bytes(raw)
    elif fault in ("header", "truncated", "empty_gzip"):
        source.chmod(0o600)
        source.write_bytes(
            {"header": raw[len(WRAPPED_CARVE_HEADER) :], "truncated": raw[:-4], "empty_gzip": WRAPPED_CARVE_HEADER}[
                fault
            ]
        )
    elif fault == "file_limit":
        monkeypatch.setattr(C, "CARVE_MAX_FILE_BYTES", 5)
    else:
        monkeypatch.setattr(C, "CARVE_MAX_TOTAL_BYTES", 7)
    paths = DataPaths.resolve(root=tmp_path / "data")
    restored = _restore_carves([kept, bad], tmp_path, paths)
    assert [row["sha256"] for row in restored] == [kept["sha256"]]
    assert read_carved(restored[0]["path"]) == b"ab"
    assert list(paths.carved.rglob("*.carved.gz")) == [Path(restored[0]["path"])]


def test_bad_dns_score_preserves_other_findings_and_stages(tmp_path):
    from app.pipeline.dns_analysis import analyze_dns

    queries = pd.DataFrame(
        [{"ts": 1, "query": "kx9qwv8z3jy2x7v5qw4k.com", "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2"}]
    )
    dns = analyze_dns({"dns.log": queries})
    original = dns["dga_detections"][0]
    dns["dga_detections"].append({**original, "score": "invalid"})
    result = PipelineResult(
        dns_analysis=dns, features={"flows": [_flow(0)]}, stages_run=["dns_analysis", "pyshark_pass"]
    )
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    fields, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["dns_analysis"]["dga_detections"] == [original]
    assert fields["stages_run"] == result.stages_run
    assert fields["features"]["flows"] == [_flow(0)]
    assert fields["warnings"] == ["parser_invalid_rows_dropped:1"]


def test_connection_beacon_retains_null_source_port_in_transfer(tmp_path):
    from app.pipeline.beacon import AGG_CONNECTION, rank_beaconing

    flows = []
    for index in range(25):
        stamp = 1700000000.0 + index * 60
        flows.append(
            _flow(index)
            | {
                "src": "192.0.2.10",
                "sport": str(49152 + index),
                "first_ts": stamp,
                "last_ts": stamp,
                "pkt_times": [stamp],
            }
        )
    rows = rank_beaconing(flows).to_dict("records")
    assert rows[0]["aggregation"] == AGG_CONNECTION
    assert rows[0]["sport"] is None and rows[0]["score"] > 0.5
    _publish_result(tmp_path, PipelineResult(beacon_df_records=rows), Ja3Evidence([], {}, "not_run"), None)
    parsed, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert parsed["beacon_df_records"] == rows
    assert parsed["warnings"] == []


def _assert_pipeline_transfer(tmp_path, result, *, limits=capture_transfer.DEFAULT_LIMITS, yara=None):
    from app.pipeline.ja3 import derive_ja3_evidence

    ja3 = derive_ja3_evidence(result.zeek_log_paths, max_rows=limits.analysis_rows)
    _publish_result(tmp_path, result, ja3, yara, limits=limits)
    raw = (tmp_path / "result.json").read_bytes()
    expected = json.loads(raw)
    received, received_ja3, received_yara = capture_transfer.decode_result(raw, limits=limits)
    for key, value in expected["result"].items():
        if key == "features":
            assert {name: received[key].get(name) for name in value} == value
        else:
            assert received[key] == value, key
    assert asdict(received_ja3) == expected["ja3"]
    assert received_yara == expected["yara"]


@pytest.mark.skipif(not (shutil.which("zeek") and shutil.which("tshark")), reason="requires Zeek and Tshark")
def test_seeded_bench_capture_preserves_real_pipeline_output(tmp_path, monkeypatch):
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from scripts.make_bench_capture import SIZES, write_capture

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    capture = tmp_path / "seeded-bench.pcap"
    generated = write_capture(capture, size_bytes=SIZES["10MB"])
    result = run_pipeline(
        str(capture),
        "bench",
        PipelineOptions(osint_enabled=False, llm_enabled=False, do_yara=False),
        CallbackProgress(lambda _: None),
    )
    assert {"pyshark_pass", "zeek", "dns_analysis", "tls_certs", "carve", "beacon"} <= set(result.stages_run)
    assert result.packet_count == generated["packets"]
    assert result.features["flows"] and result.carved_items and result.tls_analysis["certificates"]
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "bench.yar").write_bytes(b"rule BenchArtifact { condition: filesize > 0 }")
    yara = scan_carved_files(result.carved_items, [str(rules)], isolated_rules=True)
    if YARA_AVAILABLE:
        assert yara["matched"] == len(result.carved_items)
    limits = capture_transfer.TransferLimits.for_capture(None, generated["bytes"])
    _assert_pipeline_transfer(tmp_path, result, limits=limits, yara=yara)


@pytest.mark.parametrize("labels", case_dirs(), ids=lambda labels: labels.parent.name)
def test_corpus_pipeline_output_survives_transfer(tmp_path, monkeypatch, labels):
    from app.pipeline import runner
    from tests.corpus.harness import _read_features

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    logs = {source.name: str(shutil.copyfile(source, tmp_path / source.name)) for source in labels.parent.glob("*.log")}
    features = _read_features(labels.with_name("flow_features.json"))
    profile = runner.load_detection_profile(path=labels.parents[2] / "detection-profile.yaml")
    analyze_tls = runner.analyze_certificates
    monkeypatch.setattr(runner, "load_detection_profile", lambda name: profile)
    monkeypatch.setattr(runner, "parse_pcap_pyshark", lambda *args, **kwargs: features)
    monkeypatch.setattr(runner, "run_zeek", lambda *args, **kwargs: logs)
    monkeypatch.setattr(runner, "analyze_certificates", lambda **opts: analyze_tls(**(opts | {"pcap_path": None})))
    capture = tmp_path / "fixture.pcap"
    capture.touch()
    result = runner.run_pipeline(
        str(capture),
        "corpus",
        runner.PipelineOptions(pre_count=False, do_carve=False, do_yara=False, osint_enabled=False, llm_enabled=False),
        CallbackProgress(lambda _: None),
    )
    assert "pyshark_pass" in result.stages_run
    assert not any(warning.endswith("_failed") for warning in result.warnings)
    _assert_pipeline_transfer(tmp_path, result)


def test_ja3_at_analysis_cap_keeps_the_valid_prefix_and_marks_coverage(tmp_path):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = tmp_path / "ssl.log"
    capture = {"ssl.log": str(log)}
    first = json.dumps({"ja3": "a" * 32}) + "\n"
    log.write_text(first)
    complete = derive_ja3_evidence(capture, max_rows=1)
    assert complete.coverage == "complete"
    log.write_text(first + json.dumps({"ja3": "b" * 32}) + "\n")
    bounded = derive_ja3_evidence(capture, max_rows=1)
    assert bounded.records == complete.records
    assert bounded.coverage == "unavailable"


def test_invalid_detector_rows_do_not_discard_valid_evidence(tmp_path):
    from dataclasses import replace

    from app.pipeline.beacon import rank_beaconing
    from app.pipeline.carve import CarveAccumulator
    from app.pipeline.http_analysis import analyze_http
    from app.pipeline.ja3 import derive_ja3_evidence
    from app.pipeline.tls_certs import Certificate, analyze_certificates
    from app.pipeline.zeek_files import extract_file_hashes
    from app.pipeline.zeek_notice import analyze_notices

    src = "192.0.2.1"
    dst = "198.51.100.2"
    host_fields = {"ts": 1, "uid": "C123", "id.orig_h": src, "id.resp_h": dst}
    flow = _flow(0) | {"count": 20, "pkt_times": list(range(0, 1200, 60)), "pkt_lens": [104] * 20}
    beacon = json.loads(rank_beaconing([flow]).to_json(orient="records"))[0]
    ssl = tmp_path / "ssl.log"
    ssl.write_text(json.dumps(host_fields | {"ja3": "a" * 32, "id.orig_p": 12345, "id.resp_p": 443}) + "\n")
    ja3 = derive_ja3_evidence({"ssl.log": str(ssl)})
    ja3 = replace(ja3, records=[ja3.records[0], ja3.records[0] | {"src": {"unexpected": True}}])
    tls = analyze_certificates(
        extracted=[
            Certificate(
                serial="1",
                subject_cn="Test",
                subject_o="",
                issuer_cn="Fixture CA",
                issuer_o="",
                not_before=None,
                not_after=None,
                fingerprint_sha256="a" * 64,
                fingerprint_sha1="b" * 40,
                src_ip=src,
                dst_ip=dst,
            )
        ]
    )
    cert = tls["certificates"][0]
    tls["certificates"].append(cert | {"server_observations": [{"server_ip": dst, "port": []}]})
    http = analyze_http(pd.DataFrame([host_fields | {"host": dst, "method": "GET", "uri": "/"}]))
    host = http["ip_literal_hosts"][0]
    http["ip_literal_hosts"].append(host | {"uri": {"unexpected": True}})
    notice = analyze_notices(pd.DataFrame([host_fields | {"note": "Scan::Port_Scan", "msg": "fixture"}]))
    noticed = notice["notices"][0]
    notice["notices"].append(noticed | {"count": False})
    file = extract_file_hashes(pd.DataFrame([host_fields | {"fuid": "F1", "sha256": "a" * 64}]))["files"][0]
    accumulator = CarveAccumulator(str(tmp_path))
    accumulator.consume_line(f"1.25\t0\tapplication/octet-stream\t3\t616263\t{src}\t{dst}\n")
    carved = accumulator.results[0]
    result = PipelineResult(
        tls_analysis=tls,
        beacon_df_records=[beacon, beacon | {"score": "0.8"}],
        http_analysis=http,
        notice_analysis=notice,
        zeek_file_hashes=[file, file | {"conn_uids": "C123"}],
        carved_items=[carved, carved | {"tcp_stream": False}],
    )
    _publish_result(tmp_path, result, ja3, None)
    fields, cleaned_ja3, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert fields["warnings"] == ["parser_invalid_rows_dropped:7"]
    assert cleaned_ja3.records == ja3.records[:1]
    assert cleaned_ja3.coverage == "unavailable"
    assert fields["tls_analysis"]["certificates"] == [cert]
    assert fields["beacon_df_records"] == [beacon]
    assert fields["http_analysis"]["ip_literal_hosts"] == [host]
    assert fields["notice_analysis"]["notices"] == [noticed]
    assert fields["zeek_file_hashes"] == [file]
    assert fields["carved_items"] == [{key: value for key, value in carved.items() if key != "path"}]
    assert fields["features"]["http_analysis"] == fields["http_analysis"]
    assert fields["features"]["zeek_file_hashes"] == [file]


def test_parser_timing_round_trips_through_validated_transfer(tmp_path):
    timing = PerfCollector()
    with timing.stage("pcap_count") as sample:
        sample.set_bytes(read=128)
    result = PipelineResult(capture_metrics={"perf": timing.to_block()})
    _publish_result(tmp_path, result, Ja3Evidence([], {}, "not_run"), None)
    decoded, _, _ = capture_transfer.decode_result((tmp_path / "result.json").read_bytes())
    assert decoded["capture_metrics"]["perf"] == result.capture_metrics["perf"]


def test_recovered_split_checkpoints_merge_both_stage_timings(tmp_path):
    from contextlib import ExitStack

    from app.services.capture_job import PARSE_CHECKPOINTS, _collect_parser_result

    not_run = Ja3Evidence([], {}, "not_run")
    with ExitStack() as stack:
        files = {}
        for index, (stage, name) in enumerate(PARSE_CHECKPOINTS.items(), start=1):
            timing = PerfCollector()
            with timing.stage(stage) as sample:
                sample.set_bytes(read=index)
            result = PipelineResult(stages_run=[stage], capture_metrics={"perf": timing.to_block()})
            _publish_result(tmp_path, result, not_run, None, name=name)
            files[name] = stack.enter_context((tmp_path / name).open("rb"))
        (fields, _, _), _ = _collect_parser_result(files)
    assert fields["stages_run"] == ["pyshark_pass", "zeek"]
    stages = fields["capture_metrics"]["perf"]["stages"]
    assert stages["pyshark_pass"]["bytes_read"] == 1
    assert stages["zeek"]["bytes_read"] == 2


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


@pytest.mark.skipif(not YARA_AVAILABLE, reason="YARA runtime required for rule compilation")
def test_isolated_yara_resolves_repeated_include_spelling_at_three_levels(tmp_path):
    source = tmp_path / "original"
    (source / "sub" / "sub").mkdir(parents=True)
    (source / "test.yar").write_text('include "sub/rules.inc"')
    (source / "sub" / "rules.inc").write_text('include "sub/rules.inc"')
    (source / "sub" / "sub" / "rules.inc").write_text('include "leaf.inc"')
    (source / "sub" / "sub" / "leaf.inc").write_text("rule Nested { condition: filesize > 0 }")
    staged = tmp_path / "staged"
    assert _stage_rules(source, staged)[0]
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"fixture")
    original = scan_carved_files([{"path": str(artifact)}], [str(source)])
    isolated = scan_carved_files([{"path": str(artifact)}], [str(staged)], isolated_rules=True)
    assert isolated["warnings"] == []
    assert isolated["matched"] == original["matched"] == 1
    assert isolated["results"][0]["matches"][0]["rule_name"] == "Nested"


@pytest.mark.skipif(not YARA_AVAILABLE, reason="YARA runtime required for rule compilation")
def test_isolated_yara_rejects_canonical_cycle_and_outside_include(tmp_path):
    rules = tmp_path / "rules"
    (rules / "sub").mkdir(parents=True)
    (rules / "loop.yar").write_text('include "sub/loop.inc"')
    (rules / "sub" / "loop.inc").write_text('include "../sub/loop.inc"')
    (rules / "escape.yar").write_text('include "../outside.inc"')
    (tmp_path / "outside.inc").write_text("rule Outside { condition: true }")
    (rules / "good.yar").write_text(
        '/* include "absent.inc" */\nrule Good {\n strings: $a = /include "absent\\.inc"/\n condition: $a\n}\n'
    )
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b'include "absent.inc"')
    result = scan_carved_files([{"path": str(artifact)}], [str(rules)], isolated_rules=True)
    assert result["rule_errors"] == ["escape", "loop"]
    assert [match["rule_name"] for match in result["results"][0]["matches"]] == ["Good"]


@pytest.mark.skipif(not YARA_AVAILABLE, reason="YARA runtime required for rule compilation")
def test_staged_yara_compiles_original_bytes_in_root_and_include(tmp_path):
    source = tmp_path / "original"
    source.mkdir()
    (source / "good.yar").write_bytes(b'// caf\xe9\ninclude "match.inc"\n')
    (source / "match.inc").write_bytes(b"// pi\xf1ata\nrule Latin1 { condition: true }")
    (source / "ascii.yar").write_bytes(b"rule Ascii { condition: true }")
    staged = tmp_path / "staged"
    assert _stage_rules(source, staged)[0]
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"fixture")
    inputs = [{"path": str(artifact)}]
    original = scan_carved_files(inputs, [str(source)])
    isolated = scan_carved_files(inputs, [str(staged)], isolated_rules=True)

    def matches(scan):
        return {match["rule_name"] for row in scan["results"] for match in row["matches"]}

    assert matches(isolated) == matches(original) == {"Latin1", "Ascii"}
    assert isolated["warnings"] == []
