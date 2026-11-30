"""Evidence lineage: Zeek uids, frame extents, copy-ready filters, bounded PCAP export."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app import config as C
from app.contracts.findings import EvidenceRef
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.pipeline.beacon import rank_beaconing
from app.pipeline.dns_analysis import analyze_dns
from app.pipeline.ja3 import analyze_ja3_results, extract_ja3_from_zeek
from app.pipeline.runner import PipelineResult
from app.pipeline.tls_certs import TSHARK_CERT_FIELDS, Certificate, _parse_tshark_cert_line, analyze_certificates
from app.services.lineage import (
    LineageError,
    LineageQuery,
    attach_conn_uids,
    build_lineage_filters,
    evidence_from_zeek_row,
    export_supporting_zip,
    lineage_from_display_tables,
)
from scripts.bench_pipeline import detection_digest

CAPTURE_TS = 1700000000.0
CLIENT = "10.0.0.5"
SERVER = "203.0.113.9"


def test_evidence_ref_has_only_the_lineage_fields():
    ref = EvidenceRef(source="zeek.conn", uid="Cabc", frames=[1, 2], t0=1.0, t1=2.0, src=CLIENT, dst=SERVER)
    assert set(EvidenceRef.__dataclass_fields__) == {"source", "uid", "frames", "t0", "t1", "src", "dst"}
    assert ref.to_dict()["uid"] == "Cabc"
    for frames in ([True], [0], [-1], [1.5], False):
        with pytest.raises(ValueError):
            EvidenceRef.from_dict({"source": "zeek.conn", "frames": frames})


def _flow(**overrides) -> dict:
    start = overrides.pop("start", CAPTURE_TS)
    times = [start + i for i in range(4)]
    flow = {
        "src": CLIENT,
        "dst": SERVER,
        "sport": "50000",
        "dport": "4444",
        "proto": "tcp",
        "count": 4,
        "bytes": 480,
        "first_ts": times[0],
        "last_ts": times[-1],
        "pkt_times": times,
        "pkt_lens": [120, 120, 120, 120],
    }
    flow.update(overrides)
    return flow


def _write_conn(path: Path, rows: list[dict]) -> str:
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return str(path)


def test_conn_uids_match_both_directions_and_reject_non_overlapping_times(tmp_path):
    conn = _write_conn(
        tmp_path / "conn.log",
        [
            {
                "ts": CAPTURE_TS + 1000,
                "uid": "Ctooearly",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            },
            {
                "ts": CAPTURE_TS + 1,
                "uid": "Cforward",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            },
            {
                "ts": CAPTURE_TS + 1,
                "uid": "Creverse",
                "id.orig_h": CLIENT,
                "id.orig_p": 40000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            },
            {"ts": CAPTURE_TS, "uid": "Cnoport", "id.orig_h": CLIENT, "id.resp_h": SERVER, "proto": "tcp"},
        ],
    )
    forward = _flow()
    reverse = _flow(src=SERVER, sport="4444", dst=CLIENT, dport="40000")
    noport = _flow(src="198.51.100.8", dst="198.51.100.9", sport="1", dport="2")
    framed = _flow(src="192.0.2.8", dst="192.0.2.9", sport="9", dport="9", frames=[4, 5], frame_min=4, frame_max=9)
    attach_conn_uids([forward, reverse, noport, framed], conn)

    assert forward["uid"] == "Cforward"
    assert forward["evidence"][0]["source"] == "zeek.conn"
    assert forward["evidence"][0]["uid"] == "Cforward"
    assert reverse["uid"] == "Creverse"
    assert "uid" not in noport
    assert "evidence" not in noport
    assert framed["evidence"][0]["source"] == "tshark.flow"
    assert framed["evidence"][0]["frames"] == [4, 5]
    assert "uid" not in framed


def test_beacon_dns_ja3_and_log_rows_carry_evidence(tmp_path):
    marked = _flow(
        evidence=[
            {"source": "zeek.conn", "uid": "Cflow", "frames": [], "t0": 1.0, "t1": 2.0, "src": CLIENT, "dst": SERVER}
        ]
    )
    plain = _flow(dst="198.51.100.20", sport="50001")
    members = [
        _flow(
            dst="198.51.100.77",
            sport=str(51000 + i),
            start=CAPTURE_TS + i * 5,
            evidence=[{"source": "zeek.conn", "uid": f"Cmem{i}"}],
        )
        for i in range(4)
    ]
    frame = rank_beaconing([marked, plain, *members], top_n=20)
    records = frame.to_dict("records")
    for record in records:
        evidence = record.get("evidence")
        if evidence is None or (isinstance(evidence, float) and evidence != evidence):
            record.pop("evidence", None)
    by_sport = {str(row.get("sport")): row for row in records if row.get("aggregation") == "flow"}
    assert by_sport["50000"]["evidence"][0]["uid"] == "Cflow"
    assert "evidence" not in by_sport["50001"]
    series = next(row for row in records if row.get("aggregation") == "connection")
    assert {item["uid"] for item in series["evidence"]} == {f"Cmem{i}" for i in range(4)}

    dga = "www.xkqjzvbnmwpl.com"
    rows = []
    for i in range(25):
        rows.append(
            {
                "ts": CAPTURE_TS + i,
                "uid": f"D{i:02d}",
                "id.orig_h": CLIENT,
                "id.resp_h": "10.0.0.1",
                "query": dga,
                "qtype_name": "A",
                "rcode_name": "NOERROR",
            }
        )
    rows.append(
        {
            "ts": CAPTURE_TS + 30,
            "uid": "bad uid",
            "id.orig_h": CLIENT,
            "id.resp_h": "10.0.0.1",
            "query": dga,
            "qtype_name": "A",
            "rcode_name": "NOERROR",
        }
    )
    rows.append(
        {
            "ts": CAPTURE_TS + 31,
            "id.orig_h": CLIENT,
            "id.resp_h": "10.0.0.1",
            "query": dga,
            "qtype_name": "A",
            "rcode_name": "NXDOMAIN",
        }
    )
    for i in range(6):
        rows.append(
            {
                "ts": CAPTURE_TS + 40 + i,
                "uid": f"T{i}",
                "id.orig_h": CLIENT,
                "id.resp_h": "10.0.0.1",
                "query": f"{'a' * 40}{i}.tunnel.example",
                "qtype_name": "TXT",
                "rcode_name": "NOERROR",
            }
        )
    for i in range(12):
        rows.append(
            {
                "ts": CAPTURE_TS + 50 + i,
                "uid": f"F{i:02d}",
                "id.orig_h": CLIENT,
                "id.resp_h": "10.0.0.1",
                "query": "flux.example",
                "qtype_name": "A",
                "rcode_name": "NOERROR",
                "answers": f"198.51.100.{i + 1}",
                "TTLs": "30",
            }
        )
    dns = analyze_dns({"dns.log": pd.DataFrame(rows)})
    dga_hit = next(item for item in dns["dga_detections"] if item["domain"] == dga)
    assert len(dga_hit["evidence"]) == 20
    assert dga_hit["evidence"][0]["source"] == "zeek.dns"
    assert dga_hit["evidence"][0]["uid"] == "D00"
    assert all(item["uid"] != "bad uid" for item in dga_hit["evidence"])
    tunnel = next(item for item in dns["tunneling_detections"] if item["domain"] == "tunnel.example")
    assert {item["uid"] for item in tunnel["evidence"]} == {f"T{i}" for i in range(6)}
    flux = next(item for item in dns["fast_flux_detections"] if item["domain"] == "flux.example")
    assert flux["evidence"][0]["uid"] == "F00"
    assert "evidence" not in dns["nxdomain_analysis"]
    assert all("evidence" not in item for item in dns["query_velocity"])

    ssl_json = tmp_path / "ssl.json.log"
    ssl_json.write_text(
        json.dumps(
            {
                "uid": "Cja3json",
                "id.orig_h": CLIENT,
                "id.resp_h": SERVER,
                "id.orig_p": 54321,
                "id.resp_p": 443,
                "ja3": "abcd1234abcd1234abcd1234abcd1234",
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    json_rows = extract_ja3_from_zeek(ssl_json)
    assert json_rows.iloc[0]["uid"] == "Cja3json"

    ssl_tsv = tmp_path / "ssl.log"
    ssl_tsv.write_text(
        "#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.orig_p\tid.resp_p\tja3\tja3s\n"
        "1700000000.0\tCja3tsv\t10.0.0.5\t203.0.113.9\t54321\t443\t"
        "6734f37431670b3ab4292b8f60f29984\t-\n",
        encoding="utf-8",
    )
    tsv_rows = extract_ja3_from_zeek(ssl_tsv)
    assert tsv_rows.iloc[0]["uid"] == "Cja3tsv"
    malware = analyze_ja3_results(tsv_rows)["malware_ja3"]
    assert malware and set(malware[0]) == {"ja3", "ja3_client", "src", "dst"}

    values = {name: "" for name in TSHARK_CERT_FIELDS}
    values.update(
        {
            "frame.number": "81",
            "ip.src": SERVER,
            "ip.dst": CLIENT,
            "tcp.srcport": "443",
            "tcp.dstport": "50000",
            "tls.handshake.certificate": "abcd",
            "frame.time_epoch": "1700000000.500000000",
        }
    )
    line = "|".join(f'"{values[name]}"' if values[name] else "" for name in TSHARK_CERT_FIELDS)
    parsed = _parse_tshark_cert_line(line)
    assert parsed["frame_number"] == 81

    zeek_ssl = pd.DataFrame(
        [
            {
                "ts": CAPTURE_TS,
                "uid": "Cssluid",
                "id.orig_h": CLIENT,
                "id.resp_h": SERVER,
                "id.resp_p": 8443,
                "server_name": "c2.example.net",
                "subject": "CN=c2.example.net",
                "issuer": "CN=c2.example.net",
                "validation_status": "self signed certificate",
            }
        ]
    )
    tls = analyze_certificates(zeek_tables={"ssl.log": zeek_ssl})
    assert tls["zeek_ssl_summary"]["entries"][0]["uid"] == "Cssluid"
    assert tls["certificate_alerts"][0]["evidence"][0]["source"] == "zeek.ssl"
    assert tls["certificate_alerts"][0]["evidence"][0]["uid"] == "Cssluid"

    observed = datetime.fromtimestamp(CAPTURE_TS, tz=timezone.utc)
    cert = Certificate(
        serial="1",
        subject_cn="evil.example",
        subject_o="",
        issuer_cn="evil.example",
        issuer_o="",
        not_before=observed - timedelta(days=1),
        not_after=observed + timedelta(days=30),
        fingerprint_sha256="ab" * 32,
        fingerprint_sha1="cd" * 20,
        src_ip=CLIENT,
        dst_ip=SERVER,
        dst_port=443,
        observed_at=observed,
        is_self_signed=True,
        frame_number=81,
    )
    with patch("app.pipeline.tls_certs.extract_certificates_tshark", return_value=[cert]):
        extracted = analyze_certificates(pcap_path="capture.pcap")
    assert extracted["certificates"][0]["frame_number"] == 81
    assert extracted["certificate_alerts"][0]["evidence"][0]["source"] == "tshark.tls"
    assert extracted["certificate_alerts"][0]["evidence"][0]["frames"] == [81]

    tables = {
        "http.log": pd.DataFrame([{"uid": "Chttp1", "id.orig_h": CLIENT, "id.resp_h": SERVER, "ts": CAPTURE_TS}]),
        "notice.log": pd.DataFrame(
            [
                {"uid": "Cnote1", "fuid": "Fignore", "id.orig_h": CLIENT, "id.resp_h": SERVER, "ts": CAPTURE_TS},
                {"fuid": "Fonly", "id.orig_h": CLIENT, "id.resp_h": SERVER, "ts": CAPTURE_TS},
            ]
        ),
        "files.log": pd.DataFrame(
            [
                {
                    "fuid": "Ffile",
                    "conn_uids": ["Cfile1"],
                    "tx_hosts": [CLIENT],
                    "rx_hosts": [SERVER],
                    "ts": CAPTURE_TS,
                },
                {"fuid": "FnoConn", "tx_hosts": [CLIENT], "rx_hosts": [SERVER], "ts": CAPTURE_TS},
            ]
        ),
    }
    lineage = lineage_from_display_tables(tables)
    assert lineage["http"][0]["uid"] == "Chttp1"
    assert lineage["http"][0]["source"] == "zeek.http"
    assert [item["uid"] for item in lineage["notice"]] == ["Cnote1"]
    assert [item["uid"] for item in lineage["files"]] == ["Cfile1"]
    assert evidence_from_zeek_row({"fuid": "Fonly"}, "zeek.notice") is None


def test_runner_attaches_conn_uids_without_raising_the_display_loader_cap(tmp_path, monkeypatch):
    import app.pipeline.runner as R
    import app.pipeline.zeek as zeek
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    monkeypatch.setattr(C, "ZEEK_DIR", tmp_path / "zeek")
    monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\x00")
    conn = _write_conn(
        tmp_path / "conn.log",
        [
            {
                "ts": CAPTURE_TS + 1,
                "uid": "Cwired",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            }
        ],
    )
    http = _write_conn(
        tmp_path / "http.log",
        [{"ts": CAPTURE_TS, "uid": "Chttp1", "id.orig_h": CLIENT, "id.resp_h": SERVER}],
    )
    notice = _write_conn(
        tmp_path / "notice.log",
        [{"ts": CAPTURE_TS, "uid": "not a uid", "fuid": "Fonly", "id.orig_h": CLIENT, "id.resp_h": SERVER}],
    )
    flows = [
        _flow(),
        _flow(dst="198.51.100.40", sport="50002"),
    ]
    features = {
        "flows": flows,
        "artifacts": {key: [] for key in ("ips", "domains", "urls", "hashes", "ja3", "macs")},
        "parse_stats": {
            "lines_read": 8,
            "skipped_lines": 0,
            "packet_limit": None,
            "limit_reached": False,
            "timed_out": False,
            "error": None,
        },
    }
    runner_caps: dict[str, int | None] = {}
    real_runner_load = R.load_zeek_any

    def recording_load(path, max_rows=None):
        runner_caps[Path(path).name] = max_rows
        return real_runner_load(path, max_rows=max_rows)

    zeek_reads: list[tuple[str, int | None]] = []
    real_zeek_load = zeek.load_zeek_any

    def spy_load(path, max_rows=None):
        zeek_reads.append((Path(path).name, max_rows))
        return real_zeek_load(path, max_rows=max_rows)

    monkeypatch.setattr(R, "load_zeek_any", recording_load)
    monkeypatch.setattr(zeek, "load_zeek_any", spy_load)
    monkeypatch.setattr(R, "count_packets_fast", lambda _path, **_kwargs: 8)
    monkeypatch.setattr(R, "parse_pcap_pyshark", lambda _path, **_kwargs: features)
    monkeypatch.setattr(
        R,
        "run_zeek",
        lambda _path, _out, phase=None: {"conn.log": conn, "http.log": http, "notice.log": notice},
    )
    monkeypatch.setattr(R, "analyze_certificates", lambda **_kwargs: {"certificates": [], "certificate_alerts": []})

    result = run_pipeline(
        str(pcap),
        "lineage-case",
        PipelineOptions(osint_enabled=False, llm_enabled=False, do_carve=False, pre_count=True),
        CallbackProgress(lambda _event: None),
    )

    assert runner_caps["conn.log"] == C.ZEEK_DISPLAY_ROWS
    assert ("conn.log", C.ZEEK_ANALYSIS_MAX_ROWS) in zeek_reads
    wired = next(flow for flow in result.features["flows"] if flow["sport"] == "50000")
    unmarked = next(flow for flow in result.features["flows"] if flow["sport"] == "50002")
    assert wired["uid"] == "Cwired"
    assert wired["evidence"][0]["uid"] == "Cwired"
    assert "uid" not in unmarked
    assert "evidence" not in unmarked
    assert result.features["lineage"]["http"][0]["uid"] == "Chttp1"
    assert "notice" not in result.features["lineage"]
    beacon = next(row for row in result.beacon_df_records if row.get("sport") == "50000")
    assert beacon["evidence"][0]["uid"] == "Cwired"
    plain = next(row for row in result.beacon_df_records if row.get("sport") == "50002")
    assert "evidence" not in plain


def test_broken_conn_log_does_not_fail_the_pipeline(tmp_path, monkeypatch):
    import app.pipeline.runner as R
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    monkeypatch.setattr(C, "ZEEK_DIR", tmp_path / "zeek")
    monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\x00")
    conn_dir = tmp_path / "conn.log"
    conn_dir.mkdir()
    features = {
        "flows": [_flow()],
        "artifacts": {key: [] for key in ("ips", "domains", "urls", "hashes", "ja3", "macs")},
        "parse_stats": {"error": None},
    }
    monkeypatch.setattr(R, "count_packets_fast", lambda _path, **_kwargs: 4)
    monkeypatch.setattr(R, "parse_pcap_pyshark", lambda _path, **_kwargs: features)
    monkeypatch.setattr(R, "run_zeek", lambda _path, _out, phase=None: {"conn.log": str(conn_dir)})
    monkeypatch.setattr(R, "analyze_certificates", lambda **_kwargs: {})
    monkeypatch.setattr(R, "analyze_dns", lambda *_args, **_kwargs: {})

    result = run_pipeline(
        str(pcap),
        "lineage-case",
        PipelineOptions(osint_enabled=False, llm_enabled=False, do_carve=False, pre_count=True),
        CallbackProgress(lambda _event: None),
    )
    assert "uid" not in result.features["flows"][0]
    assert result.beacon_df_records


def test_uids_and_frames_survive_save_and_reopen(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="lineage"))
    evidence = [
        {"source": "zeek.conn", "uid": "Csave", "frames": [1, 2], "t0": 1.5, "t1": 2.5, "src": CLIENT, "dst": SERVER}
    ]
    analysis = Analysis(
        id="analysis1",
        case_id="case1",
        pcap_path=str(tmp_path / "capture.pcap"),
        pcap_hash="ab" * 32,
        features={
            "flows": [
                {
                    "src": CLIENT,
                    "dst": SERVER,
                    "sport": "50000",
                    "dport": "4444",
                    "proto": "tcp",
                    "count": 2,
                    "bytes": 200,
                    "first_ts": 1.5,
                    "last_ts": 2.5,
                    "uid": "Csave",
                    "frame_min": 1,
                    "frame_max": 9,
                    "frames": [1, 2],
                    "evidence": evidence,
                }
            ]
        },
        dns_analysis={"dga_detections": [{"domain": "xkqjzvbnmwpl.com", "evidence": evidence}]},
    )
    repo.save_analysis(analysis)
    loaded = repo.get_analysis("analysis1")
    flow = loaded.features["flows"][0]
    assert flow["uid"] == "Csave"
    assert flow["frame_min"] == 1
    assert flow["frame_max"] == 9
    assert flow["frames"] == [1, 2]
    assert loaded.dns_analysis["dga_detections"][0]["evidence"][0]["uid"] == "Csave"


def test_detection_digest_ignores_lineage_metadata():
    plain = PipelineResult(
        dns_analysis={"dga_detections": [{"domain": "a.example", "score": 0.8}], "alerts": {}},
        beacon_df_records=[{"src": CLIENT, "dst": SERVER, "score": 0.5}],
        tls_analysis={"alerts": {}, "certificate_alerts": [{"dst_ip": SERVER, "type": "expired"}]},
    )
    marked = PipelineResult(
        dns_analysis={
            "dga_detections": [
                {
                    "domain": "a.example",
                    "score": 0.8,
                    "evidence": [{"uid": "C1", "frames": [1], "frame_min": 1}],
                    "uid": "C1",
                }
            ],
            "alerts": {},
        },
        beacon_df_records=[
            {
                "src": CLIENT,
                "dst": SERVER,
                "score": 0.5,
                "uid": "C2",
                "uids": ["C2"],
                "frame_min": 1,
                "frame_max": 4,
                "frames": [1],
            }
        ],
        tls_analysis={
            "alerts": {},
            "certificate_alerts": [
                {"dst_ip": SERVER, "type": "expired", "evidence": [{"source": "zeek.ssl", "uid": "C3"}]}
            ],
        },
    )
    assert detection_digest(marked) == detection_digest(plain)
    marked.dns_analysis["dga_detections"][0]["score"] = 0.1
    assert detection_digest(marked) != detection_digest(plain)


def _analysis(repo: CaseRepository, pcap: Path, *, pcap_hash: str = "ab" * 32) -> Analysis:
    repo.create_case(Case(id="case1", title="lineage"))
    analysis = Analysis(
        id="analysis1",
        case_id="case1",
        pcap_path=str(pcap),
        pcap_hash=pcap_hash,
        features={"flows": []},
    )
    repo.save_analysis(analysis)
    return analysis


def test_filters_are_built_only_from_validated_fields(tmp_path):
    pcap = tmp_path / "demo.pcap"
    pcap.write_bytes(b"pcap")
    analysis = Analysis(pcap_path=str(pcap), pcap_hash="ab" * 32)
    frames = build_lineage_filters(analysis, LineageQuery(frames=[3, 1, 2, 2], uid="Cabc123", log="conn.log"))
    assert frames.filter == "frame.number in {1 2 3}"
    assert frames.tshark == "tshark -r demo.pcap -n -Y 'frame.number in {1 2 3}'"
    assert frames.jq == "jq -c --arg uid Cabc123 'select(.uid == $uid)' conn.log"
    assert frames.zeek_cut == "zeek-cut uid id.orig_h id.orig_p id.resp_h id.resp_p ts < conn.log"

    window = build_lineage_filters(
        analysis,
        LineageQuery(src=CLIENT, dst="2001:db8::1", proto="tcp", dport=4444, t0=1700000000.5, t1=1700000001),
    )
    assert window.filter == (
        "ip.src == 10.0.0.5 && ipv6.dst == 2001:db8::1 && tcp.dstport == 4444 "
        "&& frame.time_epoch >= 1700000000.500000 && frame.time_epoch <= 1700000001.000000"
    )
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(src="1.2.3.4 && frame"))
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(dport=443))
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(uid="bad uid", log="conn.log"))


def _completed(argv, stdout: bytes = b"") -> CompletedProcess:
    return CompletedProcess(argv, 0, stdout, b"")


def _fake_tshark(calls, *, payload: bytes = b"pcapng-data", count_stdout: bytes = b"1\n2\n"):
    def _run(argv, env=None, **kwargs):
        calls.append((list(argv), env, kwargs))
        if "-w" in argv:
            Path(argv[argv.index("-w") + 1]).write_bytes(payload)
            return _completed(argv)
        return _completed(argv, count_stdout)

    return _run


def test_export_rejects_injection_and_non_capture_paths_before_tshark(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr("app.services.lineage.subprocess.run", _fake_tshark(calls))
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: "/usr/bin/tshark")
    repo = CaseRepository(str(tmp_path / "cases.db"))
    _analysis(repo, Path("/etc/passwd"))
    analysis = repo.get_analysis("analysis1")
    with pytest.raises(LineageError) as rejected:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert rejected.value.status_code == 422
    assert calls == []

    real = tmp_path / "notes.txt"
    real.write_text("nope", encoding="utf-8")
    link = tmp_path / "escape.pcap"
    link.symlink_to(real)
    analysis.pcap_path = str(link)
    with pytest.raises(LineageError):
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert calls == []

    analysis.pcap_path = str(tmp_path / "demo.pcap")
    with pytest.raises(LineageError):
        export_supporting_zip(analysis, LineageQuery(src="1.2.3.4 && frame"))
    assert calls == []


def test_export_runs_tshark_through_the_parser_launcher(tmp_path, monkeypatch):
    pcap = tmp_path / "demo.pcap"
    pcap.write_bytes(b"pcap-bytes")
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap)
    calls = []
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "supersecret")
    monkeypatch.setattr("app.services.lineage.subprocess.run", _fake_tshark(calls))
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: "/usr/bin/tshark")

    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[4, 5]))
    argv, env, kwargs = calls[0]
    assert any(str(part).endswith("rlimit_exec.py") for part in argv)
    assert "-n" in argv
    assert argv[argv.index("-Y") + 1] == "frame.number in {4 5}"
    assert "-c" in argv
    assert "PCAP_HUNTER_API_KEY" not in env
    assert kwargs.get("shell") in (None, False)
    with zipfile.ZipFile(zip_path) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        assert "supporting.pcapng" in bundle.namelist()
    assert manifest["filter"] == "frame.number in {4 5}"
    assert manifest["capture_sha256"] == "ab" * 32
    assert manifest["packet_count"] == 2
    assert manifest["byte_count"] == len(b"pcapng-data")
    assert manifest["truncated"] is False
    assert "tshark -r demo.pcap -n -Y" in manifest["tshark"]
    zip_path.parent and zip_path.unlink()


def test_export_hashes_the_capture_when_no_stored_digest_and_refuses_oversize_output(tmp_path, monkeypatch):
    pcap = tmp_path / "demo.pcap"
    pcap.write_bytes(b"pcap-bytes")
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash="")
    calls = []
    monkeypatch.setattr(
        "app.services.lineage.subprocess.run",
        _fake_tshark(calls, payload=b"x" * 40, count_stdout=b"1\n"),
    )
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: "/usr/bin/tshark")
    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_BYTES", 8)
    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_PACKETS", 1)

    with pytest.raises(LineageError) as rejected:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert rejected.value.status_code == 413
    written = Path(calls[0][0][calls[0][0].index("-w") + 1])
    assert not written.exists()

    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_BYTES", 32 * 1024 * 1024)
    calls.clear()
    monkeypatch.setattr(
        "app.services.lineage.subprocess.run",
        _fake_tshark(calls, payload=b"ok", count_stdout=b"1\n"),
    )
    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[1]))
    with zipfile.ZipFile(zip_path) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
    digest = __import__("hashlib").sha256(b"pcap-bytes").hexdigest()
    assert manifest["capture_sha256"] == digest
    assert manifest["truncated"] is True


def _save(repo: CaseRepository, pcap: Path) -> None:
    _analysis(repo, pcap)


@pytest.fixture
def web_client(monkeypatch, tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    pcap = tmp_path / "demo.pcap"
    pcap.write_bytes(b"pcap-bytes")
    _save(repo, pcap)
    from app.api.deps import get_repo
    from app.web.app import create_app

    app = create_app()
    app.dependency_overrides[get_repo] = lambda: repo
    return TestClient(app, base_url="http://localhost"), repo, pcap


@pytest.fixture
def api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(tmp_path / "uploads"))
    from app.api.deps import get_queue, get_repo, get_settings

    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()
    from app.api.app import create_app

    pcap = tmp_path / "demo.pcap"
    pcap.write_bytes(b"pcap-bytes")
    client = TestClient(create_app())
    _save(get_repo(), pcap)
    yield client, get_repo(), pcap
    get_settings.cache_clear()
    get_repo.cache_clear()
    get_queue.cache_clear()


@pytest.mark.parametrize("route", ["/api/ui/analyses/analysis1/lineage-filters"])
def test_workbench_rejects_free_text_filters_and_extra_fields(web_client, route):
    client, _repo, _pcap = web_client
    injected = client.post(route, json={"src": "1.2.3.4 && frame"})
    assert injected.status_code == 422
    extra = client.post(route, json={"frames": [1], "pcap_path": "/tmp/x.pcap", "filter": "tcp"})
    assert extra.status_code == 422
    boolean = client.post(route, json={"frames": [True]})
    assert boolean.status_code == 422
    missing = client.post("/api/ui/analyses/missing/lineage-filters", json={"frames": [1]})
    assert missing.status_code == 404


def test_workbench_export_returns_the_zip_and_refuses_a_stored_non_capture(web_client, monkeypatch):
    client, repo, _pcap = web_client
    calls = []
    monkeypatch.setattr("app.services.lineage.subprocess.run", _fake_tshark(calls))
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: "/usr/bin/tshark")
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "supersecret")
    response = client.post("/api/ui/analyses/analysis1/supporting.zip", json={"frames": [4, 5]})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/zip")
    argv, env, _kwargs = calls[0]
    assert any(str(part).endswith("rlimit_exec.py") for part in argv)
    assert argv[argv.index("-Y") + 1] == "frame.number in {4 5}"
    assert "PCAP_HUNTER_API_KEY" not in env
    with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
    assert manifest["filter"] == "frame.number in {4 5}"

    analysis = repo.get_analysis("analysis1")
    analysis.pcap_path = "/etc/passwd"
    repo.save_analysis(analysis)
    calls.clear()
    refused = client.post("/api/ui/analyses/analysis1/supporting.zip", json={"frames": [1]})
    assert refused.status_code == 422
    assert calls == []


def test_integrations_api_requires_full_scope_and_rejects_filter_injection(api_client, monkeypatch):
    client, repo, _pcap = api_client
    calls = []
    monkeypatch.setattr("app.services.lineage.subprocess.run", _fake_tshark(calls))
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: "/usr/bin/tshark")
    route = "/api/v1/analyses/analysis1/lineage-filters"
    assert client.post(route, json={"frames": [1]}).status_code == 401
    headers = {"Authorization": "Bearer MAIN"}
    assert client.post(route, json={"src": "1.2.3.4 && frame"}, headers=headers).status_code == 422
    assert client.post(route, json={"frames": [1], "filter": "tcp"}, headers=headers).status_code == 422
    ok = client.post(route, json={"frames": [4, 5], "uid": "Cabc123", "log": "ssl.log"}, headers=headers)
    assert ok.status_code == 200
    body = ok.json()
    assert body["filter"] == "frame.number in {4 5}"
    assert "ssl.log" in body["jq"]

    analysis = repo.get_analysis("analysis1")
    analysis.pcap_path = "/etc/passwd"
    repo.save_analysis(analysis)
    refused = client.post("/api/v1/analyses/analysis1/supporting.zip", json={"frames": [1]}, headers=headers)
    assert refused.status_code == 422
    assert calls == []
