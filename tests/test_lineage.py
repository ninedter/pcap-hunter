"""Evidence lineage: Zeek uids, frame extents, copy-ready filters, bounded PCAP export."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app import config as C
from app.analysis.correlation import CorrelationResult, CorrelationSignal
from app.contracts.findings import EvidenceRef
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.pipeline.beacon import rank_beaconing
from app.pipeline.dns_analysis import DNSRecord, analyze_dns, analyze_nxdomain, analyze_query_velocity
from app.pipeline.http_analysis import analyze_http
from app.pipeline.ja3 import analyze_ja3_results, extract_ja3_from_zeek
from app.pipeline.runner import PipelineResult
from app.pipeline.tls_certs import TSHARK_CERT_FIELDS, Certificate, _parse_tshark_cert_line, analyze_certificates
from app.pipeline.zeek_files import extract_file_hashes
from app.pipeline.zeek_notice import analyze_notices
from app.services.lineage import (
    LineageError,
    LineageQuery,
    _copy_bounded_pcapng,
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
                "proto": "tcp",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            },
            {
                "ts": CAPTURE_TS + 1,
                "uid": "Cforward",
                "proto": "tcp",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            },
            {
                "ts": CAPTURE_TS + 1,
                "uid": "Creverse",
                "proto": "tcp",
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


def test_conn_join_omits_an_ambiguous_uid_and_uses_transport_and_duration(tmp_path):
    """Two overlapping conns must not share one uid. A long reverse conn still matches."""
    conn = _write_conn(
        tmp_path / "conn.log",
        [
            {
                "ts": CAPTURE_TS,
                "duration": 30,
                "uid": "Ctcp1",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
                "proto": "tcp",
            },
            {
                "ts": CAPTURE_TS + 1,
                "duration": 4,
                "uid": "Ctcp2",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
                "proto": "tcp",
            },
            {
                "ts": CAPTURE_TS,
                "duration": 2,
                "uid": "Cudp",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
                "proto": "udp",
            },
            {
                "ts": CAPTURE_TS,
                "duration": 10,
                "uid": "Chttp",
                "id.orig_h": CLIENT,
                "id.orig_p": 50001,
                "id.resp_h": SERVER,
                "id.resp_p": 80,
                "proto": "tcp",
            },
            {
                "ts": CAPTURE_TS,
                "duration": 30,
                "uid": "Csameport",
                "id.orig_h": "2001:db8:0:0:0:0:0:1",
                "id.orig_p": 4444,
                "id.resp_h": "2001:db8::2",
                "id.resp_p": 4444,
                "proto": "tcp",
            },
        ],
    )
    reused = _flow(transport="tcp", frames=[7], frame_min=7, frame_max=12)
    udp = _flow(transport="udp", proto="udp")
    tcp_only = _flow(proto="tcp", start=CAPTURE_TS + 20)
    http = _flow(proto="http", transport="tcp", sport="50001", dport="80")
    highest_layer = _flow(proto="http", sport="50001", dport="80")
    reverse = _flow(
        src="2001:db8::2",
        dst="2001:db8::1",
        sport="4444",
        dport="4444",
        proto="tcp",
        transport="tcp",
        start=CAPTURE_TS + 5,
    )
    bare = _flow(transport="tcp", frames=[7])
    attach_conn_uids([reused, udp, tcp_only, http, highest_layer, reverse], conn)
    attach_conn_uids([bare], None)

    assert "uid" not in reused
    assert reused["evidence"][0]["source"] == "tshark.flow"
    assert reused["evidence"][0]["uid"] is None
    assert reused["evidence"][0]["frames"] == [7]
    assert udp["uid"] == "Cudp"
    assert tcp_only["uid"] == "Ctcp1"
    assert http["uid"] == "Chttp"
    assert "uid" not in highest_layer
    assert reverse["uid"] == "Csameport"
    assert reverse["evidence"][0]["source"] == "zeek.conn"
    assert bare["evidence"][0]["source"] == "tshark.flow"
    assert bare["evidence"][0]["frames"] == [7]
    assert "uid" not in bare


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
    rows.extend(
        {
            "ts": CAPTURE_TS + i,
            "uid": f"D{i:02d}",
            "id.orig_h": CLIENT,
            "id.resp_h": "10.0.0.1",
            "query": dga,
            "qtype_name": "A",
            "rcode_name": "NOERROR",
        }
        for i in range(25)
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
    rows.extend(
        {
            "ts": CAPTURE_TS + 40 + i,
            "uid": f"T{i}",
            "id.orig_h": CLIENT,
            "id.resp_h": "10.0.0.1",
            "query": f"{'a' * 40}{i}.tunnel.example",
            "qtype_name": "TXT",
            "rcode_name": "NOERROR",
        }
        for i in range(6)
    )
    rows.extend(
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
        for i in range(12)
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
    assert malware[0]["evidence"][0]["uid"] == "Cja3tsv"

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
    assert tls["zeek_ssl_summary"]["entries"][0]["ts"] == CAPTURE_TS
    assert tls["certificate_alerts"][0]["evidence"][0]["source"] == "zeek.ssl"
    assert tls["certificate_alerts"][0]["evidence"][0]["uid"] == "Cssluid"
    assert tls["certificate_alerts"][0]["evidence"][0]["t0"] == CAPTURE_TS

    observed = datetime.fromtimestamp(CAPTURE_TS, tz=UTC)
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
                "proto": "tcp",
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


def test_malformed_conn_rows_do_not_drop_later_matches_or_frames(tmp_path):
    """A Unicode digit port must not abort the log, and a bad file keeps frames."""
    conn = _write_conn(
        tmp_path / "conn.log",
        [
            {
                "ts": CAPTURE_TS,
                "uid": "Cbadport",
                "id.orig_h": CLIENT,
                "id.orig_p": "٤٤٣",
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
                "proto": "tcp",
            },
            {
                "ts": CAPTURE_TS + 1,
                "duration": 5,
                "uid": "Cgood",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
                "proto": "tcp",
            },
        ],
    )
    good = _flow(transport="tcp")
    framed = _flow(src="192.0.2.8", dst="192.0.2.9", sport="9", dport="9", frames=[4], frame_min=4, frame_max=4)
    attach_conn_uids([good, framed], conn)
    assert good["uid"] == "Cgood"
    assert framed["evidence"][0]["source"] == "tshark.flow"
    assert framed["evidence"][0]["frames"] == [4]

    broken = tmp_path / "not-a-log"
    broken.mkdir()
    survivor = _flow(frames=[11, 12], frame_min=11, frame_max=40)
    attach_conn_uids([survivor], str(broken))
    assert "uid" not in survivor
    assert survivor["evidence"][0]["source"] == "tshark.flow"
    assert survivor["evidence"][0]["frames"] == [11, 12]
    assert survivor["evidence"][0]["uid"] is None


@pytest.mark.parametrize("fields", [{"proto": "icmp"}, {"ts": "invalid"}, {"ts": None}, {"duration": "invalid"}])
def test_ineligible_conn_rows_neither_claim_nor_conflict_with_a_flow_uid(tmp_path, fields):
    row = {
        "ts": CAPTURE_TS,
        "duration": 3,
        "proto": "tcp",
        "id.orig_h": CLIENT,
        "id.orig_p": 50000,
        "id.resp_h": SERVER,
        "id.resp_p": 4444,
    }
    bad = row | {"uid": "Cbad"} | fields
    flow = _flow(transport="tcp", frames=[7])
    log = tmp_path / "conn.log"
    attach_conn_uids([flow], _write_conn(log, [bad]))
    assert flow["evidence"][0]["frames"] == [7]
    assert flow["evidence"][0]["uid"] is None
    attach_conn_uids([flow], _write_conn(log, [bad, row | {"uid": "Cgood"}]))
    assert flow["uid"] == "Cgood"


def test_conn_matching_needs_a_valid_flow_interval(tmp_path):
    conn = _write_conn(
        tmp_path / "conn.log",
        [
            {
                "ts": CAPTURE_TS,
                "duration": 3,
                "uid": "Cgood",
                "proto": "tcp",
                "id.orig_h": CLIENT,
                "id.orig_p": 50000,
                "id.resp_h": SERVER,
                "id.resp_p": 4444,
            }
        ],
    )
    flow = _flow(transport="tcp", first_ts=None, last_ts=None, frames=[7])
    attach_conn_uids([flow], conn)
    assert flow["evidence"][0]["uid"] is None
    assert flow["evidence"][0]["frames"] == [7]


def _uid_copy_commands():
    analysis = Analysis(pcap_path="capture.pcap", pcap_hash="ab" * 32)
    files = build_lineage_filters(analysis, LineageQuery(uid="Cfile1", log="files.log"))
    conn = build_lineage_filters(analysis, LineageQuery(uid="Ckeep", log="conn.log"))
    assert "conn_uids" in files.jq
    assert "conn_uids" in files.zeek_cut
    return files, conn


def test_zeek_cut_commands_select_one_uid_in_tsv(tmp_path):
    """files.log ids live in conn_uids. A scalar uid filter misses that row."""
    files, conn = _uid_copy_commands()
    if shutil.which("zeek-cut") is None:
        pytest.skip("zeek-cut is not installed; the TSV copy commands were not executed")

    tsv = tmp_path / "tsv"
    tsv.mkdir()
    (tsv / "conn.log").write_text(
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tinterval\n"
        "1700000000.000000\tCkeep\t10.0.0.5\t50000\t203.0.113.9\t4444\ttcp\t1.0\n"
        "1700000000.000000\tCdrop\t10.0.0.6\t50000\t203.0.113.9\t4444\ttcp\t1.0\n",
        encoding="utf-8",
    )
    (tsv / "files.log").write_text(
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tfiles\n"
        "#fields\tts\tfuid\tconn_uids\ttx_hosts\trx_hosts\tmime_type\tfilename\n"
        "#types\ttime\tstring\tset[string]\tset[addr]\tset[addr]\tstring\tstring\n"
        "1700000000.000000\tF1\tCfile1,Cother\t10.0.0.5\t203.0.113.9\tapplication/x-dosexec\tevil.exe\n"
        "1700000000.000000\tF2\tCnope\t10.0.0.5\t203.0.113.9\ttext/plain\tok.txt\n"
        "1700000000.000000\tF3\tCfile10\t10.0.0.5\t203.0.113.9\ttext/plain\tprefix.txt\n",
        encoding="utf-8",
    )
    conn_rows = _run_copy_command(conn.zeek_cut, tsv)
    assert "Ckeep" in conn_rows
    assert "Cdrop" not in conn_rows
    file_rows = _run_copy_command(files.zeek_cut, tsv)
    assert "F1" in file_rows
    assert "Cfile1" in file_rows
    assert "F2" not in file_rows
    assert "Cfile10" not in file_rows

    (tsv / "files.log").write_text(
        "#separator \\x09\n#fields\tfuid\tuid\tid.orig_h\tid.resp_h\n#types\tstring\tstring\taddr\taddr\n"
        "Fscalar\tCfile1\t10.0.0.5\t203.0.113.9\nFother\tCfile10\t10.0.0.5\t203.0.113.9\n",
        encoding="utf-8",
    )
    assert "Fscalar" in _run_copy_command(files.zeek_cut, tsv)
    assert "Fother" not in _run_copy_command(files.zeek_cut, tsv)


def test_jq_commands_select_one_uid_in_json(tmp_path):
    """The JSON form of the same copy commands matches conn_uids and the scalar uid."""
    files, conn = _uid_copy_commands()
    if shutil.which("jq") is None:
        pytest.skip("jq is not installed; the JSON copy commands were not executed")

    js = tmp_path / "json"
    js.mkdir()
    (js / "conn.log").write_text(
        '{"uid":"Ckeep","id.orig_h":"10.0.0.5"}\n{"uid":"Cdrop","id.orig_h":"10.0.0.6"}\n',
        encoding="utf-8",
    )
    (js / "files.log").write_text(
        '{"fuid":"F1","conn_uids":["Cfile1","Cother"]}\n'
        '{"fuid":"F2","uid":"Cfile1"}\n'
        '{"fuid":"F3","conn_uids":["Cfile10"]}\n',
        encoding="utf-8",
    )
    conn_json = _run_copy_command(conn.jq, js)
    assert "Ckeep" in conn_json
    assert "Cdrop" not in conn_json
    file_json = _run_copy_command(files.jq, js)
    assert '"fuid":"F1"' in file_json.replace(" ", "")
    assert '"fuid":"F2"' in file_json.replace(" ", "")
    assert "F3" not in file_json
    scalar = _run_copy_command("jq -c 'select(.uid == \"Cfile1\")' files.log", js)
    assert "F1" not in scalar
    assert "F2" in scalar


def _run_copy_command(command: str, cwd: Path) -> str:
    """Run a copy-ready command the way a user pastes it into a POSIX shell.

    /bin/sh is dash on Debian and Ubuntu, which has no pipefail. Any stage that fails
    (a missing tool, a bad option) writes to stderr, so empty stderr stands in for it.
    """
    completed = subprocess.run(command, shell=True, cwd=cwd, capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == "", completed.stderr
    return completed.stdout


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


def test_detection_digest_ignores_lineage_from_serialized_correlations_and_saved_ja3(tmp_path):
    log = tmp_path / "ssl.log"
    log.write_text(
        json.dumps(
            {
                "uid": "Cja3",
                "ts": CAPTURE_TS,
                "id.orig_h": CLIENT,
                "id.resp_h": SERVER,
                "ja3": "72a589da586844d7f0818ce684948eea",
            }
        )
        + "\n"
    )
    ja3 = extract_ja3_from_zeek(log).to_dict("records")
    ref = EvidenceRef(source="zeek.ssl", uid="Cja3", t0=CAPTURE_TS, t1=CAPTURE_TS).to_dict()
    correlations = [
        CorrelationResult(
            SERVER, "ip", [CorrelationSignal("tls", {"count": 1, "evidence": [ref]}, 0.5, "tls")], 0.5, "medium"
        )
    ]
    plain_ja3 = [{key: value for key, value in row.items() if key not in {"uid", "ts"}} for row in ja3]
    plain = [CorrelationResult(SERVER, "ip", [CorrelationSignal("tls", {"count": 1}, 0.5, "tls")], 0.5, "medium")]
    expected = detection_digest(PipelineResult(), ja3_matches=plain_ja3, correlations=plain)
    assert detection_digest(PipelineResult(), ja3_matches=ja3, correlations=correlations) == expected

    db = str(tmp_path / "cases.db")
    repo = CaseRepository(db)
    analysis = _analysis(repo, log)
    analysis.session_artifacts = {"ja3_records": ja3}
    analysis.correlations = [item.to_dict() for item in correlations]
    repo.save_analysis(analysis)
    saved = CaseRepository(db).get_analysis(analysis.id)
    assert saved.session_artifacts["ja3_records"][0]["uid"] == "Cja3"
    assert saved.correlations[0]["signals"][0]["value"]["evidence"] == [ref]
    assert (
        detection_digest(
            PipelineResult(), ja3_matches=saved.session_artifacts["ja3_records"], correlations=saved.correlations
        )
        == expected
    )


def test_saved_detector_context_includes_the_contributing_zeek_observations(web_client, tmp_path):
    client, repo, _ = web_client
    dns_records = [
        DNSRecord(CAPTURE_TS + i / 100, CLIENT, SERVER, "missing.example", "A", "NXDOMAIN", uid=f"D{i}")
        for i in range(2000)
    ]
    dns_records.append(DNSRecord(CAPTURE_TS, "192.0.2.17", SERVER, "other.example", "A", "NOERROR", uid="Dother"))
    log = tmp_path / "ssl.log"
    log.write_text(
        json.dumps(
            {
                "uid": "Cja3",
                "ts": CAPTURE_TS,
                "id.orig_h": CLIENT,
                "id.resp_h": SERVER,
                "ja3": "6734f37431670b3ab4292b8f60f29984",
            }
        )
        + "\n"
    )
    http = analyze_http(
        pd.DataFrame(
            [
                {
                    "ts": CAPTURE_TS,
                    "uid": "Hrequest",
                    "id.orig_h": CLIENT,
                    "id.resp_h": SERVER,
                    "host": SERVER,
                    "method": "GET",
                    "uri": "/",
                }
            ]
        )
    )
    notice = analyze_notices(
        pd.DataFrame([{"ts": CAPTURE_TS, "uid": "Nnotice", "src": CLIENT, "dst": SERVER, "note": "Scan::Port_Scan"}])
    )
    files = extract_file_hashes(
        pd.DataFrame(
            [
                {
                    "ts": CAPTURE_TS,
                    "fuid": "Ffile",
                    "conn_uids": ["Fconn1", "Fconn2"],
                    "sha256": "a" * 64,
                    "tx_hosts": [CLIENT],
                    "rx_hosts": [SERVER],
                }
            ]
        )
    )
    analysis = repo.get_analysis("analysis1")
    analysis.features.update(http_analysis=http, notice_analysis=notice, zeek_file_hashes=files["files"])
    analysis.dns_analysis = {
        "nxdomain_analysis": analyze_nxdomain(dns_records),
        "query_velocity": analyze_query_velocity(dns_records),
    }
    summary = analyze_ja3_results(extract_ja3_from_zeek(log))
    assert summary["malware_ja3"], "fixture must produce a JA3 malware observation"
    analysis.session_artifacts = {"ja3_analysis": summary}
    repo.save_analysis(analysis)

    response = client.get("/api/ui/analyses/analysis1/evidence")
    assert response.status_code == 200
    rows = {(row["type"], row["value"]): row["context"] for row in response.json()["items"]}
    assert rows["http", "ip_literal_hosts"][0]["evidence"][0]["uid"] == "Hrequest"
    assert rows["notice", "findings"][0]["evidence"][0]["uid"] == "Nnotice"
    assert [ref["uid"] for ref in rows["files", "records"][0]["evidence"]] == ["Fconn1", "Fconn2"]
    ja3_ref = rows["ja3", "malware_ja3"][0]["evidence"][0]
    assert (ja3_ref["uid"], ja3_ref["t0"]) == ("Cja3", CAPTURE_TS)
    nx = rows["dns", "nxdomain_analysis"]["sources"][0]
    velocity = rows["dns", "query_velocity"][0]
    assert [ref["uid"] for ref in nx["evidence"]] == [f"D{i}" for i in range(20)]
    assert [ref["uid"] for ref in velocity["evidence"]] == [f"D{i}" for i in range(20)]
    assert nx["evidence_sampled"] is velocity["evidence_sampled"] is True


def test_saved_raw_flow_has_versioned_lineage_on_page_and_detail(web_client):
    client, repo, _ = web_client
    analysis = repo.get_analysis("analysis1")
    flow = _flow(proto="tls", transport="tcp", uid="Craw", count=4, frames=[2, 5], frame_min=2, frame_max=8)
    base_fields = ("src", "dst", "proto", "sport", "dport", "count", "bytes", "first_ts", "last_ts")
    analysis.features["flows"] = [{key: flow[key] for key in base_fields}]
    repo.save_analysis(analysis)
    endpoint = "/api/ui/analyses/analysis1/evidence"
    old = client.get(endpoint, params={"kind": "flows"}).json()
    assert "lineage" not in old["items"][0]
    # The lineage-only update should generate a new snapshot, leaving old citations readable.
    analysis.features["flows"][0] = flow
    repo.save_analysis(analysis)
    response = client.get(endpoint, params={"kind": "flows"})
    assert response.status_code == 200
    page = response.json()
    item = page["items"][0]
    assert item["proto"] == "tls"
    assert item["lineage"] == {
        "schema_version": 1,
        "transport": "tcp",
        "uid": "Craw",
        "frames": [2, 5],
        "frame_min": 2,
        "frame_max": 8,
        "frames_sampled": True,
        "frames_cap": C.MAX_FLOW_SAMPLES,
    }
    detail = client.get(f"{endpoint}/{item['id']}", params={"snapshot_id": page["snapshot_id"]})
    assert detail.json() == item
    assert client.get(endpoint, params={"kind": "flows", "snapshot_id": old["snapshot_id"]}).json() == old


def test_saved_file_inventory_preserves_every_file_uid_across_reopen(web_client):
    client, repo, _ = web_client
    file_hash = "a" * 64
    other_uids = [f"Cadditional{index}" for index in range(25)]
    rows = pd.DataFrame(
        [
            {
                "ts": CAPTURE_TS,
                "fuid": "F1",
                "conn_uids": ["Cfirst", "Csecond"],
                "sha256": file_hash,
                "tx_hosts": [CLIENT],
                "rx_hosts": [SERVER],
            },
            {
                "ts": CAPTURE_TS + 5,
                "fuid": "F2",
                "conn_uids": ["Cthird"],
                "sha256": file_hash,
                "tx_hosts": ["192.0.2.1"],
                "rx_hosts": [SERVER],
            },
            {
                "ts": CAPTURE_TS + 10,
                "fuid": "F3",
                "conn_uids": other_uids,
                "sha256": file_hash,
                "tx_hosts": [CLIENT],
                "rx_hosts": [SERVER],
            },
        ]
    )
    analysis = repo.get_analysis("analysis1")
    analysis.features["zeek_file_hashes"] = extract_file_hashes(rows)["files"]
    repo.save_analysis(analysis)

    response = client.get("/api/ui/analyses/analysis1/evidence", params={"type": "files"})
    assert response.status_code == 200
    stored = response.json()["items"][0]["context"][0]
    assert stored["conn_uids"] == ["Cfirst", "Csecond", "Cthird", *other_uids]
    assert stored["evidence_sampled"] is True
    assert [(ref["uid"], ref["t0"], ref["src"]) for ref in stored["evidence"][:3]] == [
        ("Cfirst", CAPTURE_TS, CLIENT),
        ("Csecond", CAPTURE_TS, CLIENT),
        ("Cthird", CAPTURE_TS + 5, "192.0.2.1"),
    ]


def test_sample_marker_survives_in_the_saved_finding_response(web_client, monkeypatch):
    from app.detectors.registry import DetectionContext, run_detectors

    client, repo, _ = web_client
    monkeypatch.setattr("app.web.app.get_repo", lambda: repo)
    analysis = repo.get_analysis("analysis1")
    notices = pd.DataFrame(
        [
            {
                "ts": CAPTURE_TS + index,
                "uid": f"Cnotice{index}",
                "src": CLIENT,
                "dst": SERVER,
                "note": "Scan::Port_Scan",
            }
            for index in range(25)
        ]
    )
    analysis.features["notice_analysis"] = analyze_notices(notices)
    analysis.findings, analysis.detector_versions = run_detectors(DetectionContext(features=analysis.features))
    repo.save_analysis(analysis)

    response = client.get("/api/ui/analyses/analysis1/findings")
    assert response.status_code == 200
    finding = next(item for item in response.json()["findings"] if item["detector"] == "notice")
    assert len(finding["evidence_refs"]) == 20
    assert finding["evidence_sampled"] is True


def test_periodic_post_lineage_tracks_the_retained_timestamp_sample(monkeypatch):
    monkeypatch.setattr("app.pipeline.http_analysis.MAX_POST_TIMESTAMPS", 6)
    rows = pd.DataFrame(
        [
            {
                "ts": CAPTURE_TS + index * 10,
                "uid": f"Cpost{index}",
                "id.orig_h": CLIENT,
                "id.resp_h": SERVER,
                "host": "sample.example",
                "method": "POST",
                "uri": "/event",
            }
            for index in (0, 8, 2, 4, 7, 3, 6, 5, 1)
        ]
    )
    result = analyze_http(rows)
    (finding,) = result["periodic_posts"]
    assert (finding["count"], finding["sample_count"]) == (9, 6)
    assert [ref["uid"] for ref in finding["evidence"]] == [f"Cpost{index}" for index in range(3, 9)]
    assert finding["evidence_sampled"] is True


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
    assert frames.filter == "frame.number in {1, 2, 3}"
    assert frames.tshark == "tshark -r demo.pcap -n -Y 'frame.number in {1, 2, 3}'"
    assert frames.jq == "jq -c --arg uid Cabc123 'select(.uid == $uid)' conn.log"
    assert frames.zeek_cut == (
        "zeek-cut uid id.orig_h id.orig_p id.resp_h id.resp_p proto ts duration < conn.log | "
        "awk -F '\\t' -v uid=Cabc123 '$1 == uid'"
    )

    window = build_lineage_filters(
        analysis,
        LineageQuery(src=CLIENT, dst="2001:db8::1", proto="tcp", dport=4444, t0=1700000000.5, t1=1700000001),
    )
    assert window.filter == (
        "ip.src == 10.0.0.5 && ipv6.dst == 2001:db8::1 && tcp.dstport == 4444 "
        "&& frame.time_epoch >= 1700000000.499999 && frame.time_epoch <= 1700000001.000001"
    )
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(src="1.2.3.4 && frame"))
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(dport=443))
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(uid="bad uid", log="conn.log"))
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(src="fe80::1%en0"))
    with pytest.raises(LineageError) as inverted:
        build_lineage_filters(analysis, LineageQuery(src=CLIENT, proto="tcp", sport=1, t0=2, t1=1))
    assert inverted.value.detail == "inverted_time"
    outward = build_lineage_filters(
        analysis,
        LineageQuery(src=CLIENT, proto="tcp", sport=1, t0=1700000000.0000004, t1=1700000000.0000004),
    )
    assert "frame.time_epoch >= 1700000000.000000" in outward.filter
    assert "frame.time_epoch <= 1700000000.000001" in outward.filter


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    pad = (4 - len(body) % 4) % 4
    padded = body + (b"\x00" * pad)
    length = 12 + len(padded)
    return struct.pack("<II", block_type, length) + padded + struct.pack("<I", length)


def _pcapng(packets: int) -> bytes:
    section = _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = _pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))
    packet = b"\x00" * 60
    blocks = [section, interface]
    for _ in range(packets):
        body = struct.pack("<IIIII", 0, 0, 0, len(packet), len(packet)) + packet
        blocks.append(_pcapng_block(6, body))
    return b"".join(blocks)


class _FakeProcess:
    def __init__(self, stdout: bytes, code: int = 0) -> None:
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(b"")
        self.code = code
        self.exited = False
        self.killed = False

    def wait(self, timeout: float | None = None) -> int:
        self.exited = True
        return self.code

    def kill(self) -> None:
        self.killed = True
        self.code = -9

    def poll(self) -> int | None:
        return self.code if self.exited else None


def _install_export_fake(
    monkeypatch,
    *,
    pcapng: bytes | None = None,
    verify: bytes | None = None,
    write_code: int = 0,
    verify_code: int = 0,
):
    written = pcapng if pcapng is not None else _pcapng(1)
    counted = verify if verify is not None else b"1\n"
    calls = []
    procs = []

    def _spawn(argv, env, *, pass_fds=()):
        calls.append((list(argv), env, pass_fds))
        proc = _FakeProcess(written, write_code) if "-w" in argv else _FakeProcess(counted, verify_code)
        procs.append(proc)
        return proc

    monkeypatch.setattr("app.services.lineage._spawn_parser", _spawn)
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: sys.executable)
    monkeypatch.setattr("app.services.lineage._enabled_export_heuristics", lambda *_args: ("sample",))
    return calls, procs


def _use_capture_roots(monkeypatch, tmp_path: Path) -> dict[str, Path]:
    root = tmp_path / "data"
    uploads = root / "api_uploads"
    inbox = root / "inbox"
    uploads.mkdir(parents=True)
    inbox.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(root))
    monkeypatch.setenv("PCAP_HUNTER_API_UPLOADS_DIR", str(uploads))
    monkeypatch.setenv("PCAP_HUNTER_AGENT_INPUT", str(inbox))
    return {"root": root, "uploads": uploads, "inbox": inbox}


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def test_export_rejects_injection_and_non_capture_paths_before_tshark(tmp_path, monkeypatch):
    calls, _procs = _install_export_fake(monkeypatch)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    _analysis(repo, Path("/etc/passwd"))
    analysis = repo.get_analysis("analysis1")
    with pytest.raises(LineageError) as rejected:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert rejected.value.status_code == 422
    assert calls == []

    roots = _use_capture_roots(monkeypatch, tmp_path)
    real = tmp_path / "notes.txt"
    real.write_text("nope", encoding="utf-8")
    link = roots["uploads"] / "escape.pcap"
    link.symlink_to(real)
    analysis.pcap_path = str(link)
    with pytest.raises(LineageError):
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert calls == []

    analysis.pcap_path = str(tmp_path / "demo.pcap")
    with pytest.raises(LineageError):
        export_supporting_zip(analysis, LineageQuery(src="1.2.3.4 && frame"))
    assert calls == []


def test_export_containment_rejects_an_outside_capture_with_a_valid_suffix(tmp_path, monkeypatch):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    payload = b"pcap-bytes"
    digest = _sha256(payload)
    inside = roots["uploads"] / "demo.pcap"
    inside.write_bytes(payload)
    inbox = roots["inbox"] / "capture.pcap"
    inbox.write_bytes(payload)
    outside = tmp_path / "outside.pcap"
    outside.write_bytes(payload)
    linked = roots["uploads"] / "linked.pcap"
    linked.symlink_to(outside)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, inside, pcap_hash=digest)
    calls, _procs = _install_export_fake(monkeypatch)

    def export_manifest(path: Path) -> dict:
        calls.clear()
        analysis.pcap_path = str(path)
        zip_path = export_supporting_zip(analysis, LineageQuery(frames=[1]))
        try:
            with zipfile.ZipFile(zip_path) as bundle:
                return json.loads(bundle.read("manifest.json"))
        finally:
            shutil.rmtree(zip_path.parent, ignore_errors=True)

    absolute = export_manifest(inside)
    assert absolute["capture_sha256"] == digest
    source = calls[0][0][calls[0][0].index("-r") + 1]
    assert source.startswith("/dev/fd/")
    assert calls[0][2] == (int(source.removeprefix("/dev/fd/")),)

    assert export_manifest(inbox)["capture_sha256"] == digest

    alias = tmp_path / "platform-alias"
    alias.symlink_to(roots["uploads"], target_is_directory=True)
    assert export_manifest(alias / "demo.pcap")["capture_sha256"] == digest
    private = str(inside)
    if private.startswith("/private/var/"):
        assert export_manifest(Path("/var" + private.removeprefix("/private/var")))["capture_sha256"] == digest

    monkeypatch.chdir(roots["uploads"])
    analysis.pcap_path = "demo.pcap"
    calls.clear()
    relative = export_supporting_zip(analysis, LineageQuery(frames=[1]))
    shutil.rmtree(relative.parent, ignore_errors=True)
    assert calls[0][0][calls[0][0].index("-r") + 1].startswith("/dev/fd/")

    calls.clear()
    analysis.pcap_path = str(outside)
    with pytest.raises(LineageError) as rejected:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert rejected.value.status_code == 422
    assert calls == []

    calls.clear()
    analysis.pcap_path = str(linked)
    with pytest.raises(LineageError):
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert calls == []


def test_export_runs_tshark_through_the_parser_launcher(tmp_path, monkeypatch):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    payload = b"pcap-bytes"
    pcap = roots["uploads"] / "demo.pcap"
    pcap.write_bytes(payload)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash=_sha256(payload))
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "supersecret")
    calls, _procs = _install_export_fake(monkeypatch, pcapng=_pcapng(2), verify=b"1\n2\n")

    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[4, 5]))
    try:
        argv, env, pass_fds = calls[0]
        assert any(str(part).endswith("rlimit_exec.py") for part in argv)
        for invocation, _, _ in calls:
            assert "--disable-all-protocols" in invocation
            assert invocation[invocation.index("--enable-protocol") + 1] == "frame"
        assert "-n" in argv
        assert argv[argv.index("-Y") + 1] == "frame.number in {4, 5}"
        assert argv[argv.index("-w") + 1] == "-"
        assert "-c" not in argv
        assert pass_fds
        assert "PCAP_HUNTER_API_KEY" not in env
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            assert "supporting.pcapng" in bundle.namelist()
        assert manifest["filter"] == "frame.number in {4, 5}"
        assert manifest["capture_sha256"] == _sha256(payload)
        assert manifest["packet_count"] == 2
        assert manifest["byte_count"] == len(_pcapng(2))
        assert manifest["truncated"] is False
        assert manifest["incomplete_search"] is False
        assert "tshark -r demo.pcap -n -Y" in manifest["tshark"]
    finally:
        shutil.rmtree(zip_path.parent, ignore_errors=True)


def test_export_hashes_the_open_capture_and_stops_before_the_byte_ceiling(tmp_path, monkeypatch):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    payload = b"pcap-bytes"
    pcap = roots["uploads"] / "demo.pcap"
    pcap.write_bytes(payload)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash="")
    calls, procs = _install_export_fake(monkeypatch, pcapng=b"x" * 40, verify=b"1\n")
    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_BYTES", 8)

    with pytest.raises(LineageError) as rejected:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert rejected.value.status_code == 413
    assert procs[0].killed is True

    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_BYTES", 32 * 1024 * 1024)
    calls.clear()
    _install_export_fake(monkeypatch, pcapng=_pcapng(1), verify=b"1\n")
    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[1]))
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
        assert manifest["capture_sha256"] == _sha256(payload)
        assert manifest["truncated"] is False
        assert manifest["byte_count"] <= 32 * 1024 * 1024
    finally:
        shutil.rmtree(zip_path.parent, ignore_errors=True)


def test_bounded_writer_never_exceeds_the_byte_ceiling():
    ceiling = 8
    dest = io.BytesIO()
    with pytest.raises(LineageError) as rejected:
        _copy_bounded_pcapng(io.BytesIO(_pcapng(1)), dest, ceiling, 10)
    assert rejected.value.status_code == 413
    assert dest.tell() == 0

    limit = len(_pcapng(1))

    class _Spy(io.BytesIO):
        def write(self, data):
            if self.tell() + len(data) > limit:
                raise AssertionError("writer passed the byte ceiling")
            return super().write(data)

    kept = _Spy()
    stats = _copy_bounded_pcapng(io.BytesIO(_pcapng(3)), kept, limit, 10)
    assert kept.tell() == limit
    assert stats.byte_count == limit
    assert stats.packet_blocks == 1
    assert stats.truncated is True


def test_export_rejects_a_stored_hash_mismatch_before_reading_frames(tmp_path, monkeypatch):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    payload = b"original-capture-bytes"
    pcap = roots["uploads"] / "demo.pcap"
    pcap.write_bytes(payload)
    calls, _procs = _install_export_fake(monkeypatch)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash="ab" * 32)
    with pytest.raises(LineageError) as mismatch:
        export_supporting_zip(analysis, LineageQuery(frames=[4]))
    assert mismatch.value.status_code == 422
    assert mismatch.value.detail == "capture_hash_mismatch"
    assert calls == []


def test_export_of_an_accepted_local_capture_uses_its_own_output_limits(tmp_path, monkeypatch):
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")
    from app.web.app import _allowed_capture_path

    pcap = _use_capture_roots(monkeypatch, tmp_path)["root"] / "local.pcap"
    _write_indexed_pcap(pcap, 3)
    monkeypatch.setenv("PCAP_HUNTER_API_MAX_PCAP_BYTES", "64")
    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_PACKETS", 1)
    assert pcap.stat().st_size > 64
    accepted = _allowed_capture_path(str(pcap))
    digest = _sha256(accepted.read_bytes())
    analysis = Analysis(pcap_path=str(accepted), pcap_hash=digest)

    zip_path = export_supporting_zip(analysis, LineageQuery(src=CLIENT, dst=SERVER))
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            assert manifest["byte_count"] == bundle.getinfo("supporting.pcapng").file_size
        assert manifest["capture_sha256"] == digest
        assert manifest["packet_count"] == 1
        assert manifest["truncated"] is True
    finally:
        shutil.rmtree(zip_path.parent)


def test_export_rejects_an_unreadable_dissector_registry(monkeypatch):
    from app.services.lineage import _enabled_export_heuristics

    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 0, stdout=b"unknown format")
    )
    with pytest.raises(LineageError) as failed:
        _enabled_export_heuristics(sys.executable, "frame", 0)
    assert failed.value.status_code == 503 and failed.value.detail == "supporting_export_failed"


@pytest.mark.skipif(not shutil.which("tshark"), reason="requires TShark")
@pytest.mark.parametrize("display", ["frame.number in {1}", "frame.time_epoch >= 1"])
def test_export_dissector_profile_disables_all_heuristics(display):
    from app.services.lineage import _export_protocol_args

    registry = subprocess.run(
        ["tshark", "-G", "heuristic-decodes", *_export_protocol_args(shutil.which("tshark"), display)],
        check=True,
        capture_output=True,
        text=True,
    )
    enabled = [line.split("\t")[2] for line in registry.stdout.splitlines()]
    assert enabled and set(enabled) == {"F"}


@pytest.mark.skipif(not shutil.which("tshark"), reason="requires TShark")
def test_address_and_port_exports_keep_full_dissection_for_every_encapsulation(tmp_path, monkeypatch):
    """Address and port exports keep full dissection, so every link and tunnel encapsulation still matches.

    An allow-list of link and tunnel dissectors cannot be complete: QinQ, PBB, Cisco HDLC, radiotap, L2TP,
    GTP-U and Teredo all selected zero frames under one. Only frame-number and time filters are restricted.
    """
    from scapy.all import DNS, DNSQR, GRE, IP, UDP, Dot1AD, Dot1Q, Ether, wrpcap

    from app.services.lineage import _export_protocol_args

    pcap = _use_capture_roots(monkeypatch, tmp_path)["root"] / "encapsulated.pcap"
    inner = IP(src=CLIENT, dst=SERVER) / UDP(sport=50500, dport=53) / DNS(qd=DNSQR(qname="example.test"))
    packets = [
        Ether() / Dot1Q(vlan=7) / inner,
        Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / GRE() / inner,
        Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(dport=9),
        Ether() / Dot1AD(vlan=100) / Dot1Q(vlan=7) / inner,
    ]
    wrpcap(str(pcap), packets)
    analysis = Analysis(pcap_path=str(pcap), pcap_hash=_sha256(pcap.read_bytes()))
    query = LineageQuery(src=CLIENT, dst=SERVER, proto="udp", dport=53)
    display = build_lineage_filters(analysis, query).filter
    args = [
        "tshark",
        "-n",
        "-r",
        str(pcap),
        "-Y",
        display,
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "frame.protocols",
    ]

    def decoded(profile):
        data = subprocess.run([*args, *profile], check=True, capture_output=True, text=True).stdout
        return [line.split("\t") for line in data.splitlines()]

    original = decoded([])
    assert _export_protocol_args(shutil.which("tshark"), display) == []
    profiled = decoded(_export_protocol_args(shutil.which("tshark"), display))
    assert [frame for frame, stack in profiled] == [frame for frame, stack in original] == ["1", "2", "4"]
    zip_path = export_supporting_zip(analysis, query)
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            assert json.loads(bundle.read("manifest.json"))["packet_count"] == 3
    finally:
        shutil.rmtree(zip_path.parent)


def test_export_checks_parser_exit_codes_and_does_not_trust_a_partial_file(tmp_path, monkeypatch):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    payload = b"pcap-bytes"
    pcap = roots["uploads"] / "demo.pcap"
    pcap.write_bytes(payload)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash=_sha256(payload))
    _install_export_fake(monkeypatch, pcapng=_pcapng(1), write_code=1)
    with pytest.raises(LineageError) as failed:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert failed.value.detail == "supporting_export_failed"

    _install_export_fake(monkeypatch, pcapng=_pcapng(1), verify_code=1)
    with pytest.raises(LineageError) as recounted:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert recounted.value.detail == "supporting_export_failed"

    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_PACKETS", 1)
    _calls, procs = _install_export_fake(monkeypatch, pcapng=_pcapng(2), verify=b"1\n")
    zip_path = export_supporting_zip(analysis, LineageQuery(src=CLIENT, dst=SERVER, proto="tcp", dport=80))
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            assert len(bundle.read("supporting.pcapng")) == len(_pcapng(1))
    finally:
        shutil.rmtree(zip_path.parent, ignore_errors=True)
    assert procs[0].killed is True
    assert manifest["truncated"] is True
    assert manifest["incomplete_search"] is True
    assert manifest["packet_count"] == 1


def test_export_timeout_applies_while_waiting_for_the_first_packet(tmp_path, monkeypatch):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    pcap = roots["uploads"] / "demo.pcap"
    pcap.write_bytes(b"pcap-bytes")
    analysis = Analysis(pcap_path=str(pcap))
    processes = []

    def idle_parser(*_args, **_kwargs):
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(5)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        processes.append(proc)
        return proc

    monkeypatch.setattr("app.services.lineage._spawn_parser", idle_parser)
    monkeypatch.setattr("app.services.lineage.find_bin", lambda *_args, **_kwargs: sys.executable)
    monkeypatch.setattr("app.services.lineage._enabled_export_heuristics", lambda *_args: ("sample",))
    monkeypatch.setattr("app.services.lineage._EXPORT_PARSER_TIMEOUT", 0.1)
    with pytest.raises(LineageError, match="supporting_export_failed"):
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert len(processes) == 1
    assert processes[0].returncode == -9


def _write_indexed_pcap(path: Path, count: int) -> None:
    from scapy.all import IP, UDP, Ether, wrpcap

    packets = [
        Ether() / IP(src="10.0.0.5", dst="203.0.113.9") / UDP(sport=50000, dport=80) / struct.pack("!H", number)
        for number in range(1, count + 1)
    ]
    wrpcap(str(path), packets)


def test_export_keeps_the_verified_snapshot_when_the_source_changes(tmp_path, monkeypatch):
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")
    from app.services import lineage

    pcap = _use_capture_roots(monkeypatch, tmp_path)["uploads"] / "source.pcap"
    _write_indexed_pcap(pcap, 1)
    original = pcap.read_bytes()
    analysis = Analysis(pcap_path=str(pcap), pcap_hash=_sha256(original))
    export_capture = lineage._write_supporting_capture

    def edit_source_then_export(*args, **kwargs):
        assert os.fstat(args[0]).st_ino != pcap.stat().st_ino
        pcap.write_bytes(original[:-1] + b"\x02")
        return export_capture(*args, **kwargs)

    monkeypatch.setattr(lineage, "_write_supporting_capture", edit_source_then_export)
    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[1]))
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            extracted = Path(bundle.extract("supporting.pcapng", path=zip_path.parent))
        packet = subprocess.run(
            ["tshark", "-n", "-r", str(extracted), "-T", "fields", "-e", "udp.payload"],
            capture_output=True,
            check=True,
            text=True,
        )
        assert manifest["capture_sha256"] == _sha256(original)
        assert manifest["packet_count"] == 1
        assert packet.stdout.strip() == "0001"
    finally:
        shutil.rmtree(zip_path.parent)


def test_time_filter_keeps_a_nanosecond_packet_at_a_float_boundary(tmp_path, monkeypatch):
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")
    from scapy.all import IP, UDP, Ether, wrpcap

    pcap = _use_capture_roots(monkeypatch, tmp_path)["uploads"] / "nano.pcap"
    stamp = Decimal("1700000000.000001050")
    packet = Ether() / IP(src=CLIENT, dst=SERVER) / UDP(sport=50000, dport=443) / b"fixture"
    packet.time = stamp
    wrpcap(str(pcap), [packet], nano=True)
    analysis = Analysis(pcap_path=str(pcap), pcap_hash=_sha256(pcap.read_bytes()))
    zip_path = export_supporting_zip(analysis, LineageQuery(t0=float(stamp), t1=float(stamp)))
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
        assert manifest["packet_count"] == 1
        assert manifest["incomplete_search"] is False
    finally:
        shutil.rmtree(zip_path.parent)


def test_export_output_cap_keeps_a_match_past_the_old_input_cap(tmp_path, monkeypatch):
    tshark = shutil.which("tshark")
    if tshark is None:
        pytest.skip("tshark is required")
    roots = _use_capture_roots(monkeypatch, tmp_path)
    pcap = roots["uploads"] / "many.pcap"
    _write_indexed_pcap(pcap, 25)
    digest = _sha256(pcap.read_bytes())
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash=digest)
    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_PACKETS", 10)
    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[20]))
    extracted = zip_path.parent / "supporting.pcapng"
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            extracted.write_bytes(bundle.read("supporting.pcapng"))
    finally:
        pass
    try:
        assert manifest["truncated"] is False
        assert manifest["incomplete_search"] is False
        assert manifest["packet_count"] == 1
        shown = subprocess.run(
            [tshark, "-n", "-r", str(extracted), "-T", "fields", "-e", "udp.payload"],
            capture_output=True,
            check=False,
        )
        assert shown.returncode == 0, shown.stderr
        assert shown.stdout.strip().lower() == b"0014"
    finally:
        shutil.rmtree(zip_path.parent, ignore_errors=True)


def test_export_scan_limit_reports_an_incomplete_search(tmp_path, monkeypatch):
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")
    roots = _use_capture_roots(monkeypatch, tmp_path)
    pcap = roots["uploads"] / "many.pcap"
    _write_indexed_pcap(pcap, 25)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash=_sha256(pcap.read_bytes()))
    monkeypatch.setattr("app.services.lineage.MAX_EXPORT_SCAN_PACKETS", 10)
    zip_path = export_supporting_zip(analysis, LineageQuery(frames=[20]))
    try:
        with zipfile.ZipFile(zip_path) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
    finally:
        shutil.rmtree(zip_path.parent, ignore_errors=True)
    assert manifest["packet_count"] == 0
    assert manifest["truncated"] is False
    assert manifest["incomplete_search"] is True


def test_export_failed_real_parser_is_not_a_successful_zip(tmp_path, monkeypatch):
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")
    roots = _use_capture_roots(monkeypatch, tmp_path)
    payload = b"this is not a capture"
    pcap = roots["uploads"] / "broken.pcap"
    pcap.write_bytes(payload)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    analysis = _analysis(repo, pcap, pcap_hash=_sha256(payload))
    with pytest.raises(LineageError) as failed:
        export_supporting_zip(analysis, LineageQuery(frames=[1]))
    assert failed.value.status_code == 422
    assert failed.value.detail == "supporting_export_failed"


def test_display_filter_grammar_matches_tshark_and_bounds_the_serialized_text(tmp_path, monkeypatch):
    tshark = shutil.which("tshark")
    if tshark is None:
        pytest.skip("tshark is required")
    pcap = tmp_path / "one.pcap"
    _write_indexed_pcap(pcap, 1)
    analysis = Analysis(pcap_path="one.pcap", pcap_hash="ab" * 32)
    built = build_lineage_filters(
        analysis,
        LineageQuery(src="10.0.0.5", dst="203.0.113.9", proto="udp", sport=50000, dport=80, t0=1, t1=2),
    )
    accepted = subprocess.run([tshark, "-n", "-r", str(pcap), "-Y", built.filter, "-c", "1"], capture_output=True)
    assert accepted.returncode == 0, accepted.stderr
    largest = build_lineage_filters(analysis, LineageQuery(frames=[2**32 - 1]))
    bounded = subprocess.run([tshark, "-n", "-r", str(pcap), "-Y", largest.filter, "-c", "1"], capture_output=True)
    assert bounded.returncode == 0, bounded.stderr
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        LineageQuery(frames=[2**32])
    with pytest.raises(LineageError):
        build_lineage_filters(analysis, LineageQuery(dst="fe80::1%en0"))
    rejected = subprocess.run(
        [tshark, "-n", "-r", str(pcap), "-Y", "ipv6.dst == fe80::1%en0", "-c", "1"],
        capture_output=True,
    )
    assert rejected.returncode != 0
    monkeypatch.setattr("app.services.lineage.MAX_FILTER_CHARS", 16)
    with pytest.raises(LineageError) as oversized:
        build_lineage_filters(analysis, LineageQuery(frames=[2**32 - 1]))
    assert oversized.value.detail == "filter_too_large"


def _save(repo: CaseRepository, pcap: Path) -> None:
    _analysis(repo, pcap)


@pytest.fixture
def web_client(monkeypatch, tmp_path):
    roots = _use_capture_roots(monkeypatch, tmp_path)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    payload = b"pcap-bytes"
    pcap = roots["uploads"] / "demo.pcap"
    pcap.write_bytes(payload)
    _analysis(repo, pcap, pcap_hash=_sha256(payload))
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


@pytest.mark.parametrize("surface", ["ui", "v1"])
def test_container_export_obeys_configured_depth_before_any_serving_parser(surface, request, monkeypatch):
    client, repo, pcap = request.getfixturevalue("web_client" if surface == "ui" else "api_client")
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(pcap.parent))
    analysis = repo.get_analysis("analysis1")
    analysis.pcap_hash = _sha256(pcap.read_bytes())
    repo.save_analysis(analysis)
    calls, _ = _install_export_fake(monkeypatch)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setenv("PCAP_HUNTER_API_QUEUE_DEPTH", "0")
    from app.api.deps import get_settings

    get_settings.cache_clear()
    response = client.post(
        f"/api/{surface}/analyses/analysis1/supporting.zip",
        json={"frames": [1]},
        headers={"Authorization": "Bearer MAIN"} if surface == "v1" else {},
    )
    get_settings.cache_clear()
    assert calls == []
    assert response.status_code == 503


def _parse_in_process(monkeypatch) -> None:
    """Select host parsing on a host without a Docker socket.

    Linux CI runners ship /var/run/docker.sock, and in-process parsing refuses to run
    beside one (see the test below), so pin the socket check like the jobs tests do.
    """
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: False)


@pytest.mark.parametrize("surface", ["ui", "v1"])
def test_in_process_export_refuses_a_docker_socket_on_linux(surface, request, monkeypatch):
    client, _repo, _pcap = request.getfixturevalue("web_client" if surface == "ui" else "api_client")
    calls, _ = _install_export_fake(monkeypatch)
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    monkeypatch.setattr("app.security.capture_guard.sys.platform", "linux")
    monkeypatch.setattr("app.security.capture_guard.docker_socket_present", lambda: True)
    response = client.post(
        f"/api/{surface}/analyses/analysis1/supporting.zip",
        json={"frames": [1]},
        headers={"Authorization": "Bearer MAIN"} if surface == "v1" else {},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "capture_execution_unavailable"
    assert calls == []


def test_workbench_export_returns_the_zip_and_refuses_a_stored_non_capture(web_client, monkeypatch):
    _parse_in_process(monkeypatch)
    client, repo, _pcap = web_client
    calls, _procs = _install_export_fake(monkeypatch)
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "supersecret")
    response = client.post("/api/ui/analyses/analysis1/supporting.zip", json={"frames": [4, 5]})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/zip")
    argv, env, _pass_fds = calls[0]
    assert any(str(part).endswith("rlimit_exec.py") for part in argv)
    assert argv[argv.index("-Y") + 1] == "frame.number in {4, 5}"
    assert "PCAP_HUNTER_API_KEY" not in env
    with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
    assert manifest["filter"] == "frame.number in {4, 5}"

    analysis = repo.get_analysis("analysis1")
    analysis.pcap_path = "/etc/passwd"
    repo.save_analysis(analysis)
    calls.clear()
    refused = client.post("/api/ui/analyses/analysis1/supporting.zip", json={"frames": [1]})
    assert refused.status_code == 422
    assert calls == []


def test_integrations_api_requires_full_scope_and_rejects_filter_injection(api_client, monkeypatch):
    _parse_in_process(monkeypatch)
    client, repo, _pcap = api_client
    calls, _procs = _install_export_fake(monkeypatch)
    route = "/api/v1/analyses/analysis1/lineage-filters"
    assert client.post(route, json={"frames": [1]}).status_code == 401
    headers = {"Authorization": "Bearer MAIN"}
    assert client.post(route, json={"src": "1.2.3.4 && frame"}, headers=headers).status_code == 422
    assert client.post(route, json={"frames": [1], "filter": "tcp"}, headers=headers).status_code == 422
    ok = client.post(route, json={"frames": [4, 5], "uid": "Cabc123", "log": "ssl.log"}, headers=headers)
    assert ok.status_code == 200
    body = ok.json()
    assert body["filter"] == "frame.number in {4, 5}"
    assert "ssl.log" in body["jq"]

    analysis = repo.get_analysis("analysis1")
    analysis.pcap_path = "/etc/passwd"
    repo.save_analysis(analysis)
    refused = client.post("/api/v1/analyses/analysis1/supporting.zip", json={"frames": [1]}, headers=headers)
    assert refused.status_code == 422
    assert calls == []


def test_review_saved_inverted_extent_can_use_explicit_frames():
    analysis = Analysis(pcap_path="sample.pcap", pcap_hash="ab" * 32)
    result = build_lineage_filters(analysis, LineageQuery(frames=[9, 7], t0=101, t1=99))
    assert result.filter == "frame.number in {7, 9}"


@pytest.mark.parametrize(("change", "expected"), [("revoke", 401), ("downgrade", 403)])
def test_api_rechecks_full_key_after_export_before_sending_bytes(api_client, monkeypatch, change, expected):
    from app.api.auth import Scope
    from app.api.deps import get_key_repo
    from app.api.key_models import APIKey, generate_api_key
    from app.database import export_store
    from app.services.jobs import claim_job

    client, repo, pcap = api_client
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(pcap.parent))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    get_key_repo.cache_clear()
    keys = get_key_repo()
    raw_key, digest, prefix = generate_api_key()
    key_id = keys.create_key(APIKey(key_hash=digest, key_prefix=prefix, name="scope check", scope=Scope.FULL))
    admit = export_store.admit

    def finish_then_change(*args):
        ticket = admit(*args)
        lease = claim_job(repo, ticket.job_id, expected_owner=None)
        assert lease is not None
        leased = CaseRepository(str(repo._db_path), job_lease=lease)
        assert export_store.publish_export(leased, ticket.job_id, b"private-test-archive", 100)
        if change == "revoke":
            keys.revoke_key(key_id)
        else:
            keys.update_key(key_id, scope=Scope.FEED)
        return ticket

    monkeypatch.setattr(export_store, "admit", finish_then_change)
    try:
        res = client.post(
            "/api/v1/analyses/analysis1/supporting.zip",
            json={"frames": [1]},
            headers={"Authorization": "Bearer " + raw_key},
        )
        assert res.status_code == expected and b"private-test-archive" not in res.content
        assert repo.list_jobs(case_id="case1") == []
    finally:
        get_key_repo.cache_clear()


def test_export_reports_storage_exhaustion_during_filtering(web_client, monkeypatch):
    import errno

    client, _, _ = web_client
    _parse_in_process(monkeypatch)

    def storage_full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "no space")

    monkeypatch.setattr("app.services.lineage._write_supporting_capture", storage_full)
    response = client.post("/api/ui/analyses/analysis1/supporting.zip", json={"frames": [1]})
    assert response.status_code == 507
    assert response.json()["detail"] == "supporting_capture_storage_unavailable"


@pytest.mark.parametrize("surface", ["jobs", "bootstrap", "status", "result"])
def test_export_hidden_from_job_surfaces(surface, request, monkeypatch, tmp_path):
    from app.database.models import Job, JobKind

    ui = surface in {"jobs", "bootstrap"}
    client, repo, pcap = request.getfixturevalue("web_client" if ui else "api_client")
    visible = repo.create_job(Job(case_id="case1", pcap_path=str(pcap)))
    hidden = repo.create_job(Job(case_id="case1", pcap_path=str(pcap), kind=JobKind.SUPPORTING_EXPORT))
    if ui:
        from app.utils import config_manager

        monkeypatch.setattr(config_manager, "_config_manager", config_manager.ConfigManager(tmp_path / "settings.json"))
        monkeypatch.setattr("app.web.app.get_repo", lambda: repo)
        response = client.get(f"/api/ui/{surface}")
        assert response.status_code == 200
        assert [job["id"] for job in response.json()["jobs"]] == [visible]
    else:
        route = "/api/v1/jobs/" + hidden + ("/result" if surface == "result" else "")
        response = client.get(route, headers={"Authorization": "Bearer MAIN"})
        assert response.status_code == 404 and response.json()["detail"] == "job_not_found"
        assert client.get("/api/v1/jobs/" + visible, headers={"Authorization": "Bearer MAIN"}).status_code == 200
    assert repo.get_job(hidden) is not None


@pytest.mark.parametrize("surface", ["ui", "v1"])
@pytest.mark.parametrize("failure", ["wait", "mode"])
def test_export_configuration_and_queue_wait_return_service_errors(surface, failure, request, monkeypatch):
    from app.services import export_download

    client, repo, pcap = request.getfixturevalue("web_client" if surface == "ui" else "api_client")
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(pcap.parent))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "unsupported" if failure == "mode" else "container")
    monkeypatch.setattr(export_download, "QUEUE_WAIT_SECONDS", 0.0)
    monkeypatch.setattr(export_download, "REQUEST_SECONDS", 1)
    resp = client.post(
        f"/api/{surface}/analyses/analysis1/supporting.zip",
        json={"frames": [1]},
        headers={"Authorization": "Bearer MAIN"},
    )
    assert resp.status_code == 503
    assert resp.json()["detail"] == ("supporting_export_busy" if failure == "wait" else "capture_execution_unavailable")
    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("SELECT COUNT(*) FROM supporting_exports").fetchone()[0] == 0


@pytest.mark.parametrize("surface", ["ui", "v1"])
@pytest.mark.parametrize("handoff", ["ok", "moved", "foreign_ticket"])
def test_container_export_http_handoff(surface, handoff, request, monkeypatch, tmp_path):
    from dataclasses import replace

    from app.database import export_store
    from app.services import capture_job, export_download
    from app.services.job_worker import _worker_run
    from app.services.jobs import claim_job
    from tests.test_export_isolation import Engine

    if surface == "ui":
        monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", "fixture-launch")
    client, repo, capture = request.getfixturevalue("web_client" if surface == "ui" else "api_client")
    if surface == "ui":
        assert client.get("/", params={"token": "fixture-launch"}, follow_redirects=False).status_code == 303
    capture.write_bytes(_pcapng(1))
    analysis = repo.get_analysis("analysis1")
    analysis.pcap_hash = _sha256(capture.read_bytes())
    repo.save_analysis(analysis)
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(capture.parent))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", "test-image")
    staging = tmp_path / "staging"
    staging.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_JOB_STAGING", str(staging))
    engine = Engine("success", lambda: None)
    monkeypatch.setattr(capture_job, "_docker", lambda: engine)
    _install_export_fake(monkeypatch)
    submit = export_store.admit
    foreign_ticket = None

    def run_then_handoff(*args):
        nonlocal foreign_ticket
        ticket = submit(*args)
        job = repo.get_job(ticket.job_id)
        lease = claim_job(repo, job.id, expected_owner=None)
        _worker_run(job.id, str(repo._db_path), job.pcap_path, json.loads(job.options_json), lease=lease)
        assert repo.get_job(job.id).status.value == "done"
        if handoff == "moved":
            repo.create_case(Case(id="other", title="Other case"))
            repo.save_analysis(replace(analysis, case_id="other"))
        if handoff == "foreign_ticket":
            _, own_job, bound_analysis, _, depth, expires = args
            foreign_ticket = submit(repo, replace(own_job, id=""), bound_analysis, "other-key", depth, expires)
            foreign_lease = claim_job(repo, foreign_ticket.job_id, expected_owner=None)
            leased = CaseRepository(str(repo._db_path), job_lease=foreign_lease)
            assert export_store.publish_export(leased, foreign_ticket.job_id, b"another private archive", 100)
        return ticket

    receive = export_download._receive

    def collect(repo, ticket, analysis, principal):
        return receive(repo, foreign_ticket or ticket, analysis, principal)

    monkeypatch.setattr(export_download, "_receive", collect)
    monkeypatch.setattr(export_store, "admit", run_then_handoff)
    response = client.post(
        f"/api/{surface}/analyses/analysis1/supporting.zip",
        json={"frames": [1]},
        headers={"Authorization": "Bearer MAIN"},
    )
    assert len(engine.specs) == len(engine.removed) == 1
    if handoff == "ok":
        assert response.status_code == 200
        assert response.headers["content-disposition"] == 'attachment; filename="supporting.zip"'
        assert response.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
            assert sorted(bundle.namelist()) == ["manifest.json", "supporting.pcapng"]
            assert bundle.read("supporting.pcapng") == _pcapng(1)
            assert json.loads(bundle.read("manifest.json"))["capture_sha256"] == analysis.pcap_hash
    else:
        assert response.status_code == 403 and response.json()["detail"] == "supporting_export_scope_changed"
        assert "content-disposition" not in response.headers
    if foreign_ticket:
        assert export_store.redeem(repo, foreign_ticket, analysis, "other-key", 100) == b"another private archive"


def test_ui_export_revalidates_launch_session_before_delivery(request, monkeypatch):
    from app.database import export_store
    from app.services.jobs import claim_job
    from app.web.security import LocalWorkbenchMiddleware

    monkeypatch.setenv("PCAP_HUNTER_UI_TOKEN", "fixture-launch")
    client, repo, _ = request.getfixturevalue("web_client")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    assert client.get("/", params={"token": "fixture-launch"}, follow_redirects=False).status_code == 303
    middleware = client.app.middleware_stack
    while not isinstance(middleware, LocalWorkbenchMiddleware):
        middleware = middleware.app
    submit = export_store.admit

    def finish_then_rotate(*args):
        ticket = submit(*args)
        lease = claim_job(repo, ticket.job_id, expected_owner=None)
        leased = CaseRepository(str(repo._db_path), job_lease=lease)
        assert export_store.publish_export(leased, ticket.job_id, b"private-data", 100)
        middleware._session_token = "rotated-session"
        return ticket

    monkeypatch.setattr(export_store, "admit", finish_then_rotate)
    response = client.post("/api/ui/analyses/analysis1/supporting.zip", json={"frames": [1]})
    assert response.status_code == 401 and response.json()["detail"] == "ui_auth_required"
    assert b"private-data" not in response.content
