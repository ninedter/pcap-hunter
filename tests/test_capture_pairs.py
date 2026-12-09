"""Cross-capture evidence belongs to a unique packet in each original file."""

import hashlib
import struct

import pytest
from fastapi import HTTPException

from app.analysis.capture_pairs import compare_capture_processes
from app.database.models import Analysis
from app.services.lineage import LineageError
from app.web.process_pair_routes import UiCapturePairs, process_connections


def capture(tmp_path, name, endian, packets, owners, second=1.0):
    def block(kind, body):
        length = len(body) + 12
        return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)

    data = block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack(endian + "HHI", 101, 0, 65535))
    for pkt in packets:
        data += block(6, struct.pack(endian + "IIIII", 0, 0, 1000000, len(pkt), len(pkt)) + pkt + bytes(-len(pkt) % 4))
    path = tmp_path / (name + ".pcapng")
    path.write_bytes(data)
    count = len(packets)
    flows = [
        dict(
            src="192.0.2.1",
            dst="192.0.2.2",
            sport="1234",
            dport="4321",
            transport="tcp",
            frames=list(range(1, count + 1)),
            pkt_times=[second] * count,
            pkt_lens=list(map(len, packets)),
            count=count,
            processes=owners,
        )
    ]
    return Analysis(
        id=name,
        case_id="case",
        pcap_path=str(path),
        pcap_hash=hashlib.sha256(data).hexdigest(),
        features={"flows": flows, "parse_stats": {"scan_complete": True}},
    )


def owner(pid, frames, single=True):
    return dict(
        pid=pid,
        name="worker",
        role="native",
        start_time=None,
        section=1,
        interface=0,
        frames=frames,
        single_frames=frames if single else [],
    )


def test_unique_cross_host_frame_evidence(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    a = capture(tmp_path, "left", "<", [b"repeat", b"repeat", b"shared", b"other"], [owner(8, [1, 2, 3, 4])])
    b = capture(tmp_path, "right", ">", [b"other", b"shared", b"repeat"], [owner(9, [2]), owner(10, [1], False)])
    r = UiCapturePairs.model_validate(compare_capture_processes(a, b))
    assert (r.total, r.matched, r.paired_total) == (1, 2, 1)
    row = r.rows[0]
    ex = row.examples[0]
    assert (row.paired, ex.left_frame, ex.right_frame, ex.left.pid, ex.right.pid) == (1, 3, 2, 8, 9)
    b.features["flows"][0]["pkt_times"] = [5.0] * 3
    assert compare_capture_processes(a, b)["matched"] == 0
    with pytest.raises(LineageError, match="different captures"):
        compare_capture_processes(a, a)
    b.pcap_hash = "0" * 64
    with pytest.raises(LineageError, match="does not match"):
        compare_capture_processes(a, b)


def test_do_not_join_owners_across_different_packets(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    a = capture(tmp_path, "one", "<", [b"first", b"second"], [owner(1, [1])])
    b = capture(tmp_path, "two", ">", [b"first", b"second"], [owner(2, [2])])
    row = compare_capture_processes(a, b)["rows"][0]
    assert row["paired"] == 0 and row["examples_total"] == 2
    assert all(not (e["left"] and e["right"]) for e in row["examples"])
    b.features["flows"][0]["processes"] = [owner(2, [1], False)]
    ex = compare_capture_processes(a, b)["rows"][0]["examples"][0]
    assert ex["right"] is None and ex["right_uncertain"]


def test_case_scope_checked_before_opening_capture(tmp_path):
    a = capture(tmp_path, "one", "<", [b"hello"], [])

    class Repo:
        def get_analysis(self, _):
            return a

    with pytest.raises(HTTPException) as exc:
        process_connections("other", "one", "two", Repo())
    assert exc.value.status_code == 404
