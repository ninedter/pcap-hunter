"""A packet-limited parse is complete only when it is proven that every packet was read.

TShark's ``-c N`` stops after N numbered records and still exits 0, and TShark 4.2 and 4.6 number
every pcapng Custom Block as a record. A parse that used up its ``-c`` count may therefore have
left packets unread, whatever TShark's exit code says. The replays below give the packet pass the
first N lines of a verbatim TShark output: TShark prints one line per record in file order, so
that is what ``tshark -c N`` prints for the same capture.

The packet totals passed in are what ``capinfos -c`` reports. It counts packets only:
``limited-map-client.pcapng`` holds 2 packets and a generic Custom Block that TShark 5.0 numbers.
"""

from __future__ import annotations

import copy
import json

import pytest

from app.analysis.capture_pairs import compare_capture_processes
from tests.test_tshark_custom_block_frames import (
    FIXTURES,
    SAVED,
    _analysis,
    _copy,
    _examples,
    _frames,
    _output,
    _replay,
    _saved,
)


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    return tmp_path


def _limited(version: str, name: str, path, limit: int | None, **kwargs) -> dict:
    lines = _output(version, name).splitlines(keepends=True)
    return _replay("".join(lines[:limit] if limit else lines), path, limit=limit, **kwargs)


def _coverage(features: dict) -> tuple:
    stats = features["parse_stats"]
    info = stats["process_info"]
    return stats["scan_complete"], stats["limit_reached"], info["examined"], info["partial"]


# TShark 4.2.2 numbers both Custom Blocks of map-client.pcapng: records 1 and 2, packets 3 and 4.
@pytest.mark.parametrize(
    "limit,total,coverage,frames",
    [
        # The limit lands on the last Custom Block: no packet was read.
        (2, 2, (False, True, 0, True), []),
        # One record short of the end: 3 numbered records, 1 of 2 packets.
        (3, 2, (False, True, 1, True), [("42000", [3])]),
        # The limit covers every record, but only the packet count proves that nothing was left.
        (4, 2, (True, False, 2, False), [("42000", [3]), ("42001", [4])]),
        (4, None, (False, True, 2, True), [("42000", [3]), ("42001", [4])]),
        # Past the end: TShark reached the end of the file before the limit.
        (5, None, (True, False, 2, False), [("42000", [3]), ("42001", [4])]),
    ],
)
def test_a_tshark_4_2_limit_counts_packets_not_numbered_custom_blocks(data_dir, limit, total, coverage, frames):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    features = _limited("4.2.2", "map-client.encap.fields.txt", path, limit, total=total)
    assert _coverage(features) == coverage
    assert _frames(features) == frames
    # TShark's own frame numbers and the recorded numbering are untouched.
    records = min(limit, 4)
    assert features["parse_stats"]["frame_numbering"] == {"records": records, "non_packet": [[1, 2]]}
    assert features["parse_stats"]["lines_read"] == records


def test_a_limited_tshark_4_2_parse_with_unread_packets_is_partial_when_paired(data_dir):
    left_path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    left = _limited("4.2.2", "map-client.encap.fields.txt", left_path, 3, total=2)
    right_path = _copy(data_dir, FIXTURES / "map-server.pcapng")
    right = _limited("4.2.2", "map-server.encap.fields.txt", right_path, None, total=2)
    result = compare_capture_processes(_analysis("left", left_path, left), _analysis("right", right_path, right))
    assert (result["matched"], result["partial"]) == (1, True)
    assert _examples(result) == [(3, 3)]


def test_a_limited_tshark_4_2_parse_proven_complete_pairs_as_complete(data_dir):
    sides = []
    for name in ("map-client", "map-server"):
        path = _copy(data_dir, FIXTURES / f"{name}.pcapng")
        sides.append(_analysis(name, path, _limited("4.2.2", f"{name}.encap.fields.txt", path, 4, total=2)))
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["partial"]) == (2, 2, False)


def test_an_unlimited_parse_examines_packets_not_numbered_custom_blocks(data_dir):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    features = _limited("4.2.2", "map-client.encap.fields.txt", path, None)
    assert _coverage(features) == (True, False, 2, False)
    assert features["parse_stats"]["lines_read"] == 4


@pytest.mark.parametrize("total", [None, 2])
def test_a_tshark_5_limit_spent_on_a_custom_block_leaves_the_parse_partial(data_dir, total):
    # Verbatim ``tshark -c 2`` output: the generic Custom Block and the first of two packets.
    path = _copy(data_dir, FIXTURES / "numbering" / "limited-map-client.pcapng")
    features = _replay(_output("5.0.0", "limited-map-client.c2.encap.fields.txt"), path, limit=2, total=total)
    assert _coverage(features) == (False, True, 1, True)
    assert features["parse_stats"]["frame_numbering"] == {"records": 2, "non_packet": [[1, 1]]}


# TShark 5.0.0 reads map-client.pcapng's process-information blocks without numbering them.
@pytest.mark.parametrize(
    "limit,total,coverage",
    [
        (1, 2, (False, True, 1, True)),
        (2, None, (False, True, 2, True)),  # TShark exits 0 at its -c count: not proof of the end
        (2, 2, (True, False, 2, False)),
        (3, None, (True, False, 2, False)),
        (None, None, (True, False, 2, False)),
    ],
)
def test_a_capture_without_numbered_blocks_is_complete_only_when_proven(data_dir, limit, total, coverage):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    features = _limited("5.0.0", "map-client.encap.fields.txt", path, limit, total=total)
    assert _coverage(features) == coverage


def test_a_count_that_cannot_tell_packets_from_records_proves_nothing(data_dir):
    # Without frame.encap_type a numbered Custom Block looks like a packet line, so a capinfos
    # total equal to the lines read is no proof: here 2 records hold 1 of 2 packets.
    path = _copy(data_dir, FIXTURES / "numbering" / "limited-map-client.pcapng")
    text = _output("5.0.0", "limited-map-client.c2.fields.txt")
    features = _replay(text, path, encap=False, limit=2, total=2)
    stats = features["parse_stats"]
    assert (stats["scan_complete"], stats["limit_reached"], stats["process_info"]["partial"]) == (False, True, True)


def test_a_limited_pcap_file_is_proven_complete_by_its_packet_count(data_dir):
    # A pcap file holds no Custom Block, so every line is a packet.
    path = data_dir / "two.pcap"
    path.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    text = _output("5.0.0", "map-client.fields.txt")
    features = _replay(text, path, encap=False, limit=2, reader="unannotated_format", total=2)
    stats = features["parse_stats"]
    assert (stats["scan_complete"], stats["limit_reached"], stats["process_info"]["partial"]) == (True, False, False)


def test_a_previous_revision_limited_analysis_saved_as_complete_reads_as_partial(data_dir):
    # Revision f15c1d6 saved a limited parse as complete: limit_reached and scan_complete both true.
    legacy = json.loads((SAVED / "limited-map-client.c2.saved.json").read_text(encoding="utf-8"))
    legacy_stats = legacy["features"]["parse_stats"]
    assert (legacy_stats["limit_reached"], legacy_stats["scan_complete"]) == (True, True)
    sides = [_saved(data_dir, name, f"{name}.pcapng") for name in ("map-client", "map-server")]
    assert compare_capture_processes(*sides)["partial"] is False
    # The same flags with a packet total that matched the records read, so process partial was false.
    left = copy.deepcopy(sides[0].features)
    left["parse_stats"].update(limit_reached=True, scan_complete=True, packet_limit=2)
    left["parse_stats"]["process_info"]["partial"] = False
    sides[0].features = left
    result = compare_capture_processes(*sides)
    assert (result["matched"], result["partial"]) == (2, True)
