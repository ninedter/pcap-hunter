"""Captures pair by the frame numbers TShark actually gave, whichever Custom Blocks it numbered.

Each ``tests/fixtures/tshark-<version>/*.fields.txt`` file is the verbatim stdout of the packet
pass command for one capture. TShark 4.2.2 is Ubuntu 24.04's apt package, and 5.0.0 is a Homebrew
build, and 4.6.9 is the pcap-hunter:3.1.0 image's. ``*.encap.fields.txt`` files come from the
current command, which ends with ``frame.encap_type`` and has no process fields. The other
``*.fields.txt`` files come from the command the pass runs when TShark's field list offers no
``frame.encap_type``: it ends with ``frame.interface_id`` instead and saves no numbering, so they
also replay analyses saved without a recorded numbering.

TShark 4.2.2 numbers every pcapng Custom Block as a frame. TShark 5.0.0 consumes Wireshark's
process-information blocks (PEN 32622) and numbers any other Custom Block. The
``tests/fixtures/numbering`` captures are the round 2 review's repros: a map fixture with one
generic block (PEN 32473), and a packet-limited capture with a peer that holds only its unread
packet.

TShark 4.6.9 numbers every Custom Block too, as 4.2.2 does. An analysis saved without a recorded
numbering therefore links a packet after a Custom Block only when that block is a well-formed
process-information block and the analysis shows that TShark 5.0, with its process fields, read
it. ``tests/fixtures/saved-f15c1d6-tshark-5.0.0/*.saved.json`` are such analyses: the features and
the tool versions that revision ``f15c1d6`` saved under TShark 5.0.0, before any numbering was
recorded.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import io
import json
import shutil
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from app import config as C
from app.analysis.capture_pairs import _tshark_release, compare_capture_processes
from app.database.models import Analysis
from app.pipeline import pyshark_pass
from app.pipeline.frame_numbering import MAX_RANGES, FrameNumbering, read_saved
from app.pipeline.process_info import ENCAP
from app.pipeline.pyshark_pass import parse_pcap_pyshark
from app.services.capture_schema import EvidenceValidator
from app.services.lineage import LineageError
from tests.test_capture_pairs import capture, ipv4_tcp, owner

FIXTURES = Path(__file__).parent / "fixtures"
FRAME_LIMIT_SHA256 = "5e0d916e343a51a9d3598b73ab5a816f1059aff1cd941be5f15bb6ae97a9567f"
SAVED = FIXTURES / "saved-f15c1d6-tshark-5.0.0"
# First lines of ``tshark --version``, verbatim: Homebrew, the 3.1.0 image, and Ubuntu 24.04.
TSHARK_5_0_0 = "TShark (Wireshark) 5.0.0 (Git commit ee5c496dbbd8)."
TSHARK_4_6_9 = "TShark (Wireshark) 4.6.9 (Git commit 2d548b197c75)."
TSHARK_4_2_2 = "TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3)."


class _Tshark:
    """The packet pass's TShark process, replaying one verbatim stdout capture."""

    def __init__(self, text: str):
        self.stdout = io.StringIO(text)
        self.stderr = io.StringIO("")
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def kill(self):
        self.returncode = -9


def _output(version: str, name: str) -> str:
    path = FIXTURES / f"tshark-{version}" / name
    if path.suffix == ".gz":
        return gzip.decompress(path.read_bytes()).decode("utf-8")
    return path.read_text(encoding="utf-8")


def _replay(
    text: str,
    capture_path: Path,
    *,
    encap: bool = True,
    limit: int | None = None,
    reader: str = "unsupported",
    total: int | None = None,
) -> dict:
    commands = []

    def popen(argv, **_):
        commands.append(argv)
        return _Tshark(text)

    with (
        patch.object(pyshark_pass, "find_bin", return_value="/usr/bin/tshark"),
        patch.object(pyshark_pass, "process_markers", return_value=((), reader)),
        patch.object(pyshark_pass, "frame_fields", return_value=frozenset({ENCAP} if encap else ())),
        patch.object(pyshark_pass.subprocess, "Popen", side_effect=popen),
    ):
        features = parse_pcap_pyshark(str(capture_path), limit, None, total)
    # The replayed output belongs to exactly this command.
    (argv,) = commands
    fields = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-e"]
    # Without frame.encap_type, a pcapng (or unknown) capture adds frame.interface_id; a pcap file neither.
    last = [ENCAP] if encap else [] if reader == "unannotated_format" else ["frame.interface_id"]
    assert fields == [*C.TSHARK_FIELDS, "frame.len", "frame.number", *last]
    assert (argv[argv.index("-c") + 1] if "-c" in argv else None) == (str(limit) if limit else None)
    return features


def _parse(version: str, output: str, capture_path: Path, **kwargs) -> dict:
    return _replay(_output(version, output), capture_path, **kwargs)


def _receipt(tshark: str | None) -> dict | None:
    """Saved session artifacts whose ingest receipt names TShark, as the jobs service writes it."""
    return {"evidence_provenance": {"tool_versions": {"tshark": tshark}}} if tshark else None


def _analysis(name: str, capture_path: Path, features: dict, tshark: str | None = None) -> Analysis:
    digest = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    return Analysis(
        id=name,
        case_id="case",
        pcap_path=str(capture_path),
        pcap_hash=digest,
        features=features,
        session_artifacts=_receipt(tshark),
    )


def _saved(data_dir: Path, name: str, source: str) -> Analysis:
    """An analysis exactly as revision ``f15c1d6`` saved it under TShark 5.0.0."""
    saved = json.loads((SAVED / f"{name}.saved.json").read_text(encoding="utf-8"))
    assert "frame_numbering" not in saved["features"]["parse_stats"]
    analysis = _analysis(name, _copy(data_dir, FIXTURES / source), saved["features"])
    analysis.session_artifacts = {"evidence_provenance": {"tool_versions": saved["tool_versions"]}}
    return analysis


def _insert(analysis: Analysis, block: bytes, after: set[int]) -> None:
    """Put ``block`` after each of the given packets (0 is before the first) and rehash the capture."""
    data, out, offset, packet = Path(analysis.pcap_path).read_bytes(), b"", 0, 0
    endian = "<" if data[8:12] == bytes.fromhex("4d3c2b1a") else ">"
    while offset < len(data):
        kind, size = struct.unpack_from(endian + "II", data, offset)
        if kind == 6 and packet == 0 and 0 in after:
            out += block
        out += data[offset : offset + size]
        offset += size
        packet += kind == 6
        if kind == 6 and packet in after:
            out += block
    Path(analysis.pcap_path).write_bytes(out)
    analysis.pcap_hash = hashlib.sha256(out).hexdigest()


def _custom_block(pen: int, payload: bytes, endian: str = "<", kind: int = 0xBAD) -> bytes:
    size = 16 + len(payload)
    assert size % 4 == 0
    return struct.pack(endian + "III", kind, size, pen) + payload + struct.pack(endian + "I", size)


def _process_block(endian: str = "<", kind: int = 0xBAD, entry: int = 3, length: int = 4) -> bytes:
    """A Wireshark Custom Block. Its entry type and length are little-endian in every section."""
    return _custom_block(32622, struct.pack("<III", entry, length, 101), endian, kind)


GENERIC_BLOCK = _custom_block(32473, struct.pack("<II", 1, 0))


def _examples(result: dict) -> list[tuple[int, int]]:
    return sorted((ex["left_frame"], ex["right_frame"]) for row in result["rows"] for ex in row["examples"])


def _frames(features: dict) -> list[tuple[str, list[int]]]:
    return sorted((flow["sport"], flow["frames"]) for flow in features["flows"])


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    return tmp_path


def _copy(data_dir: Path, source: Path) -> Path:
    return Path(shutil.copyfile(source, data_dir / source.name))


def _map_pair(data_dir: Path, version: str, output: str = "{}.encap.fields.txt", **kwargs) -> list[Analysis]:
    sides = []
    for name in ("map-client", "map-server"):
        path = _copy(data_dir, FIXTURES / f"{name}.pcapng")
        sides.append(_analysis(name, path, _parse(version, output.format(name), path, **kwargs)))
    return sides


@pytest.mark.parametrize(
    "version,numbering,frames",
    [
        ("4.2.2", {"records": 4, "non_packet": [[1, 2]]}, [3, 4]),
        ("5.0.0", {"records": 2, "non_packet": []}, [1, 2]),
    ],
)
def test_map_fixtures_record_tshark_numbering_and_pair(data_dir, version, numbering, frames):
    sides = _map_pair(data_dir, version)
    for side in sides:
        stats = side.features["parse_stats"]
        # Custom Block records are neither flows nor malformed lines.
        assert (stats["skipped_lines"], stats["scan_complete"], stats["process_info"]["partial"]) == (0, True, False)
        assert stats["frame_numbering"] == numbering
        assert _frames(side.features) == [("42000", [frames[0]]), ("42001", [frames[1]])]
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["partial"]) == (2, 2, False)
    assert _examples(result) == [(frames[0], frames[0]), (frames[1], frames[1])]


@pytest.mark.parametrize("version,frames", [("4.2.2", [3, 4]), ("5.0.0", [2, 3])])
def test_mixed_custom_blocks_pair_from_the_recorded_numbering(data_dir, version, frames):
    # Review I2: each capture has one process-information block and one generic block.
    # TShark 5.0.0 numbers only the generic one, and 4.2.2 numbers both.
    sides = []
    for name in ("mixed-map-client", "mixed-map-server"):
        path = _copy(data_dir, FIXTURES / "numbering" / f"{name}.pcapng")
        features = _parse(version, f"{name}.encap.fields.txt", path)
        assert _frames(features) == [("42000", [frames[0]]), ("42001", [frames[1]])]
        sides.append(_analysis(name, path, features))
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["partial"]) == (2, 2, False)
    assert _examples(result) == [(frames[0], frames[0]), (frames[1], frames[1])]


def test_a_packet_limited_analysis_never_links_its_unread_packet(data_dir):
    # Review I1: a two-record scan reads a generic Custom Block and the first of two same-length
    # packets on one flow. The peer holds only the second packet, which differs in its last byte.
    left_path = _copy(data_dir, FIXTURES / "numbering" / "limited-map-client.pcapng")
    left = _parse("5.0.0", "limited-map-client.c2.encap.fields.txt", left_path, limit=2)
    assert left["parse_stats"]["frame_numbering"] == {"records": 2, "non_packet": [[1, 1]]}
    assert _frames(left) == [("42000", [2])]
    right_path = _copy(data_dir, FIXTURES / "numbering" / "peer-map-server.pcapng")
    right = _parse("5.0.0", "peer-map-server.encap.fields.txt", right_path)
    result = compare_capture_processes(_analysis("left", left_path, left), _analysis("right", right_path, right))
    assert (result["total"], result["matched"], _examples(result)) == (0, 0, [])


def test_frame_numbers_above_the_packet_limit_still_pair(data_dir):
    # Review M3: 99,999 numbered Custom Blocks put the two packets at frames 100,000 and 100,001,
    # within the comparison's byte, block and packet limits.
    out = b""
    data = (FIXTURES / "numbering" / "limited-map-client.pcapng").read_bytes()
    offset = 0
    while offset < len(data):
        kind, size = struct.unpack_from("<II", data, offset)
        out += data[offset : offset + size] * (99_999 if kind == 0xBAD else 1)
        offset += size
    assert hashlib.sha256(out).hexdigest() == FRAME_LIMIT_SHA256  # the capture TShark read
    left_path = data_dir / "frame-limit.pcapng"
    left_path.write_bytes(out)
    left = _parse("5.0.0", "frame-limit.encap.fields.txt.gz", left_path)
    assert left["parse_stats"]["frame_numbering"] == {"records": 100_001, "non_packet": [[1, 99_999]]}
    assert _frames(left) == [("42000", [100_000, 100_001])]
    right_path = _copy(data_dir, FIXTURES / "numbering" / "peer-map-server.pcapng")
    right = _parse("5.0.0", "peer-map-server.encap.fields.txt", right_path)
    result = compare_capture_processes(_analysis("left", left_path, left), _analysis("right", right_path, right))
    assert (result["total"], result["matched"], result["partial"]) == (1, 1, False)
    assert _examples(result) == [(100_001, 1)]


def test_analyses_tshark_5_saved_before_numbering_was_recorded_keep_every_link(data_dir):
    # The map fixtures hold only process-information blocks, which TShark 5.0 reads without numbering.
    sides = [_saved(data_dir, name, f"{name}.pcapng") for name in ("map-client", "map-server")]
    for side in sides:
        assert side.features["parse_stats"]["process_info"]["reader"] == "available"
        assert side.session_artifacts["evidence_provenance"]["tool_versions"]["tshark"] == TSHARK_5_0_0
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["paired_total"], result["partial"]) == (2, 2, 2, False)
    assert _examples(result) == [(1, 1), (2, 2)]


@pytest.mark.parametrize(
    "tshark,reader",
    [
        (None, "available"),  # no receipt names TShark
        ("unavailable", "available"),  # the version probe failed
        (TSHARK_4_6_9, "available"),
        (TSHARK_4_2_2, "available"),
        ("TShark (Wireshark) 5.1.0 (Git commit 000000000000).", "available"),
        ("TShark (Wireshark) 5.0.0rc1 (Git commit 000000000000).", "available"),
        (TSHARK_5_0_0, "unsupported"),  # the receipt's TShark is not the one that read the capture
        (TSHARK_5_0_0, "darwin_only"),
    ],
)
def test_saved_links_after_a_process_block_need_proof_that_tshark_5_read_it(data_dir, tshark, reader):
    sides = [_saved(data_dir, name, f"{name}.pcapng") for name in ("map-client", "map-server")]
    for side in sides:
        side.features["parse_stats"]["process_info"]["reader"] = reader
        side.session_artifacts = _receipt(tshark)
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["partial"]) == (0, 0, True)


def test_a_parser_asserted_tshark_version_must_agree_with_the_receipt(data_dir):
    sides = [_saved(data_dir, name, f"{name}.pcapng") for name in ("map-client", "map-server")]
    for side in sides:  # an agent analysis: only the parser names its TShark
        asserted = {"tool_versions": {"tshark": TSHARK_5_0_0}}
        side.session_artifacts = {"evidence_provenance": {"parser_asserted": asserted}}
    assert compare_capture_processes(*sides)["matched"] == 2
    sides[0].session_artifacts["evidence_provenance"]["tool_versions"] = {"tshark": TSHARK_4_6_9}
    result = compare_capture_processes(*sides)
    assert (result["matched"], result["partial"]) == (0, True)


def test_previous_revision_features_of_a_packet_limited_capture_link_nothing(data_dir):
    # Round 3 review I1, first repro. Revision f15c1d6 saved frame 2 for the first packet, after a
    # generic Custom Block that TShark 5.0 numbers. Counting packets alone would put frame 2 on
    # the second packet, whose bytes the peer holds.
    left = _saved(data_dir, "limited-map-client.c2", "numbering/limited-map-client.pcapng")
    assert _frames(left.features) == [("42000", [2])]
    right = _saved(data_dir, "peer-map-server", "numbering/peer-map-server.pcapng")
    result = compare_capture_processes(left, right)
    assert (result["total"], result["matched"], _examples(result), result["partial"]) == (0, 0, [], True)


@pytest.mark.parametrize(
    "reader,tshark", [("unsupported", None), ("unsupported", TSHARK_5_0_0), ("available", TSHARK_5_0_0)]
)
def test_a_fresh_analysis_without_the_numbering_field_links_nothing(data_dir, reader, tshark):
    # Round 3 review I1, second repro: TShark's field list did not offer frame.encap_type, so the
    # pass saved no numbering. The output is TShark 5.0.0's, verbatim, for the command without it.
    left_path = _copy(data_dir, FIXTURES / "numbering" / "limited-map-client.pcapng")
    left = _parse("5.0.0", "limited-map-client.c2.fields.txt", left_path, encap=False, limit=2, reader=reader)
    assert "frame_numbering" not in left["parse_stats"]
    assert _frames(left) == [("42000", [2])]
    right_path = _copy(data_dir, FIXTURES / "numbering" / "peer-map-server.pcapng")
    right = _parse("5.0.0", "peer-map-server.fields.txt", right_path, encap=False, reader=reader)
    result = compare_capture_processes(
        _analysis("left", left_path, left, tshark), _analysis("right", right_path, right, tshark)
    )
    assert (result["total"], result["matched"], _examples(result), result["partial"]) == (0, 0, [], True)


@pytest.mark.parametrize("version", ["4.2.2", "5.0.0"])
def test_analyses_saved_with_no_numbering_and_no_tshark_version_link_nothing_after_a_custom_block(data_dir, version):
    # Saved before frame.encap_type was requested, with nothing about the TShark that read them.
    # Both packets follow Custom Blocks, so no link can be proven. Coverage is partial; nothing fails.
    sides = _map_pair(data_dir, version, "{}.fields.txt", encap=False)
    for side in sides:
        assert "frame_numbering" not in side.features["parse_stats"]
        assert side.features["parse_stats"]["skipped_lines"] == 0
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["partial"]) == (0, 0, True)


def _legacy_pair(data_dir, endian="<", tshark: str | None = TSHARK_5_0_0):
    """Three packets on each side, saved as TShark 5.0 analyses without a recorded numbering."""
    pkts = [ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, bytes([n]) * n) for n in (1, 2, 3)]
    sides = []
    for name, base in (("left", 10), ("right", 20)):
        side = capture(data_dir, name, endian, pkts, [owner(base + n, [n]) for n in (1, 2, 3)])
        side.features["parse_stats"]["process_info"] = {"reader": "available", "partial": False}
        side.session_artifacts = _receipt(tshark)
        sides.append(side)
    return sides


def test_links_before_the_first_custom_block_are_kept_and_later_ones_withheld(data_dir):
    a, b = _legacy_pair(data_dir, tshark=None)
    # Whether TShark numbered this block is unknown, so the third packet's frame number is too.
    _insert(a, GENERIC_BLOCK, {2})
    result = compare_capture_processes(a, b)
    assert (result["total"], result["matched"], result["partial"]) == (1, 2, True)
    assert _examples(result) == [(1, 1), (2, 2)]


@pytest.mark.parametrize("endian,kind", [("<", 0xBAD), ("<", 0x40000BAD), (">", 0xBAD)])
def test_tshark_5_numbering_continues_past_process_information_blocks(data_dir, endian, kind):
    a, b = _legacy_pair(data_dir, endian)
    _insert(a, _process_block(endian, kind), {0, 1, 3})
    result = compare_capture_processes(a, b)
    assert (result["total"], result["matched"], result["partial"]) == (1, 3, False)
    assert _examples(result) == [(1, 1), (2, 2), (3, 3)]


@pytest.mark.parametrize(
    "block",
    [
        GENERIC_BLOCK,  # another enterprise's block: TShark 5.0 numbers it
        _process_block(entry=4),  # a Wireshark entry TShark 5.0 keeps as a numbered record
        _process_block(length=2),  # shorter than a process ID: TShark 5.0 stops reading here
        _process_block(length=400),  # longer than the block
        _custom_block(32622, b"abcd"),  # no room for an entry type and length
        _custom_block(int.from_bytes((32622).to_bytes(4, "big"), "little"), struct.pack("<III", 3, 4, 101)),
    ],
    ids=["other-pen", "other-entry", "entry-too-short", "entry-too-long", "no-entry", "pen-in-other-byte-order"],
)
def test_tshark_5_numbering_stops_at_any_other_custom_block(data_dir, block):
    a, b = _legacy_pair(data_dir)
    _insert(a, block, {1})
    result = compare_capture_processes(a, b)
    assert (result["matched"], result["partial"], _examples(result)) == (1, True, [(1, 1)])


def test_a_saved_length_that_differs_is_a_conflict_only_where_every_number_is_proven(data_dir):
    a, b = _legacy_pair(data_dir)
    _insert(a, _process_block(), {1})
    a.features["flows"][0]["pkt_lens"][2] += 1
    with pytest.raises(LineageError) as error:
        compare_capture_processes(a, b)
    assert error.value.status_code == 409
    a, b = _legacy_pair(data_dir)
    _insert(a, GENERIC_BLOCK, {1})
    a.features["flows"][0]["pkt_lens"][0] += 1
    result = compare_capture_processes(a, b)
    assert (result["matched"], result["partial"]) == (0, True)


@pytest.mark.parametrize(
    "line,release",
    [
        (TSHARK_5_0_0, (5, 0, 0)),
        (TSHARK_4_6_9, (4, 6, 9)),
        (TSHARK_4_2_2, (4, 2, 2)),
        ("TShark (Wireshark) 5.0.3.", (5, 0, 3)),
        ("TShark (Wireshark) 5.0.0rc1 (Git commit 000000000000).", None),
        ("TShark (Wireshark) 5.0.0-12-gabcdef.", None),
        ("Wireshark 5.0.0", None),
        ("unavailable", None),
        (None, None),
        (5, None),
    ],
)
def test_the_tshark_release_is_read_only_from_a_plain_release_line(line, release):
    assert _tshark_release(line) == release


def test_an_unknown_numbering_matches_nothing_and_reports_partial(data_dir):
    sides = _map_pair(data_dir, "5.0.0")
    for side in sides:
        side.features["parse_stats"]["frame_numbering"] = None
    result = compare_capture_processes(*sides)
    assert (result["total"], result["matched"], result["partial"]) == (0, 0, True)


def test_a_numbering_that_disagrees_with_the_capture_matches_nothing(data_dir):
    sides = _map_pair(data_dir, "5.0.0")
    # TShark would have read three packets, but the capture holds two.
    sides[0].features["parse_stats"]["frame_numbering"] = {"records": 3, "non_packet": []}
    result = compare_capture_processes(*sides)
    assert (result["matched"], result["partial"]) == (0, True)


def test_custom_blocks_between_packets_follow_the_recorded_ranges(data_dir):
    pkts = [ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, bytes([n]) * n) for n in (1, 2, 3)]
    frames = [1, 3, 5]
    a = capture(data_dir, "left", "<", pkts, [owner(10 + n, [n]) for n in frames])
    b = capture(data_dir, "right", "<", pkts, [owner(20 + n, [n]) for n in (1, 2, 3)])
    # A generic Custom Block after each of the first two packets, numbered as frames 2 and 4.
    custom = struct.pack("<II", 0xBAD, 24) + struct.pack("<III", 32473, 1, 0) + struct.pack("<I", 24)
    data, out, offset, packet = Path(a.pcap_path).read_bytes(), b"", 0, 0
    while offset < len(data):
        kind, size = struct.unpack_from("<II", data, offset)
        out += data[offset : offset + size]
        offset += size
        packet += kind == 6
        if kind == 6 and packet < 3:
            out += custom
    Path(a.pcap_path).write_bytes(out)
    a.pcap_hash = hashlib.sha256(out).hexdigest()
    a.features["flows"][0]["frames"] = frames
    a.features["parse_stats"]["frame_numbering"] = {"records": 5, "non_packet": [[2, 2], [4, 4]]}
    result = compare_capture_processes(a, b)
    assert (result["total"], result["matched"], result["rows"][0]["paired"], result["partial"]) == (1, 3, 3, False)
    assert _examples(result) == [(1, 1), (3, 2), (5, 3)]


def test_frame_numbering_follows_tshark_and_gives_up_rather_than_guess():
    numbering = FrameNumbering()
    for number, packet in ((1, False), (2, False), (3, True), (4, False), (5, True)):
        numbering.add(number, packet)
    assert numbering.saved() == {"records": 5, "non_packet": [[1, 2], [4, 4]]}
    numbering.add(7, True)  # a gap: TShark's numbering can no longer be followed
    assert numbering.saved() is None
    capped = FrameNumbering()
    for number in range(1, 2 * MAX_RANGES + 2):
        capped.add(number, packet=number % 2 == 0)
    assert capped.saved() is None


def test_an_unreadable_line_makes_the_numbering_unknown(data_dir):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    lines = _output("4.2.2", "map-client.encap.fields.txt").splitlines(keepends=True)
    features = _replay("".join([lines[0], "garbage\n", *lines[1:]]), path)
    assert features["parse_stats"]["frame_numbering"] is None


@pytest.mark.parametrize(
    "value,kept",
    [
        (None, True),
        ({"records": 4, "non_packet": [[1, 2]]}, True),
        ({"records": 4, "non_packet": [[2, 1]]}, False),
        ({"records": 4, "non_packet": [[1, 2], [2, 3]]}, False),
        ({"records": 2, "non_packet": [[1, 3]]}, False),
        ({"records": 4, "non_packet": [[1, 2]], "extra": 1}, False),
        ({"records": True, "non_packet": []}, False),
    ],
)
def test_the_capture_schema_keeps_only_a_well_formed_numbering(data_dir, value, kept):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    features = _parse("4.2.2", "map-client.encap.fields.txt", path)
    features["parse_stats"]["frame_numbering"] = copy.deepcopy(value)
    validator = EvidenceValidator(2, 20)
    validator._features({"features": features})
    assert ("frame_numbering" in features["parse_stats"], validator.dropped) == (kept, 0 if kept else 1)
    assert (value is None or read_saved(value) is not None) == kept
