"""Captures pair by the frame numbers TShark actually gave, whichever Custom Blocks it numbered.

Each ``tests/fixtures/tshark-<version>/*.fields.txt`` file is the verbatim stdout of the packet
pass command for one capture. TShark 4.2.2 is Ubuntu 24.04's apt package, and 5.0.0 is a Homebrew
build. ``*.encap.fields.txt`` files come from the current command, which ends with
``frame.encap_type`` and has no process fields. The other ``*.fields.txt`` files come from the
command used before that field was added: they replay analyses saved without a recorded
numbering.

TShark 4.2.2 numbers every pcapng Custom Block as a frame. TShark 5.0.0 consumes Wireshark's
process-information blocks (PEN 32622) and numbers any other Custom Block. The
``tests/fixtures/numbering`` captures are the round 2 review's repros: a map fixture with one
generic block (PEN 32473), and a packet-limited capture with a peer that holds only its unread
packet.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import io
import shutil
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from app import config as C
from app.analysis.capture_pairs import compare_capture_processes
from app.database.models import Analysis
from app.pipeline import pyshark_pass
from app.pipeline.frame_numbering import MAX_RANGES, FrameNumbering, read_saved
from app.pipeline.process_info import ENCAP
from app.pipeline.pyshark_pass import parse_pcap_pyshark
from app.services.capture_schema import EvidenceValidator
from tests.test_capture_pairs import capture, ipv4_tcp, owner

FIXTURES = Path(__file__).parent / "fixtures"
FRAME_LIMIT_SHA256 = "5e0d916e343a51a9d3598b73ab5a816f1059aff1cd941be5f15bb6ae97a9567f"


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


def _replay(text: str, capture_path: Path, *, encap: bool = True, limit: int | None = None) -> dict:
    commands = []

    def popen(argv, **_):
        commands.append(argv)
        return _Tshark(text)

    with (
        patch.object(pyshark_pass, "find_bin", return_value="/usr/bin/tshark"),
        patch.object(pyshark_pass, "process_markers", return_value=((), "unsupported")),
        patch.object(pyshark_pass, "frame_fields", return_value=frozenset({ENCAP} if encap else ())),
        patch.object(pyshark_pass.subprocess, "Popen", side_effect=popen),
    ):
        features = parse_pcap_pyshark(str(capture_path), limit, None, None)
    # The replayed output belongs to exactly this command.
    (argv,) = commands
    fields = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-e"]
    assert fields == [*C.TSHARK_FIELDS, "frame.len", "frame.number", *([ENCAP] if encap else [])]
    assert (argv[argv.index("-c") + 1] if "-c" in argv else None) == (str(limit) if limit else None)
    return features


def _parse(version: str, output: str, capture_path: Path, *, encap: bool = True, limit: int | None = None) -> dict:
    return _replay(_output(version, output), capture_path, encap=encap, limit=limit)


def _analysis(name: str, capture_path: Path, features: dict) -> Analysis:
    digest = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    return Analysis(id=name, case_id="case", pcap_path=str(capture_path), pcap_hash=digest, features=features)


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


@pytest.mark.parametrize("version,matched", [("4.2.2", 0), ("5.0.0", 2)])
def test_analyses_saved_without_a_numbering_count_packets_only_and_report_partial(data_dir, version, matched):
    # Saved before frame.encap_type was requested: packet-only numbering, as before. It is
    # unproven when the capture holds Custom Blocks, so coverage is partial, and nothing fails.
    sides = _map_pair(data_dir, version, "{}.fields.txt", encap=False)
    for side in sides:
        assert "frame_numbering" not in side.features["parse_stats"]
        assert side.features["parse_stats"]["skipped_lines"] == 0
    result = compare_capture_processes(*sides)
    assert (result["matched"], result["partial"]) == (matched, True)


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
