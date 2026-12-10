"""TShark 4.2 numbers pcapng Custom Blocks as frames; TShark 5.0 does not. Both must pair.

The ``tests/fixtures/tshark-<version>/*.fields.txt`` files are the verbatim stdout of the packet
pass command, run on the process-map fixtures. TShark 4.2.2 is Ubuntu 24.04's apt package and
5.0.0 is a Homebrew build. Neither command had process fields: 4.2.2 has none, and the 5.0.0
output was taken without them. On 4.2.2 the two Custom Blocks in each capture are frames 1 and 2,
so the packets are frames 3 and 4.
"""

from __future__ import annotations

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
from app.pipeline.pyshark_pass import parse_pcap_pyshark
from app.web.process_pair_routes import UiCapturePairs
from tests.test_capture_pairs import capture, ipv4_tcp, owner

FIXTURES = Path(__file__).parent / "fixtures"
VERSIONS = {"4.2.2": [[3], [4]], "5.0.0": [[1], [2]]}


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


def _parse(version: str, capture: Path) -> dict:
    text = (FIXTURES / f"tshark-{version}" / f"{capture.stem}.fields.txt").read_text(encoding="utf-8")
    commands = []

    def popen(argv, **_):
        commands.append(argv)
        return _Tshark(text)

    with (
        patch.object(pyshark_pass, "find_bin", return_value="/usr/bin/tshark"),
        patch.object(pyshark_pass, "process_markers", return_value=((), "unsupported")),
        patch.object(pyshark_pass.subprocess, "Popen", side_effect=popen),
    ):
        features = parse_pcap_pyshark(str(capture), None, None, None)
    # The replayed output belongs to exactly this command: the packet fields, frame.len, frame.number.
    (argv,) = commands
    fields = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-e"]
    assert fields == [*C.TSHARK_FIELDS, "frame.len", "frame.number"]
    return features


def _analysis(name: str, capture: Path, features: dict) -> Analysis:
    data = capture.read_bytes()
    return Analysis(
        id=name, case_id="case", pcap_path=str(capture), pcap_hash=hashlib.sha256(data).hexdigest(), features=features
    )


@pytest.fixture
def captures(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    out = {}
    for name in ("map-client", "map-server"):
        out[name] = tmp_path / f"{name}.pcapng"
        shutil.copyfile(FIXTURES / f"{name}.pcapng", out[name])
    return out


@pytest.mark.parametrize("version", VERSIONS)
def test_custom_block_records_are_not_malformed_and_packets_keep_tshark_frame_numbers(captures, version):
    features = _parse(version, captures["map-client"])
    stats = features["parse_stats"]
    assert (stats["lines_read"], stats["skipped_lines"], stats["scan_complete"]) == (
        4 if version == "4.2.2" else 2,
        0,
        True,
    )
    assert stats["process_info"]["partial"] is False
    flows = sorted(features["flows"], key=lambda flow: flow["sport"])
    assert [(flow["src"], flow["sport"], flow["dst"], flow["dport"], flow["transport"]) for flow in flows] == [
        ("192.0.2.1", "42000", "192.0.2.2", "43000", "udp"),
        ("192.0.2.1", "42001", "192.0.2.2", "43001", "udp"),
    ]
    # Lineage replays saved frames as TShark frame.number filters, so they stay TShark's own.
    assert [flow["frames"] for flow in flows] == VERSIONS[version]
    assert [flow["pkt_lens"] for flow in flows] == [[53], [53]]


@pytest.mark.parametrize("version", VERSIONS)
def test_both_tshark_numberings_pair_the_map_fixtures(captures, version):
    left = _analysis("left", captures["map-client"], _parse(version, captures["map-client"]))
    right = _analysis("right", captures["map-server"], _parse(version, captures["map-server"]))
    result = UiCapturePairs.model_validate(compare_capture_processes(left, right))
    assert (result.total, result.matched, result.partial) == (2, 2, False)
    expected = VERSIONS[version]
    pairs = sorted(
        (row.endpoints[0].port, [(ex.left_frame, ex.right_frame) for ex in row.examples]) for row in result.rows
    )
    assert pairs == [(42000, [(expected[0][0],) * 2]), (42001, [(expected[1][0],) * 2])]


def test_saved_frames_that_fit_neither_numbering_pair_nothing(captures):
    # Wrong saved lengths: neither numbering agrees, so frames 3 and 4 stay unmatched as before.
    features = _parse("4.2.2", captures["map-client"])
    for flow in features["flows"]:
        flow["pkt_lens"] = [54]
    left = _analysis("left", captures["map-client"], features)
    right = _analysis("right", captures["map-server"], _parse("4.2.2", captures["map-server"]))
    result = compare_capture_processes(left, right)
    assert (result["total"], result["matched"]) == (0, 0)


def _with_custom_blocks(analysis: Analysis, after: set[int]) -> None:
    """Insert a Wireshark process-information Custom Block after each listed packet."""
    data = Path(analysis.pcap_path).read_bytes()
    custom = struct.pack("<II", 0xBAD, 24) + struct.pack("<III", 32622, 3, 0) + struct.pack("<I", 24)
    out, offset, packet = b"", 0, 0
    while offset < len(data):
        kind, size = struct.unpack_from("<II", data, offset)
        out += data[offset : offset + size]
        offset += size
        if kind == 6:
            packet += 1
            if packet in after:
                out += custom
    Path(analysis.pcap_path).write_bytes(out)
    analysis.pcap_hash = hashlib.sha256(out).hexdigest()


@pytest.mark.parametrize(
    "frames", [pytest.param([1, 2, 3], id="packets-only"), pytest.param([1, 3, 5], id="custom-blocks-counted")]
)
def test_custom_blocks_between_packets_shift_only_the_later_frames(tmp_path, monkeypatch, frames):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    data_dir = tmp_path
    # A Custom Block after each of the first two packets: TShark 4.2 numbers the packets 1, 3 and 5.
    pkts = [ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, bytes([n]) * n) for n in (1, 2, 3)]
    # One owner per packet, so each match is its own example.
    a = capture(data_dir, "left", "<", pkts, [owner(10 + n, [n]) for n in frames])
    b = capture(data_dir, "right", "<", pkts, [owner(20 + n, [n]) for n in (1, 2, 3)])
    _with_custom_blocks(a, {1, 2})
    a.features["flows"][0]["frames"] = frames
    result = compare_capture_processes(a, b)
    assert (result["total"], result["matched"], result["paired_total"]) == (1, 3, 1)
    assert result["rows"][0]["paired"] == 3
    examples = result["rows"][0]["examples"]
    assert sorted((ex["left_frame"], ex["right_frame"]) for ex in examples) == list(zip(frames, [1, 2, 3], strict=True))
