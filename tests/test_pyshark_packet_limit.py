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
import shutil
import subprocess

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
    # A pcap file holds no Custom Block, so every line is a packet. TShark gives its packets no
    # interface ID, so the pass asks for neither field: map-client.pcap is ``editcap -F pcap``
    # of map-client.pcapng, and the output is TShark 5.0.0's for that command.
    path = _copy(data_dir, FIXTURES / "numbering" / "map-client.pcap")
    text = _output("5.0.0", "map-client.pcap.fields.txt")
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


# Verbatim ``capinfos -T -r -c`` output names the file before the count: Homebrew 5.0.0, and 4.6.9
# from the pcap-hunter:3.1.0 image, both run from tests/fixtures. ``*.count.txt`` files are verbatim
# ``tshark -n -r <capture> -T fields -e frame.number -e frame.encap_type`` output.
@pytest.mark.parametrize(
    "version,name",
    [("5.0.0", "limited-map-client"), ("5.0.0", "map-client"), ("4.6.9", "limited-map-client")],
)
def test_the_capinfos_count_follows_the_file_name(monkeypatch, version, name):
    from app.pipeline import pcap_count

    seen = []

    def run(argv, **_kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, _output(version, f"{name}.capinfos.txt"), "")

    monkeypatch.setattr(pcap_count, "find_bin", lambda name, **_kwargs: f"/usr/bin/{name}")
    monkeypatch.setattr(pcap_count, "parser_command", lambda argv: (argv, {}))
    monkeypatch.setattr(pcap_count.subprocess, "run", run)
    assert pcap_count.count_packets_fast("capture.pcapng") == 2
    assert [argv[0] for argv in seen] == ["/usr/bin/capinfos"]


@pytest.mark.parametrize("version,name", [("5.0.0", "limited-map-client"), ("4.6.9", "map-client")])
def test_the_tshark_count_leaves_out_numbered_records_with_no_packet(monkeypatch, version, name):
    from app.pipeline import pcap_count

    seen = []

    def run(argv, **_kwargs):
        seen.append(argv)
        if argv[0] == "/usr/bin/capinfos":
            raise subprocess.CalledProcessError(2, argv, "", "capinfos: unavailable")
        return subprocess.CompletedProcess(argv, 0, _output(version, f"{name}.count.txt"), "")

    monkeypatch.setattr(pcap_count, "find_bin", lambda name, **_kwargs: f"/usr/bin/{name}")
    monkeypatch.setattr(pcap_count, "parser_command", lambda argv: (argv, {}))
    monkeypatch.setattr(pcap_count.subprocess, "run", run)
    assert pcap_count.count_packets_fast("capture.pcapng") == 2
    fields = [seen[-1][i + 1] for i, arg in enumerate(seen[-1]) if arg == "-e"]
    assert fields == ["frame.number", "frame.encap_type"]


def test_a_tshark_that_cannot_tell_packets_from_records_gives_no_count(monkeypatch):
    from app.pipeline import pcap_count

    def run(argv, **_kwargs):
        raise subprocess.CalledProcessError(1, argv, "", "tshark: Some fields aren't valid:\n\tframe.encap_type\n")

    monkeypatch.setattr(pcap_count, "find_bin", lambda name, **_kwargs: f"/usr/bin/{name}")
    monkeypatch.setattr(pcap_count, "parser_command", lambda argv: (argv, {}))
    monkeypatch.setattr(pcap_count.subprocess, "run", run)
    assert pcap_count.count_packets_fast("capture.pcapng") is None


_TOOLS = pytest.mark.skipif(
    not (shutil.which("tshark") and shutil.which("capinfos")), reason="TShark and capinfos required"
)


@_TOOLS
def test_the_production_count_of_a_capture_with_a_numbered_custom_block_is_its_packets():
    from app.pipeline.pcap_count import count_packets_fast

    assert count_packets_fast(str(FIXTURES / "numbering" / "limited-map-client.pcapng")) == 2


@_TOOLS
def test_a_limit_above_the_packets_of_a_capture_with_a_numbered_custom_block_reads_it_whole(data_dir):
    from app.pipeline import runner
    from app.pipeline.progress import CallbackProgress

    path = _copy(data_dir, FIXTURES / "numbering" / "limited-map-client.pcapng")
    options = runner.PipelineOptions(
        osint_enabled=False, llm_enabled=False, do_zeek=False, do_carve=False, do_yara=False, pyshark_packet_limit=3
    )
    result = runner.run_pipeline(str(path), "exact-limit", options, CallbackProgress(lambda _event: None))
    stats = result.features["parse_stats"]
    assert (stats["scan_complete"], stats["limit_reached"], stats["process_info"]["examined"]) == (True, False, 2)
    assert result.packet_count == 2
    stage = result.capture_metrics["perf"]["stages"]["pyshark_pass"]
    assert (stage["partial"], stage["bytes_read"]) == (False, path.stat().st_size)


@pytest.mark.parametrize(
    "version,name,limit,total,coverage",
    [
        # One generic Custom Block and the first packet; the block row has no interface ID.
        ("5.0.0", "limited-map-client.c2.fields.txt", 2, 2, (False, True, 1, True)),
        # TShark 4.2.2 numbers two Custom Blocks: the scan is whole, but two rows could not be classified.
        ("4.2.2", "map-client.fields.txt", None, None, (True, False, 2, True)),
    ],
)
def test_without_the_encapsulation_field_only_rows_with_an_interface_count_as_packets(
    data_dir, version, name, limit, total, coverage
):
    path = _copy(data_dir, FIXTURES / "numbering" / "limited-map-client.pcapng")
    features = _replay(_output(version, name), path, encap=False, limit=limit, total=total)
    assert _coverage(features) == coverage
    assert "frame_numbering" not in features["parse_stats"]


def test_a_dropped_packet_row_leaves_an_exact_limit_parse_partial(data_dir):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    first, second = _output("5.0.0", "map-client.encap.fields.txt").splitlines(keepends=True)
    second = "not-a-time" + second[second.index("\t") :]
    features = _replay(first + second, path, limit=2, total=2)
    stats = features["parse_stats"]
    assert (stats["skipped_lines"], stats["scan_complete"], stats["limit_reached"]) == (1, False, True)
    assert stats["process_info"]["partial"] is True


# Captures with no encapsulation field to tell packets from other numbered records. The pass then
# asks for frame.interface_id, which TShark 4.2.2, 4.6.9 and 5.0.0 give every pcapng packet (0 here)
# and leave empty on a Custom Block or a journal entry.
#
# ``journal-mixed.pcapng`` holds a systemd Journal Export Block, then two packets. TShark numbers the
# journal entry as frame 1 with a time: 5.0.0 prints no protocols for it, and 4.2.2 and 4.6.9 print
# ``systemd_journal``. ``wifi-ack.pcapng`` and ``wifi-rts.pcapng`` each hold one IEEE 802.11 control
# frame, whose only protocol is ``wlan``. capinfos counts 2, 1 and 1 packets.
VERSIONS = ["5.0.0", "4.6.9", "4.2.2"]
CAPTURES = {"journal-mixed": (2, [("42000", [2, 3])]), "wifi-ack": (1, []), "wifi-rts": (1, [])}


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", list(CAPTURES))
def test_without_the_encapsulation_field_the_interface_id_tells_packets_from_records(data_dir, version, name):
    packets, frames = CAPTURES[name]
    path = _copy(data_dir, FIXTURES / "numbering" / f"{name}.pcapng")
    features = _limited(version, f"{name}.fields.txt", path, None, encap=False)
    # The journal entry stays unclassified, so only its capture has partial process coverage.
    assert _coverage(features) == (True, False, packets, name == "journal-mixed")
    assert _frames(features) == frames
    assert "frame_numbering" not in features["parse_stats"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(
    "name,limit,total,coverage",
    [
        ("journal-mixed", 1, 2, (False, True, 0, True)),
        ("journal-mixed", 3, 2, (False, True, 2, True)),
        # Without the field no count proves a used-up -c count read every packet.
        ("wifi-ack", 1, 1, (False, True, 1, True)),
        ("wifi-rts", 2, 1, (True, False, 1, False)),
    ],
)
def test_without_the_encapsulation_field_a_limited_parse_counts_interface_rows(
    data_dir, version, name, limit, total, coverage
):
    path = _copy(data_dir, FIXTURES / "numbering" / f"{name}.pcapng")
    features = _limited(version, f"{name}.fields.txt", path, limit, encap=False, total=total)
    assert _coverage(features) == coverage


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("name", list(CAPTURES))
def test_with_the_encapsulation_field_journal_entries_are_numbered_records(data_dir, version, name):
    packets, frames = CAPTURES[name]
    path = _copy(data_dir, FIXTURES / "numbering" / f"{name}.pcapng")
    features = _limited(version, f"{name}.encap.fields.txt", path, packets + 1, total=packets)
    assert _coverage(features) == (True, False, packets, False)
    non_packet = [[1, 1]] if name == "journal-mixed" else []
    assert features["parse_stats"]["frame_numbering"] == {
        "records": packets + (name == "journal-mixed"),
        "non_packet": non_packet,
    }
    assert _frames(features) == frames


def test_without_the_encapsulation_field_ordinary_packet_rows_leave_coverage_whole(data_dir):
    path = _copy(data_dir, FIXTURES / "map-client.pcapng")
    features = _limited("5.0.0", "map-client.fields.txt", path, None, encap=False)
    assert _coverage(features) == (True, False, 2, False)
