"""Cross-capture evidence belongs to a unique packet in each original file."""

import hashlib
import struct
from ipaddress import ip_address
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.analysis.capture_pairs import _epb_direction, _ip_payload, _packets, _source_socket, compare_capture_processes
from app.database.models import Analysis
from app.services.lineage import LineageError
from app.web.process_pair_routes import UiCapturePairs, process_connections


def ipv4_tcp(src, sport, dst, dport, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, ip_address(src).packed, ip_address(dst).packed
    )
    tcp = struct.pack("!HHIIHHHH", sport, dport, 0, 0, 0x5018, 8192, 0, 0)
    return header + tcp + payload


def ipv6_udp(src, sport, dst, dport) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8, 0)
    return struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, ip_address(src).packed, ip_address(dst).packed) + udp


def pppoe_frame(ppp_protocol, ip):
    ethernet = bytes(12) + bytes.fromhex("8864")
    return ethernet + struct.pack("!BBHHH", 0x11, 0, 1, 2 + len(ip), ppp_protocol) + ip


def capture(
    tmp_path,
    name,
    endian,
    packets,
    owners,
    second=1.0,
    *,
    flags: list[int | None] | None = None,
    link=101,
    options=None,
    simple=False,
    snaplen=65535,
):
    def block(kind, body):
        length = len(body) + 12
        return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)

    data = block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack(endian + "HHI", link, 0, snaplen))
    for i, wire_packet in enumerate(packets):
        pkt = wire_packet[:snaplen] if snaplen else wire_packet
        padded = pkt + bytes(-len(pkt) % 4)
        if simple:
            data += block(3, struct.pack(endian + "I", len(wire_packet)) + padded)
            continue
        opts = options[i] if options else b""
        if flags is not None and flags[i] is not None:
            opts += struct.pack(endian + "HHIHH", 2, 4, flags[i], 0, 0)
        data += block(6, struct.pack(endian + "IIIII", 0, 0, 1000000, len(pkt), len(wire_packet)) + padded + opts)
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


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    return tmp_path


def test_direction_flags_attribute_local_socket(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [owner(8, [1])], flags=[2])
    b = capture(data_dir, "right", ">", [pkt], [owner(9, [1])], flags=[1])
    row = UiCapturePairs.model_validate(compare_capture_processes(a, b)).rows[0]
    assert (row.left_local, row.local_basis) == (0, "direction")
    assert (row.endpoints[0].ip, row.endpoints[0].port) == ("192.0.2.1", 1234)


def test_reverse_direction_assigns_other_socket(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [], flags=[1])
    b = capture(data_dir, "right", ">", [pkt], [], flags=[2])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (1, "direction")


def add_background_flows(analysis, src, dst):
    for sport in ("6000", "6001"):
        analysis.features["flows"].append(
            dict(
                src=src,
                sport=sport,
                dst=dst,
                dport="443",
                transport="tcp",
                frames=[],
                pkt_times=[],
                pkt_lens=[],
                count=0,
                processes=[],
            )
        )


def test_prominence_fallback_without_flags(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [])
    b = capture(data_dir, "right", ">", [pkt], [])
    add_background_flows(a, "192.0.2.1", "198.51.100.7")
    add_background_flows(b, "192.0.2.2", "198.51.100.8")
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (0, "prominence")
    reverse = compare_capture_processes(b, a)["rows"][0]
    assert (reverse["left_local"], reverse["local_basis"]) == (1, "prominence")


@pytest.mark.parametrize(
    "pkt,flags",
    [(ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello"), None), (b"repeat", [2])],
    ids=["no-flags", "opaque-payload"],
)
def test_unattributable_socket_is_none(data_dir, pkt, flags):
    a = capture(data_dir, "left", "<", [pkt], [], flags=flags)
    b = capture(data_dir, "right", ">", [pkt], [])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (None, None)


def test_conflicting_direction_votes_fall_back(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [], flags=[2])
    b = capture(data_dir, "right", ">", [pkt], [], flags=[2])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (None, None)
    add_background_flows(a, "198.51.100.7", "192.0.2.2")
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (1, "prominence")


def test_vote_includes_frames_outside_owner_examples(data_dir):
    pkts = [ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, payload) for payload in (b"one", b"two")]
    a = capture(data_dir, "left", "<", pkts, [owner(8, [1])], flags=[2, 1])
    b = capture(data_dir, "right", ">", pkts, [owner(9, [1])])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["matched"], row["paired"]) == (2, 1)
    assert (row["left_local"], row["local_basis"]) == (None, None)


@pytest.mark.parametrize(
    "bad_options,frames",
    [
        pytest.param(struct.pack("<HHI", 2, 16, 2), [1], id="overrun"),
        pytest.param(struct.pack("<HHIHH", 2, 4, 2, 1, 10), [1, 2], id="overrun-after-flags"),
        pytest.param(struct.pack("<HHIHH", 2, 2, 2, 0, 0), [1, 2], id="wrong-flags-length"),
    ],
)
def test_malformed_epb_options_keep_frame_numbers(data_dir, bad_options, frames):
    pkts = [ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, bytes([n])) for n in frames]
    a = capture(data_dir, "left", "<", pkts, [owner(n, [n]) for n in frames], options=[bad_options, b""])
    b = capture(data_dir, "right", ">", pkts, [])
    row = compare_capture_processes(a, b)["rows"][0]
    assert row["matched"] == len(frames)
    assert [(ex["left_frame"], ex["right_frame"]) for ex in row["examples"]] == [(n, n) for n in frames]
    assert (row["left_local"], row["local_basis"]) == (None, None)


def test_epb_flags_without_end_marker_give_direction(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    # epb_flags fills each options area exactly, with no opt_endofopt after it.
    a = capture(data_dir, "left", "<", [pkt], [], options=[struct.pack("<HHI", 2, 4, 2)])
    b = capture(data_dir, "right", ">", [pkt], [], options=[struct.pack(">HHI", 2, 4, 1)])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (0, "direction")


@pytest.mark.parametrize(
    "options",
    [
        pytest.param(struct.pack("<HH", 2, 4), id="flags-value-missing"),
        pytest.param(struct.pack("<HHIHH", 2, 4, 2, 1, 8), id="next-option-truncated"),
    ],
)
def test_truncated_epb_options_without_end_marker_give_no_direction(data_dir, options):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [], options=[options])
    b = capture(data_dir, "right", ">", [pkt], [])
    row = compare_capture_processes(a, b)["rows"][0]
    assert row["matched"] == 1
    assert (row["left_local"], row["local_basis"]) == (None, None)


@pytest.mark.parametrize(
    "options,direction",
    [
        pytest.param(struct.pack("<HHI", 2, 4, 2), 2, id="flags-fill-area"),
        pytest.param(struct.pack("<HHIHH", 2, 4, 1, 0, 0), 1, id="flags-then-end-marker"),
        pytest.param(struct.pack("<HH", 2, 4), 0, id="truncated-flags"),
        pytest.param(struct.pack("<HHIHHHH", 2, 4, 2, 0, 0, 1, 0), 0, id="option-after-end-marker"),
        pytest.param(struct.pack("<HHI", 1, 4, 0), 0, id="no-flags"),
    ],
)
def test_epb_direction_option_list(options, direction):
    assert _epb_direction(memoryview(options), "<") == direction


@pytest.mark.parametrize(
    "link,header",
    [
        (1, bytes(12) + bytes.fromhex("8864 1100 0001 002a 0021")),
        (113, bytes(14) + bytes.fromhex("8100 000a 0800")),
        (113, bytes(14) + bytes.fromhex("8864 1100 0001 002a 0021")),
        (276, bytes.fromhex("8100") + bytes(18) + bytes.fromhex("000a 8864 1100 0001 002a 0021")),
    ],
    ids=["ethernet-pppoe", "sll-vlan", "sll-pppoe", "sll2-vlan-pppoe"],
)
def test_encapsulated_ipv4_tcp_attributes_local_socket(data_dir, link, header):
    # PPPoE length 0x002a includes the two-byte PPP protocol and 40-byte IPv4/TCP packet.
    frame = header + ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"")
    left = capture(data_dir, "left", "<", [frame], [], link=link, flags=[2])
    right = capture(data_dir, "right", ">", [frame], [], link=link, flags=[1])
    row = compare_capture_processes(left, right)["rows"][0]
    assert row["endpoints"][0] == {"ip": "192.0.2.1", "port": 1234}
    assert (row["left_local"], row["local_basis"]) == (0, "direction")


@pytest.mark.parametrize(
    "header",
    [
        pytest.param("1100 0001 002a c021", id="lcp"),
        pytest.param("1100 0001 0001 0021", id="partial-ppp-protocol"),
        pytest.param("1100 0001 0002 0021", id="ppp-protocol-only"),
        pytest.param("1100 0001 0017 0021", id="source-port-crosses-payload-end"),
        pytest.param("1100 0001 002a 0057", id="ipv6-protocol-on-ipv4"),
        pytest.param("1109 0001 002a 0021", id="non-session-code"),
        pytest.param("1200 0001 002a 0021", id="invalid-header-type"),
    ],
)
def test_invalid_pppoe_session_has_no_source_socket(header):
    ip = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"")
    ethernet = bytes(12) + bytes.fromhex("8864")
    assert _source_socket(1, memoryview(ethernet + bytes.fromhex(header) + ip)) is None


def test_snaplen_truncated_pppoe_keeps_source_socket(data_dir):
    ip = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"payload")
    frame = pppoe_frame(0x0021, ip)
    snaplen = 14 + 8 + 20 + 4  # Ethernet, PPPoE/PPP, IPv4 and the two TCP ports.
    analysis = capture(data_dir, "snaplen", "<", [frame], [], link=1, snaplen=snaplen)
    ((link, wire_length, packet, _),) = _packets(Path(analysis.pcap_path).read_bytes())
    assert len(packet) == snaplen < wire_length == len(frame)
    assert _source_socket(link, packet) == ("192.0.2.1", 1234)


@pytest.mark.parametrize(
    "ip",
    [
        # An empty IPv4 UDP datagram. This 50-byte Ethernet frame takes 10 bytes of padding.
        pytest.param(bytes.fromhex("4500 001c 0000 0000 4011 f6cd c0000201 c0000202 04d2 10e1 0008 0000"), id="padded"),
        pytest.param(ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"x"), id="odd-pppoe-length"),
    ],
)
def test_pppoe_preserves_exact_ip_payload_and_source_socket(data_dir, ip):
    frame = pppoe_frame(0x0021, ip).ljust(60, b"\x00")
    analysis = capture(data_dir, "complete", "<", [frame], [], link=1)
    ((link, _, packet, _),) = _packets(Path(analysis.pcap_path).read_bytes())
    assert _ip_payload(link, packet) == ip
    assert _source_socket(link, packet) == ("192.0.2.1", 1234)


def test_ppp_ipv4_protocol_on_ipv6_has_no_source_socket(data_dir):
    ip = ipv6_udp("2001:db8::1", 1234, "2001:db8::2", 4321)
    analysis = capture(data_dir, "mismatch", "<", [pppoe_frame(0x0021, ip)], [], link=1)
    ((link, _, packet, _),) = _packets(Path(analysis.pcap_path).read_bytes())
    assert _source_socket(link, packet) is None


@pytest.mark.parametrize(
    "link,link_header,header",
    [
        (1, bytes(12) + bytes.fromhex("8864"), bytes.fromhex("1100 0001 002a 0021")),
        (1, bytes(12) + bytes.fromhex("8100"), bytes.fromhex("000a 0800")),
        (113, bytes(14) + bytes.fromhex("8100"), bytes.fromhex("000a 0800")),
        (276, bytes.fromhex("88a8") + bytes(18), bytes.fromhex("000a 8100")),
    ],
    ids=["ethernet-pppoe", "ethernet-vlan", "sll-vlan", "sll2-vlan"],
)
def test_truncated_encapsulation_headers_have_no_source_socket(data_dir, link, link_header, header):
    frames = [link_header + header[:end] for end in range(len(header))]
    analysis = capture(data_dir, "truncated", "<", frames, [], link=link)
    packets = _packets(Path(analysis.pcap_path).read_bytes())
    assert [_source_socket(link, packet) for link, _, packet, _ in packets] == [None] * len(frames)


@pytest.mark.parametrize(
    "link,header",
    [
        (1, bytes(12) + bytes.fromhex("88a8 0001 8100 0002 86dd")),
        (101, b""),
        (229, b""),
        (0, struct.pack("<I", 30)),
        (108, struct.pack(">I", 24)),
        (113, bytes(14) + bytes.fromhex("86dd")),
        (276, bytes.fromhex("86dd") + bytes(18)),
        (1, bytes(12) + bytes.fromhex("8100 000a 8864 1100 0001 0032 0057")),
        (276, bytes.fromhex("88a8") + bytes(18) + bytes.fromhex("000a 8100 000b 86dd")),
    ],
    ids=["stacked-vlan", "raw-ip", "raw-ipv6", "null", "loop", "sll", "sll2", "vlan-pppoe-ipv6", "sll2-stacked-vlan"],
)
def test_ipv6_udp_uses_wire_source_and_sorted_socket_index(data_dir, link, header):
    src, dst = "2001:db8::2", "2001:db8::10"
    pkt = header + ipv6_udp(src, 1234, dst, 4321)
    a = capture(data_dir, "left", "<", [pkt], [], link=link)
    # A padded comment before epb_flags, with extra non-direction flag bits.
    b = capture(data_dir, "right", ">", [pkt], [], link=link, options=[struct.pack(">HH4s", 1, 1, b"x")], flags=[5])
    for analysis in (a, b):
        analysis.features["flows"][0].update(src=dst, sport="4321", dst=src, dport="1234", transport="udp")
    row = compare_capture_processes(a, b)["rows"][0]
    assert row["endpoints"] == [dict(ip=dst, port=4321), dict(ip=src, port=1234)]
    assert (row["left_local"], row["local_basis"]) == (1, "direction")


def test_simple_packet_block_can_match_an_enhanced_packet(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [], link=228, simple=True)
    b = capture(data_dir, "right", ">", [pkt], [], link=228, flags=[2])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["matched"], row["left_local"], row["local_basis"]) == (1, 1, "direction")


def test_same_ip_distinct_ports_needs_direction(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 4321, "192.0.2.1", 1234, b"hello")
    for flags, expected in [(None, (None, None)), ([2], (1, "direction"))]:
        a = capture(data_dir, "left", "<", [pkt], [], flags=flags)
        b = capture(data_dir, "right", ">", [pkt], [])
        for analysis in (a, b):
            analysis.features["flows"][0]["dst"] = "192.0.2.1"
        add_background_flows(a, "192.0.2.1", "198.51.100.7")
        row = compare_capture_processes(a, b)["rows"][0]
        assert (row["left_local"], row["local_basis"]) == expected


def test_ipv4_options_locate_source_port(data_dir):
    pkt = bytearray(ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello"))
    pkt[20:20] = b"\x01\x01\x01\x00"
    pkt[0] = 0x46
    struct.pack_into("!H", pkt, 2, len(pkt))
    a = capture(data_dir, "left", "<", [pkt], [], flags=[2])
    b = capture(data_dir, "right", ">", [pkt], [])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (0, "direction")


@pytest.mark.parametrize("tags", [3, 8])
def test_vlan_stack_beyond_two_tags_has_no_source_socket(tags):
    ethernet = bytes(12) + bytes.fromhex("8100 0001") * tags + bytes.fromhex("0800")
    ip = ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello")
    assert _source_socket(1, memoryview(ethernet + ip)) is None


def test_ipv4_zero_total_length_uses_capture_length(data_dir):
    pkt = bytearray(ipv4_tcp("192.0.2.1", 1234, "192.0.2.2", 4321, b"hello"))
    struct.pack_into("!H", pkt, 2, 0)
    a = capture(data_dir, "left", "<", [pkt], [], flags=[2])
    b = capture(data_dir, "right", ">", [pkt], [], flags=[1])
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (0, "direction")


def test_ipv6_zero_payload_length_uses_capture_length(data_dir):
    src, dst = "2001:db8::1", "2001:db8::2"
    tcp = struct.pack("!HHIIHHHH", 1234, 4321, 0, 0, 0x5018, 8192, 0, 0)
    ip = struct.pack("!IHBB16s16s", 6 << 28, 0, 6, 64, ip_address(src).packed, ip_address(dst).packed)
    packet = ip + tcp + b"hello"
    a = capture(data_dir, "left", "<", [packet], [], flags=[2])
    b = capture(data_dir, "right", ">", [packet], [])
    for analysis in (a, b):
        analysis.features["flows"][0].update(src=src, dst=dst)
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (0, "direction")


def test_self_connect_has_no_local_socket_index(data_dir):
    pkt = ipv4_tcp("192.0.2.1", 1234, "192.0.2.1", 1234, b"hello")
    a = capture(data_dir, "left", "<", [pkt], [], flags=[2])
    b = capture(data_dir, "right", ">", [pkt], [], flags=[1])
    for analysis in (a, b):
        analysis.features["flows"][0].update(dst="192.0.2.1", dport="1234")
    row = compare_capture_processes(a, b)["rows"][0]
    assert (row["left_local"], row["local_basis"]) == (None, None)
