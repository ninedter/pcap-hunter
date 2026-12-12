"""Guard tests for the synthetic endpoint pair behind the process-feature screenshots.

The README images of the process features are taken in normal view, so every value in
``docs-workstation.pcapng`` and ``docs-server.pcapng`` must stay synthetic. These tests
read the files with ``struct`` only (no TShark, no Zeek) and block network calls.
"""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import shutil
import socket
import struct

import pytest

FIXTURE_DIR = pathlib.Path(__file__).resolve().parent / "fixtures"
GENERATOR_PATH = FIXTURE_DIR / "_make_docs_process_pair.py"
WORKSTATION_FILE = "docs-workstation.pcapng"
SERVER_FILE = "docs-server.pcapng"

ALLOWED_ADDRESSES = {"192.0.2.10", "192.0.2.20", "198.51.100.30"}
ALLOWED_MACS = {"02:00:00:00:00:10", "02:00:00:00:00:20", "02:00:00:00:00:01"}
EXPECTED = {
    WORKSTATION_FILE: {
        "address": "192.0.2.10",
        "packets": 101,
        "processes": {4120: "sync-agent", 4388: "browser", 4391: "browser", 4502: "mail-client", 4610: "updater"},
        "local_ports": {
            ("udp", 51000),
            ("tcp", 51010),
            ("tcp", 52000),
            ("tcp", 52001),
            ("tcp", 52100),
            ("tcp", 52200),
            ("udp", 52210),
        },
        "remote_ports": {("udp", 40400), ("tcp", 443), ("tcp", 8443), ("tcp", 993), ("udp", 8125)},
        "unannotated": 5,
        "shared": 1,
        "truncated": 20,
    },
    SERVER_FILE: {
        "address": "192.0.2.20",
        "packets": 65,
        "processes": {812: "api-server", 845: "db-proxy", 871: "metrics"},
        "local_ports": {("tcp", 443), ("tcp", 8443), ("udp", 8125)},
        "remote_ports": {("tcp", 51010), ("tcp", 52000), ("tcp", 52001), ("tcp", 52200), ("udp", 52210)},
        "unannotated": 4,
        "shared": 8,
        "truncated": 20,
    },
}
SIZE_LIMIT = 256 * 1024
PACKET_LIMIT = 400
PEN_WIRESHARK, PROCESS_SUBTYPE = 32622, 3


def _block_network(*_args, **_kwargs):
    raise AssertionError("network access is forbidden while verifying the docs process pair")


@pytest.fixture
def no_network(monkeypatch):
    for name in ("getaddrinfo", "gethostbyname", "gethostbyaddr", "create_connection"):
        monkeypatch.setattr(socket, name, _block_network)
    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, _block_network)


def _load_generator():
    spec = importlib.util.spec_from_file_location("_make_docs_process_pair_check", GENERATOR_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _options(data: bytes) -> list[tuple[int, bytes]]:
    result, offset = [], 0
    while offset + 4 <= len(data):
        code, length = struct.unpack_from("<HH", data, offset)
        if code == 0:
            break
        result.append((code, data[offset + 4 : offset + 4 + length]))
        offset += 4 + length + (-length % 4)
    return result


def _read(data: bytes) -> dict:
    """Split one little-endian pcapng into process records and packets."""
    processes, packets, offset = [], [], 0
    while offset < len(data):
        kind, size = struct.unpack_from("<II", data, offset)
        assert size >= 12 and size % 4 == 0 and struct.unpack_from("<I", data, offset + size - 4)[0] == size
        body = data[offset + 8 : offset + size - 4]
        if kind == 0xBAD:
            pen, subtype, length = struct.unpack_from("<III", body)
            assert (pen, subtype) == (PEN_WIRESHARK, PROCESS_SUBTYPE)
            (pid,) = struct.unpack_from("<I", body, 12)
            processes.append((pid, _options(body[16 : 12 + length])))
        elif kind == 6:
            interface, high, low, caplen, origlen = struct.unpack_from("<IIIII", body)
            assert interface == 0 and caplen <= origlen
            raw = body[20 : 20 + caplen]
            options = _options(body[20 + caplen + (-caplen % 4) :])
            packets.append(
                {"time_us": (high << 32) | low, "raw": raw, "caplen": caplen, "origlen": origlen, "options": options}
            )
        else:
            assert kind in {0x0A0D0D0A, 1}, f"unexpected block type {kind:#x}"
        offset += size
    return {"processes": processes, "packets": packets}


def _mac(raw: bytes) -> str:
    return ":".join(f"{part:02x}" for part in raw)


def _ipv4(raw: bytes) -> str:
    return ".".join(str(part) for part in raw)


def _l4(raw: bytes) -> tuple[str, str, str, int, int]:
    assert raw[12:14] == b"\x08\x00", "only IPv4 frames are expected"
    assert raw[14] == 0x45
    proto = {6: "tcp", 17: "udp"}[raw[23]]
    sport, dport = struct.unpack_from(">HH", raw, 34)
    return _ipv4(raw[26:30]), _ipv4(raw[30:34]), proto, sport, dport


def _fixture(name: str) -> dict:
    return _read((FIXTURE_DIR / name).read_bytes())


def test_regenerating_reproduces_both_files(no_network):
    """The generator rebuilds both committed captures byte for byte, offline."""
    built = _load_generator().build()
    assert set(built) == {WORKSTATION_FILE, SERVER_FILE}
    for name, content in built.items():
        assert content == (FIXTURE_DIR / name).read_bytes(), (
            f"tests/fixtures/{name} drifted from tests/fixtures/_make_docs_process_pair.py; "
            "regenerate with: python tests/fixtures/_make_docs_process_pair.py"
        )


def test_every_address_is_synthetic(no_network):
    """Every IPv4 address and MAC in every packet comes from the documentation set."""
    for name in EXPECTED:
        for packet in _fixture(name)["packets"]:
            raw = packet["raw"]
            assert {_mac(raw[0:6]), _mac(raw[6:12])} <= ALLOWED_MACS
            src, dst, *_ = _l4(raw)
            assert {src, dst} <= ALLOWED_ADDRESSES, (name, src, dst)


def test_process_records_carry_only_name_and_start_time(no_network):
    """Names are exactly the listed ones; no command line, path or user option is present."""
    for name, expected in EXPECTED.items():
        capture = _fixture(name)
        first_packet_ns = min(p["time_us"] for p in capture["packets"]) * 1000
        names = {}
        for pid, options in capture["processes"]:
            assert [code for code, _ in options] == [2, 9], (name, pid)
            values = dict(options)
            names[pid] = values[2].decode("ascii")
            (started_ns,) = struct.unpack("<Q", values[9])
            assert started_ns < first_packet_ns
        assert names == expected["processes"]
        for packet in capture["packets"]:
            assert {code for code, _ in packet["options"]} <= {2, 8}
            for code, value in packet["options"]:
                if code == 8:
                    assert struct.unpack("<II", value)[0] in names


def test_counts_ports_and_candidates_are_pinned(no_network):
    for name, expected in EXPECTED.items():
        path = FIXTURE_DIR / name
        capture = _fixture(name)
        packets = capture["packets"]
        assert path.stat().st_size <= SIZE_LIMIT
        assert len(packets) == expected["packets"] <= PACKET_LIMIT
        assert len(capture["processes"]) == len(expected["processes"])
        local, remote = set(), set()
        for packet in packets:
            src, dst, proto, sport, dport = _l4(packet["raw"])
            assert expected["address"] in (src, dst)
            if src == expected["address"]:
                local.add((proto, sport))
                remote.add((proto, dport))
            else:
                local.add((proto, dport))
                remote.add((proto, sport))
        assert local == expected["local_ports"]
        assert remote == expected["remote_ports"]
        candidates = [[v for code, v in p["options"] if code == 8] for p in packets]
        assert sum(not c for c in candidates) == expected["unannotated"]
        assert sum(len(c) > 1 for c in candidates) == expected["shared"]
        assert sum(p["caplen"] < p["origlen"] for p in packets) == expected["truncated"]
        times = [p["time_us"] for p in packets]
        assert times == sorted(times) and times[0] > 1_767_225_600 * 10**6


def test_packets_between_the_hosts_match_in_both_files(no_network):
    """Shared packets are byte-identical; direction is outbound on the sender, inbound on the receiver."""
    hosts = {"192.0.2.10", "192.0.2.20"}

    def between(name):
        rows = {}
        for packet in _fixture(name)["packets"]:
            src, dst, *_ = _l4(packet["raw"])
            if {src, dst} == hosts:
                flags = struct.unpack("<I", dict(packet["options"])[2])[0]
                rows[packet["time_us"], packet["raw"], packet["origlen"]] = (src, flags)
        return rows

    workstation, server = between(WORKSTATION_FILE), between(SERVER_FILE)
    assert workstation.keys() == server.keys() and len(workstation) == 65
    for key, (src, flags) in workstation.items():
        assert (flags, server[key][1]) == ((2, 1) if src == "192.0.2.10" else (1, 2))


def _run_detectors(capture: pathlib.Path, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.database.models import Case
    from app.database.repository import CaseRepository
    from app.pipeline.beacon import rank_beaconing
    from app.pipeline.pyshark_pass import parse_pcap_pyshark
    from app.services.analysis import finalize_analysis
    from app.services.capture_schema import EvidenceValidator
    from app.services.lineage import attach_conn_uids
    from app.web import app as web

    data = capture.read_bytes()
    count = len(_read(data)["packets"])
    features = parse_pcap_pyshark(str(capture), None, None, count)
    validator = EvidenceValidator(count, 100)
    validator._features({"features": features})
    assert validator.dropped == 0
    attach_conn_uids(features["flows"], None)
    beacons = rank_beaconing(features["flows"]).to_dict(orient="records")
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    db = tmp_path / "cases.db"
    repo = CaseRepository(str(db))
    saved = finalize_analysis(
        FinalizationInput(
            case_id=repo.create_case(Case(title="Docs process pair")),
            pcap_path=str(capture),
            pcap_hash=hashlib.sha256(data).hexdigest(),
            packet_count=count,
            features=features,
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            beacon_records=beacons,
            zeek_tables={},
            zeek_log_paths={},
            ja3=Ja3Evidence([], {}, "not_run"),
            carved_items=[],
            stages_run=["pyshark_pass", "beacon"],
            warnings=[],
            duration_seconds=0.1,
            report="",
            provenance=None,
            rdns_map={},
        ),
        repo=repo,
    )
    monkeypatch.setattr(web, "get_repo", lambda: CaseRepository(str(db)))
    client = TestClient(web.create_app(), base_url="http://localhost")
    response = client.get(f"/api/ui/analyses/{saved.id}/findings", params={"include_processes": True})
    assert response.status_code == 200, response.text
    return response.json(), features


def test_workstation_names_sync_agent_as_the_sole_beacon_candidate(tmp_path, monkeypatch):
    from app.pipeline.process_info import NATIVE, process_markers

    capture = FIXTURE_DIR / WORKSTATION_FILE
    reader = shutil.which("tshark")
    if not reader or NATIVE not in process_markers(reader, str(capture))[0]:
        pytest.skip("Requires TShark native process fields")
    body, features = _run_detectors(capture, tmp_path, monkeypatch)
    assert features["parse_stats"]["process_info"]["multiple_frames"] == 1
    detectors = {f["id"]: f["detector"] for f in body["findings"]}
    beacon_ids = [
        f["id"] for f in body["findings"] if f["detector"] == "beacon" and "198.51.100.30:40400" in f["summary"]
    ]
    assert len(beacon_ids) == 1
    projection = body["process_correlations"]
    instances = projection["instances"]
    assert len(instances) >= 2
    supporting = [
        (proc["name"], support)
        for proc in instances
        for support in proc["findings"]
        if support["finding_id"] == beacon_ids[0]
    ]
    assert [name for name, _ in supporting] == ["sync-agent"]
    ((_, support),) = supporting
    assert len(support["frames"]) == 24 and support["shared_frames"] == []
    # Target: a second finding family on the same process, so Related by process has a link.
    (link,) = [link for link in projection["links"] if link["name"] == "sync-agent"]
    assert {detectors[link["left"]["finding_id"]], detectors[link["right"]["finding_id"]]} == {"beacon", "flow_exfil"}
