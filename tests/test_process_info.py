"""Process evidence remains attached to the exact frames that supplied it."""

import hashlib
import json
import shutil
import struct
import subprocess
import zipfile

import pytest

from app.agents.evidence import EvidenceService
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.pipeline.process_info import NATIVE, process_markers
from app.pipeline.pyshark_pass import parse_pcap_pyshark
from app.services.capture_schema import EvidenceValidator
from app.services.lineage import LineageQuery, export_supporting_zip


def _block(kind, data):
    length = len(data) + 12
    return struct.pack("<II", kind, length) + data + struct.pack("<I", length)


def _option(code, data):
    return struct.pack("<HH", code, len(data)) + data + bytes(-len(data) % 4)


def _capture():
    ethernet = bytes.fromhex("0000000000020000000000010800")
    ipv4 = bytes.fromhex("4500001c0001000040110000c0000201c0000202")
    packet = ethernet + ipv4 + struct.pack(">HHHH", 46000, 46001, 8, 0)
    data = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += _block(1, struct.pack("<HHI", 1, 0, 65535))
    # The first process has no name. The comma in the second name is literal.
    for pid, name in [(10, None), (20, b"test,receiver"), (30, b"other")]:
        entry = struct.pack("<I", pid)
        if name:
            entry += _option(2, name)
        entry += _option(4, b"fixture-only-private-argument") + bytes(4)
        data += _block(0xBAD, struct.pack("<III", 32622, 3, len(entry)) + entry)
    for frame, candidates in enumerate(((10, 20, 30), (20,)), 1):
        header = struct.pack("<IIIII", 0, 0, frame, len(packet), len(packet))
        options = b"".join(_option(8, struct.pack("<II", pid, 0)) for pid in candidates)
        data += _block(6, header + packet + bytes(-len(packet) % 4) + options + bytes(4))
    return data, packet


def test_processes_survive_case_reopen_and_are_removed_from_supporting_zip(tmp_path, monkeypatch):
    capture = tmp_path / "endpoint.pcapng"
    data, packet = _capture()
    capture.write_bytes(data)
    reader = shutil.which("tshark")
    if not reader or NATIVE not in process_markers(reader, str(capture))[0]:
        pytest.skip("Requires TShark native process fields")
    features = parse_pcap_pyshark(str(capture), None, None, 2)
    validator = EvidenceValidator(2, 20)
    validator._features({"features": features})
    assert validator.dropped == 0
    (flow,) = features["flows"]
    assert flow["count"] == 2 and flow["bytes"] == 2 * len(packet)
    processes = flow["processes"]
    assert [p["single_frames"] for p in processes] == [[], [2], []]
    assert [(p["pid"], p["name"], p["count"], p["frames"]) for p in processes] == [
        (10, None, 1, [1]),
        (20, "test,receiver", 2, [1, 2]),
        (30, "other", 1, [1]),
    ]
    assert features["parse_stats"]["process_info"] == {
        "reader": "available",
        "examined": 2,
        "marked": 2,
        "identified_frames": 2,
        "multiple_frames": 1,
        "partial": False,
    }
    assert "fixture-only-private-argument" not in json.dumps(features)
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    db = tmp_path / "cases.db"
    repo = CaseRepository(str(db))
    repo.create_case(Case(id="process-case", title="Process observations"))
    analysis = Analysis(
        id="process-run",
        case_id="process-case",
        pcap_path=str(capture),
        pcap_hash=hashlib.sha256(data).hexdigest(),
        features=features,
    )
    repo.save_analysis(analysis)
    service = EvidenceService(CaseRepository(str(db)))
    page = service.query(analysis, "local-analyst", kind="flows", include_processes=True)
    (item,) = page["items"]
    assert item["processes"] == processes
    assert page["coverage"]["process_info"]["multiple_frames"] == 1
    assert "processes" not in service.record(analysis, item["id"], page["snapshot_id"])
    assert "processes" not in service.query(analysis, "test-agent", kind="flows")["items"][0]

    bundle = export_supporting_zip(analysis, LineageQuery(frames=processes[1]["frames"]))
    try:
        with zipfile.ZipFile(bundle) as z:
            cleaned = z.read("supporting.pcapng")
            manifest = json.loads(z.read("manifest.json"))
        assert manifest["process_metadata"] == "removed"
        assert manifest["packet_count"] == 2 and manifest["byte_count"] == len(cleaned)
        assert b"fixture-only-private-argument" not in cleaned and b"test,receiver" not in cleaned
        assert cleaned.count(packet) == 2 and capture.read_bytes() == data
        stripped = tmp_path / "shared.pcapng"
        stripped.write_bytes(cleaned)
        checked = subprocess.check_output(
            [reader, "-n", "-r", str(stripped), "-Y", "frame.process", "-T", "fields", "-e", "frame.number"]
        )
        assert not checked.strip()
    finally:
        shutil.rmtree(bundle.parent)


def test_grouped_identity_preserves_pid_reuse_and_effective_process():
    from xml.etree import ElementTree as ET

    from app.pipeline.process_info import _record_packet

    flow = {}
    targets = dict.fromkeys([1, 2, 3], flow)
    summary = {"identified_frames": 0, "multiple_frames": 0}
    for number, start in enumerate(["2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z"], 1):
        packet = ET.fromstring(f'''<packet><proto name="frame"><field name="frame.number" show="{number}"/>
          <field name="frame.process"><field name="frame.process.pid" show="500"/>
          <field name="frame.process.name" show="worker"/><field name="frame.process.start_time" show="{start}"/>
          </field></proto></packet>''')
        _record_packet(packet, targets, summary)
    darwin = ET.fromstring("""<packet><proto name="frame"><field name="frame.number" show="3"/>
        <field name="frame.darwin.process_info"><field name="frame.darwin.process_info.pid" show="501"/>
        <field name="frame.darwin.process_info.pname" show="service"/>
        <field name="frame.darwin.process_info.epid" show="1"/>
        <field name="frame.darwin.process_info.epname" show="launchd"/></field></proto></packet>""")
    _record_packet(darwin, targets, summary)
    assert [(p["pid"], p["role"], p["frames"]) for p in flow["processes"]] == [
        (500, "native", [1]),
        (500, "native", [2]),
        (501, "darwin", [3]),
        (1, "darwin_effective", [3]),
    ]
    assert summary == {"identified_frames": 3, "multiple_frames": 1}
    assert not targets


def test_an_unidentified_second_process_prevents_single_candidate_attribution():
    from xml.etree import ElementTree as ET

    from app.pipeline.process_info import _record_packet

    packet = ET.fromstring("""<packet><proto name="frame"><field name="frame.number" show="1"/>
        <field name="frame.process"><field name="frame.process.pid" show="42"/></field>
        <field name="frame.process"><field name="frame.process.pid" show="0"/></field>
        </proto></packet>""")
    flow = {}
    _record_packet(packet, {1: flow}, {"identified_frames": 0, "multiple_frames": 0})
    (row,) = flow["processes"]
    assert row["frames"] == [1] and row["single_frames"] == []


def test_damaged_optional_process_evidence_preserves_the_flow():
    flow = dict(
        src="192.0.2.1",
        dst="192.0.2.2",
        sport="1234",
        dport="80",
        proto="tcp",
        count=1,
        bytes=50,
        processes=[{"cmdline": "fixture-only-private-argument"}],
    )
    features = {"flows": [flow]}
    validator = EvidenceValidator(1, 1)
    validator._features({"features": features})
    assert features["flows"] == [flow] and flow["count"] == 1
    assert flow["processes_truncated"] and "processes" not in flow and validator.dropped == 1


def test_process_budget_preserves_network_totals(tmp_path, monkeypatch):
    import app.pipeline.pyshark_pass as packet_pass

    capture = tmp_path / "endpoint.pcapng"
    capture.write_bytes(_capture()[0])
    reader = shutil.which("tshark")
    if not reader or NATIVE not in process_markers(reader, str(capture))[0]:
        pytest.skip("Requires TShark native process fields")
    monkeypatch.setattr(packet_pass, "MAX_MARKED_FRAMES", 1)
    parsed = parse_pcap_pyshark(str(capture), None, None, 2)
    (flow,) = parsed["flows"]
    assert flow["count"] == 2 and flow["processes_truncated"]
    assert [p["frames"] for p in flow["processes"]] == [[1], [1], [1]]
    assert parsed["parse_stats"]["process_info"]["partial"]
    assert parsed["parse_stats"]["process_info"]["marked"] == 2


def _correlation_capture():
    """Periodic datagrams to one peer, then a separate large outbound flow."""
    data = bytearray(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
    data.extend(_block(1, struct.pack("<HHI", 1, 0, 65535)))
    epoch = 1_700_000_000
    for pid, name in [(42, b"capture-worker"), (99, b"socket-broker")]:
        entry = (
            struct.pack("<I", pid) + _option(2, name) + _option(9, struct.pack("<Q", (epoch - 60) * 10**9)) + bytes(4)
        )
        data.extend(_block(0xBAD, struct.pack("<III", 32622, 3, len(entry)) + entry))
    total = 800
    for frame in range(1, total + 1):
        periodic = frame <= 24
        dst = bytes([192, 0, 2, 17] if periodic else [198, 51, 100, 27])
        payload = b"" if periodic else b"x" * 1400
        udp = struct.pack(">HHHH", 46000, 46001, 8 + len(payload), 0) + payload
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), frame, 0, 64, 17, 0) + bytes([10, 0, 0, 7]) + dst
        packet = bytes.fromhex("0000000000020000000000010800") + ip + udp
        ts = epoch * 10**6 + (frame * 60 * 10**6 if periodic else 25 * 60 * 10**6 + frame * 1000)
        header = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(packet), len(packet))
        pids = {1: [42], 2: [42, 99], 3: [42], 25: [42], 26: [42]}.get(frame, [])
        opts = b"".join(_option(8, struct.pack("<II", pid, 0)) for pid in pids)
        data.extend(_block(6, header + packet + bytes(-len(packet) % 4) + opts + bytes(4)))
    return bytes(data), total


def test_native_capture_correlates_real_detectors_after_case_reopen(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.pipeline.beacon import rank_beaconing
    from app.services.analysis import finalize_analysis
    from app.services.lineage import attach_conn_uids
    from app.web import app as web

    capture = tmp_path / "process-link.pcapng"
    data, count = _correlation_capture()
    capture.write_bytes(data)
    reader = shutil.which("tshark")
    if not reader or NATIVE not in process_markers(reader, str(capture))[0]:
        pytest.skip("Requires TShark native process fields")
    features = parse_pcap_pyshark(str(capture), None, None, count)
    validator = EvidenceValidator(count, 100)
    validator._features({"features": features})
    assert validator.dropped == 0
    attach_conn_uids(features["flows"], None)
    beacons = rank_beaconing(features["flows"]).to_dict(orient="records")
    db = tmp_path / "cases.db"
    repo = CaseRepository(str(db))
    case_id = repo.create_case(Case(title="Process correlation"))
    saved = finalize_analysis(
        FinalizationInput(
            case_id=case_id,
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
    url = f"/api/ui/analyses/{saved.id}/findings"
    ordinary = client.get(url).json()
    assert "process_correlations" not in ordinary and "capture-worker" not in json.dumps(ordinary)
    response = client.get(url, params={"include_processes": True})
    assert response.status_code == 200
    body = response.json()
    assert body["findings"] == ordinary["findings"]
    (link,) = body["process_correlations"]["links"]
    assert link["name"] == "capture-worker" and link["pid"] == 42 and link["start_time"]
    ids = {f["id"]: f["detector"] for f in body["findings"]}
    supports = {ids[s["finding_id"]]: s for s in [link["left"], link["right"]]}
    assert supports["beacon"]["frames"] == [1, 3] and supports["beacon"]["shared_frames"] == [2]
    assert supports["flow_exfil"]["frames"] == [25, 26]
    instances = {proc["name"]: proc["findings"] for proc in body["process_correlations"]["instances"]}
    assert {ids[s["finding_id"]]: s for s in instances["capture-worker"]} == supports
    (candidate,) = instances["socket-broker"]
    assert ids[candidate["finding_id"]] == "beacon" and not candidate["frames"] and candidate["shared_frames"] == [2]

    from app.api.deps import get_repo

    client.app.dependency_overrides[get_repo] = lambda: repo
    base = f"/api/ui/analyses/{saved.id}"
    projection = body["process_correlations"]
    for proc in projection["instances"]:
        scope = {"snapshot_id": projection["snapshot_id"], "instance_key": proc["instance_key"]}
        process_map = client.get(base + "/process-destinations", params=scope)
        assert process_map.status_code == 200, process_map.text
        destinations = {r["ip"]: r for r in process_map.json()["endpoints"]}
        peer = destinations["192.0.2.17"]
        assert peer["candidate_count"] == int(proc["name"] == "socket-broker")
        evidence = client.get(base + "/evidence", params={**scope, "kind": "flows", "endpoint": peer["ip"]})
        assert evidence.json()["total_matching"] == peer["flow_count"] == 1
        item = evidence.json()["items"][0]
        assert [item["processes"][i]["name"] for i in item["matching_process_indices"]] == [proc["name"]]
        assert {row["name"] for row in item["processes"] if 2 in row["frames"]} == {"capture-worker", "socket-broker"}
        assert process_map.json()["snapshot_id"] == evidence.json()["snapshot_id"] == scope["snapshot_id"]
        broker_index = next(i for i, row in enumerate(item["processes"]) if row["name"] == "socket-broker")
        candidate_path = f"{base}/flows/{item['id']}/frames/2/candidates/{broker_index}"
        pinned = {"snapshot_id": scope["snapshot_id"]}
        response = client.get(candidate_path, params=pinned)
        assert response.status_code == 200, response.text
        detail = response.json()
        broker = next(p for p in projection["instances"] if p["name"] == "socket-broker")
        assert detail["identity"] == "resolved" and detail["instance_key"] == broker["instance_key"]
        assert {ids[f["id"]]: f["basis"] for f in detail["findings"]} == {"beacon": "shared"}
        assert {e["ip"]: e["flow_count"] for e in detail["endpoints"]}[peer["ip"]] == 1
        assert client.get(candidate_path.replace("/frames/2/", "/frames/1/"), params=pinned).status_code == 404
        assert client.get(candidate_path, params={"snapshot_id": "0" * 64}).status_code == 404
        assert client.get(candidate_path.rsplit("/", 1)[0] + "/31", params=pinned).status_code == 404
    for route in ("lineage-filters", "supporting.zip"):
        changed = client.post(f"{base}/{route}", params={"capture_sha256": "0" * 64}, json={"frames": [2]})
        assert changed.status_code == 409
    assert client.get(base + "/process-destinations", params=scope | {"snapshot_id": "0" * 64}).status_code == 404
    params = {"endpoint": "192.0.2.17", "protocol": "udp"}
    dest = client.get(base + "/destination-processes", params=params)
    assert dest.status_code == 200, dest.text
    payload = dest.json()
    rows = {p["name"]: p for p in payload["processes"]}
    assert {ids[f["id"]]: f["basis"] for f in rows["capture-worker"]["findings"]} == {
        "beacon": "direct",
        "flow_exfil": "related",
    }
    assert {ids[f["id"]]: f["basis"] for f in rows["socket-broker"]["findings"]} == {"beacon": "shared"}
    page = client.get(
        base + "/evidence",
        params={
            **params,
            "kind": "flows",
            "snapshot_id": payload["snapshot_id"],
            "process_key": rows["capture-worker"]["key"],
        },
    )
    assert page.status_code == 200, page.text
    assert page.json()["total_matching"] == 1
    item = page.json()["items"][0]
    assert item["dst"] == params["endpoint"]
    assert [item["processes"][i]["name"] for i in item["matching_process_indices"]] == ["capture-worker"]
    assert client.get(base + "/destination-processes", params={**params, "protocol": "TCP"}).json()["processes"] == []
