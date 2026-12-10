"""The map and raw-data inventory must select the same saved evidence."""

from contextlib import closing

import pytest
from fastapi import HTTPException

from app.agents.evidence import EvidenceService
from app.analysis.process_correlation import process_instance
from app.database.evidence_store import EvidenceStore
from app.database.models import IOC, Analysis, Case, IOCType
from app.database.repository import CaseRepository


def test_map_flow_scope_both_directions_pid_reuse_and_old_flows(tmp_path, monkeypatch):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case", title="Map evidence"))
    endpoint = "9.9.9.9"
    local = "10.0.0.2"

    def flow(src, dst, proto, number, start):
        proc = {
            "role": "native",
            "section": 1,
            "interface": 0,
            "name": "worker",
            "pid": 41,
            "start_time": start,
            "count": 1,
            "frames": [number],
            "single_frames": [number],
        }
        return {"src": src, "dst": dst, "proto": proto, "processes": [proc]}

    started = "2026-05-21T13:10:00Z"
    saved_flows = [
        flow(local, endpoint, "UDP", 1, started),
        flow(endpoint, local, "udp", 2, started),
        flow(local, endpoint, "TLS", 3, started),
        flow(local, "8.8.4.4", "UDP", 4, started),
        flow(local, endpoint, "UDP", 5, "2026-05-21T13:11:00Z"),
        flow(local, endpoint, "UDP", 6, None),
        flow(endpoint, local, "UDP", 7, None),
        flow(local, endpoint, None, 8, started),
    ]
    analysis = Analysis(id="map", case_id="case", pcap_path="map.pcapng", features={"flows": saved_flows})
    repo.save_analysis(analysis)
    store, service = EvidenceStore(repo), EvidenceService(repo)
    result = store.destination_processes("map", endpoint, "UDP")
    assert sorted(row["flow_count"] for row in result["processes"]) == [1, 1, 1, 2]
    assert len({row["key"] for row in result["processes"]}) == 4
    target = next(row for row in result["processes"] if row["start_time"] == started)
    filters = dict(
        kind="flows",
        endpoint=endpoint,
        protocol="UDP",
        process_key=target["key"],
        snapshot_id=result["snapshot_id"],
        limit=1,
    )
    first = service.query(analysis, "local", include_processes=True, **filters)
    assert first["total_matching"] == 2 and first["next_cursor"]
    second = service.query(analysis, "local", include_processes=True, cursor=first["next_cursor"], **filters)
    assert {row["processes"][0]["frames"][0] for row in first["items"] + second["items"]} == {1, 2}
    assert all(row["matching_process_indices"] == [0] for row in first["items"] + second["items"])
    assert "matching_process_indices" not in service.query(analysis, "local", kind="flows")["items"][0]
    assert not second["next_cursor"]
    with pytest.raises(HTTPException) as error:
        service.query(analysis, "agent", **filters)
    assert error.value.status_code == 422
    unknown = store.destination_processes("map", endpoint, "UNKNOWN")
    assert len(unknown["processes"]) == 1
    unknown_page = service.query(analysis, "local", include_processes=True, **(filters | {"protocol": "UNKNOWN"}))
    assert unknown_page["total_matching"] == 1 and unknown_page["items"][0]["processes"][0]["frames"] == [8]
    assert not store.destination_processes("map", endpoint, "DNS")["processes"]
    assert not store.destination_processes("map", "4.3.2.1", "")["processes"]

    # Revisiting an older immutable snapshot must restore its flow and finding scope.
    analysis.features = {"flows": [flow(local, endpoint, "TCP", 10, started)]}
    repo.save_analysis(analysis)
    assert store.destination_processes("map", endpoint, "UDP")["processes"] == []
    analysis.features = {"flows": saved_flows}
    repo.save_analysis(analysis)
    assert store.destination_processes("map", endpoint, "UDP") == result

    # The local selection metadata also counts towards the evidence page byte budget.
    with closing(repo._get_conn()) as conn, conn:
        record_size = conn.execute(
            "SELECT length(CAST(record AS BLOB)) FROM evidence_records WHERE analysis_id=? AND snapshot_id=? AND id=?",
            ("map", result["snapshot_id"], first["items"][0]["id"]),
        ).fetchone()[0]
    monkeypatch.setattr("app.agents.evidence._MAX_RESPONSE_BYTES", record_size)
    with pytest.raises(HTTPException) as oversized:
        service.query(analysis, "local", include_processes=True, **filters)
    assert oversized.value.status_code == 413


def test_multiple_recorded_legacy_roles_are_shared_candidates():
    from app.analysis.destination_processes import destination_processes
    from app.contracts.findings import EvidenceRef, Finding

    proc = {"section": 1, "interface": 0, "pid": 7, "name": "broker", "start_time": None, "frames": [5], "count": 1}
    flow = {
        "position": 0,
        "processes_truncated": False,
        "processes": [proc | {"role": "darwin"}, proc | {"role": "darwin_effective", "pid": 8, "name": "service"}],
    }
    finding = Finding.create(
        detector="example",
        detector_version="1",
        key={"frame": 5},
        category="test",
        title="Observed traffic",
        confidence=1,
        severity="low",
        summary="",
        entities={},
        evidence_refs=[EvidenceRef(source="tshark.flow", frames=[5])],
    )
    result = destination_processes([flow], [finding], {}, lambda: [flow])
    assert {p["role"]: p["findings"][0]["basis"] for p in result["processes"]} == {
        "darwin": "shared",
        "darwin_effective": "shared",
    }


def test_instance_map_includes_unnamed_reverse_and_uncited_flows_and_pins_raw_page(tmp_path):
    repo = CaseRepository(str(tmp_path / "instances.db"))
    repo.create_case(Case(id="case", title="Process map"))
    local, remote, lan = "10.0.0.2", "9.9.9.9", "fd00::1"
    obs = dict(
        role="native",
        section=1,
        interface=2,
        pid=6,
        name="worker",
        start_time="2026-01-01T12:00:00.000000001Z",
        frames=[1],
        count=1,
        single_frames=[1],
    )

    def flow(src, dst, number, **changes):
        return dict(
            src=src,
            dst=dst,
            proto="TCP",
            count=number,
            bytes=10 * number,
            processes=[obs | {"frames": [number], "single_frames": [number]} | changes],
        )

    rows = [
        flow(local, remote, 1),
        flow(remote, local, 2, name=None, single_frames=[]),
        flow(local, lan, 3),
        flow(local, remote, 4, start_time="2026-01-01T12:00:00.000000002Z"),
        flow(local, remote, 5, interface=3),
        flow(local, remote, 6, role="darwin"),
        flow(local, remote, 7, frames=[]),
    ]
    # The first observation in this flow has a reused PID and a different lifetime.
    rows[0]["processes"].insert(
        0, obs | {"start_time": "2026-01-01T12:00:00.000000002Z", "frames": [11], "single_frames": [11]}
    )
    run = Analysis(id="run", case_id="case", pcap_path="run.pcapng", features={"flows": rows})
    repo.save_analysis(run)
    store = EvidenceStore(repo)
    snapshot = store.finding_analysis(run.id)[1]
    key = process_instance(obs).key()
    run.features = {"flows": [flow(local, "8.8.8.8", 8)]}
    repo.save_analysis(run)
    projection, _ = store.process_destinations(run.id, snapshot, key, "TCP")
    by_ip = {p["ip"]: p for p in projection["endpoints"]}
    assert set(by_ip) == {local, remote, lan}
    assert by_ip[remote] == dict(
        ip=remote, packets=3, byte_count=30, protocols=["TCP"], flow_count=2, candidate_count=1
    )
    assert by_ip[lan]["flow_count"] == 1
    assert store.process_destinations(run.id, snapshot, key, "UDP")[0]["endpoints"] == []
    svc = EvidenceService(repo)
    scope = dict(kind="flows", endpoint=remote, instance_key=key, snapshot_id=snapshot, protocol="TCP", limit=1)
    first = svc.query(run, "local", include_processes=True, **scope)
    next_page = svc.query(run, "local", include_processes=True, cursor=first["next_cursor"], **scope)
    assert first["total_matching"] == 2 and [r["count"] for r in first["items"] + next_page["items"]] == [1, 2]
    assert first["items"][0]["matching_process_indices"] == [1]
    assert next_page["items"][0]["matching_process_indices"] == [0]
    old_candidate = store.frame_candidate(run.id, snapshot, first["items"][0]["id"], 1, 1)
    assert old_candidate["instance_key"] == key and old_candidate["findings"] is None
    assert {r["ip"] for r in old_candidate["endpoints"]} == {local, remote, lan}
    assert store.frame_candidate(run.id, snapshot, first["items"][0]["id"], 1, 0) is None
    # Similar executable names and reused PIDs never substitute for an exact lifetime.
    other = store.frame_candidate(run.id, snapshot, first["items"][0]["id"], 11, 0)
    assert other["instance_key"] != key
    run.features = {
        "flows": [flow(local, remote, 1), flow(local, lan, 2, name="different"), flow(local, lan, 3, role="darwin")]
    }
    repo.save_analysis(run)
    page = svc.query(run, "local", kind="flows", include_processes=True)
    for idx, expected in [(0, "conflict"), (2, "incomplete")]:
        detail = store.frame_candidate(run.id, page["snapshot_id"], page["items"][idx]["id"], idx + 1, 0)
        assert detail["identity"] == expected and not detail["instance_key"]
        assert not detail["endpoints"] and detail["findings"] is None
    with pytest.raises(HTTPException) as error:
        svc.query(run, "agent", **scope)
    assert error.value.status_code == 422


def test_default_manifest_follows_the_resaved_revision(tmp_path):
    """Saving A, then B, then A again must expose A, while B stays addressable."""
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case", title="Revisions"))
    analysis = Analysis(id="rev", case_id="case", pcap_path="rev.pcap", packet_count=1)
    repo.save_analysis(analysis)
    analysis.packet_count = 2
    repo.save_analysis(analysis)
    service = EvidenceService(repo)
    revision_b = service.manifest(analysis)
    assert revision_b["coverage"]["packet_count"] == 2

    analysis.packet_count = 1
    repo.save_analysis(analysis)
    current = service.manifest(analysis)
    assert repo.get_analysis(analysis.id).packet_count == 1
    assert current["coverage"]["packet_count"] == 1
    assert current["snapshot_id"] != revision_b["snapshot_id"]
    historical = service.manifest(analysis, revision_b["snapshot_id"])
    assert historical["snapshot_id"] == revision_b["snapshot_id"]
    assert historical["coverage"]["packet_count"] == 2
    page = service.query(analysis, "local")
    assert page["snapshot_id"] == current["snapshot_id"]
    assert page["coverage"]["packet_count"] == 1


def test_default_manifest_reads_the_analysis_and_its_iocs_from_one_snapshot(tmp_path, monkeypatch):
    """A revision committed between the analysis-row read and its IOC read must not leak into the result."""
    path = str(tmp_path / "cases.db")
    repo = CaseRepository(path)
    repo.create_case(Case(id="case", title="Concurrent revisions"))
    ioc_a = [IOC(ioc_type=IOCType.IP, value="198.51.100.1", context="Extracted from PCAP")]
    ioc_b = [IOC(ioc_type=IOCType.IP, value="198.51.100.2", context="Extracted from PCAP")]
    analysis = Analysis(id="rev", case_id="case", pcap_path="rev.pcap", packet_count=1, iocs=ioc_b)
    repo.save_analysis(analysis)
    service = EvidenceService(repo)
    historical = service.manifest(analysis)
    analysis.iocs = ioc_a
    repo.save_analysis(analysis)
    start = service.manifest(analysis)
    assert start["snapshot_id"] != historical["snapshot_id"]

    # A second process saves count 2 with IOC B between the reader's two statements.
    writer = CaseRepository(path)
    concurrent = Analysis(
        id="rev", case_id="case", pcap_path="rev.pcap", packet_count=2, iocs=ioc_b, analyzed_at=analysis.analyzed_at
    )
    read_row = repo._row_to_analysis
    interleaved = []

    def save_after_the_row_read(row, conn, *args, **kwargs):
        if not interleaved:
            interleaved.append(row["packet_count"])
            writer.save_analysis(concurrent)
        return read_row(row, conn, *args, **kwargs)

    monkeypatch.setattr(repo, "_row_to_analysis", save_after_the_row_read)
    during = service.manifest(analysis)
    assert interleaved == [1]
    # The reader saw count 1 with IOC A when it started; count 1 with IOC B never existed at once.
    assert during["snapshot_id"] == start["snapshot_id"]
    assert during["snapshot_id"] != historical["snapshot_id"]

    after = service.manifest(analysis)
    assert after["coverage"]["packet_count"] == 2
    assert after["snapshot_id"] not in {start["snapshot_id"], historical["snapshot_id"]}
