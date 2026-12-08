"""The map and raw-data inventory must select the same saved evidence."""

import pytest
from fastapi import HTTPException

from app.agents.evidence import EvidenceService
from app.database.evidence_store import EvidenceStore
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository


def test_map_flow_scope_both_directions_pid_reuse_and_old_flows(tmp_path):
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
