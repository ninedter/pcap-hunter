"""Compatibility and safety checks for persisted JSON blobs."""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass

import numpy as np
import pytest

import app.contracts.blobs as blobs
from app.contracts.blobs import UnsupportedBlobVersion, decode_blob, encode_blob
from app.database.models import Analysis, Case, Job
from app.database.repository import CaseRepository
from app.pipeline.osint_cache import OSINTCache
from app.utils.config_manager import ConfigManager


@dataclass
class Sample:
    score: float


def test_versioned_gzip_round_trip_scrubs_nonfinite_and_is_deterministic():
    first = encode_blob("features", {"rows": [Sample(np.float64(float("nan")))]}, gzip_bytes=True)
    second = encode_blob("features", {"rows": [Sample(np.float64(float("nan")))]}, gzip_bytes=True)
    assert first == second
    assert json.loads(gzip.decompress(first))["schema_version"] == 1
    assert decode_blob("features", first, compressed=True) == {"rows": [{"score": None}]}


@pytest.mark.parametrize("legacy", [b'{"flows":[]}', gzip.compress(b'{"flows":[]}')])
def test_legacy_raw_and_gzip_decode_without_rewriting(legacy):
    assert decode_blob("features", legacy, compressed=legacy.startswith(b"\x1f\x8b")) == {"flows": []}


def test_legacy_provider_payload_can_have_its_own_schema_version_field():
    legacy = b'{"schema_version":"provider-v2","verdict":"clean"}'
    assert decode_blob("osint", legacy) == {"schema_version": "provider-v2", "verdict": "clean"}


def test_flat_job_options_preserve_agent_sql_key():
    encoded = encode_blob("job_options", {"_agent_id": "a_123", "pyshark_packet_limit": 0})
    assert json.loads(encoded) == {"_agent_id": "a_123", "pyshark_packet_limit": 0, "schema_version": 1}
    assert decode_blob("job_options", encoded) == {"_agent_id": "a_123", "pyshark_packet_limit": 0}


def test_future_version_rejected_and_oversize_gzip_bounded():
    with pytest.raises(UnsupportedBlobVersion):
        decode_blob("features", b'{"schema_version":999,"kind":"features","data":{}}')
    with pytest.raises(ValueError, match="limit"):
        decode_blob("features", gzip.compress(b" " * (33 * 1024 * 1024)), compressed=True)
    with pytest.raises(ValueError, match="nesting limit"):
        decode_blob("features", b"{" + b'"a":{' * 120 + b"}" * 121)


def test_arbitrary_objects_are_not_stringified():
    with pytest.raises(TypeError):
        encode_blob("features", {"object": object()})


def test_saved_config_version_is_reserved_and_not_exposed(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(path)
    manager.save({"cfg_llm_model": "local"}, explicit={"cfg_llm_model"})
    assert json.loads(path.read_text())["schema_version"] == 1
    assert "schema_version" not in manager.load()
    assert manager.load_saved() == {"cfg_llm_model": "local"}
    raw = json.loads(path.read_text())
    raw["schema_version"] = 9
    path.write_text(json.dumps(raw))
    with pytest.raises(UnsupportedBlobVersion):
        manager.load()


def test_osint_cache_reads_old_rows_and_writes_versioned_rows(tmp_path):
    cache = OSINTCache(tmp_path / "cache.db")
    cache.set("198.51.100.7", "provider", {"verdict": "clean"})
    with cache._get_conn() as conn:
        stored = conn.execute("SELECT data FROM osint_cache").fetchone()[0]
        assert json.loads(stored)["schema_version"] == 1
        conn.execute("UPDATE osint_cache SET data=?", (json.dumps({"verdict": "legacy"}),))
    assert cache.get("198.51.100.7", "provider") == {"verdict": "legacy"}


def test_analysis_reads_mixed_legacy_and_current_blobs_and_rejects_future(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="Case"))
    repo.save_analysis(Analysis(id="analysis1", case_id="case1", pcap_path="x.pcap", features={"flows": []}))
    with repo._get_conn() as conn:
        conn.execute(
            "UPDATE analyses SET dns_json=?,tls_json=? WHERE id='analysis1'",
            (
                b'{"queries":[]}',
                gzip.compress(b'{"alerts":{}}'),
            ),
        )
    saved = repo.get_analysis("analysis1")
    assert saved.features == {"flows": []}
    assert saved.dns_analysis == {"queries": []}
    assert saved.tls_analysis == {"alerts": {}}
    with repo._get_conn() as conn:
        conn.execute(
            "UPDATE analyses SET tls_json=? WHERE id='analysis1'", (b'{"schema_version":99,"kind":"tls","data":{}}',)
        )
    with pytest.raises(UnsupportedBlobVersion):
        repo.get_analysis("analysis1")


def test_job_and_config_reads_bound_json_before_parsing(tmp_path, monkeypatch):
    manager = ConfigManager(tmp_path / "config.json")
    monkeypatch.setattr(blobs, "_MAX_DECODED_BYTES", 128)
    oversized = '{"schema_version":1,"kind":"analysis","data":"' + "x" * 129 + '"}'
    original_loads = json.loads

    def guarded_loads(raw, *args, **kwargs):
        if len(raw) > 128:
            pytest.fail("JSON parser received an oversized blob")
        return original_loads(raw, *args, **kwargs)

    monkeypatch.setattr(json, "loads", guarded_loads)
    with pytest.raises(ValueError, match="size limit"):
        Job.from_dict({"result_json": oversized})
    manager.config_path.write_text(oversized)
    assert manager._read_saved() == {}
