"""Compatibility and safety checks for persisted JSON blobs."""

from __future__ import annotations

import gc
import gzip
import hashlib
import json
import time
from contextlib import closing
from dataclasses import dataclass

import numpy as np
import pytest

import app.contracts.blobs as blobs
import app.pipeline.osint as osint
import app.pipeline.osint_cache as osint_cache_module
import app.pipeline.rdns_cache as rdns_cache_module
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


def test_future_version_rejected_and_oversize_gzip_bounded(monkeypatch):
    with pytest.raises(UnsupportedBlobVersion):
        decode_blob("features", b'{"schema_version":999,"kind":"features","data":{}}')
    with monkeypatch.context() as patch:
        patch.setattr(blobs, "_MAX_DECODED_BYTES", 128)
        with pytest.raises(ValueError, match="limit"):
            decode_blob("features", gzip.compress(b" " * 129), compressed=True)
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


_GZIP_JSON = gzip.compress(b"{}", mtime=0)
_BAD_DEFLATE = _GZIP_JSON[:10] + b"\xff" + _GZIP_JSON[11:]
_BAD_CRC = _GZIP_JSON[:-8] + b"\x00\x00\x00\x00" + _GZIP_JSON[-4:]


@pytest.mark.parametrize(
    "bad_gzip",
    [
        pytest.param(_BAD_DEFLATE, id="invalid-deflate"),
        pytest.param(_BAD_CRC, id="bad-crc"),
        pytest.param(_GZIP_JSON[:-3], id="truncated"),
    ],
)
def test_corrupt_gzip_is_normalized_to_value_error(bad_gzip):
    with pytest.raises(ValueError, match="compressed JSON blob"):
        decode_blob("osint_cache", bad_gzip)


@pytest.mark.parametrize("bad_data", ["{", "x" * 200, pytest.param(_BAD_DEFLATE, id="corrupt-gzip")])
def test_bad_osint_cache_row_is_deleted_before_fresh_provider_query(tmp_path, monkeypatch, bad_data):
    cache = OSINTCache(tmp_path / "cache.db")
    monkeypatch.setattr(blobs, "_MAX_DECODED_BYTES", 128)
    stored_indicator = "198.51.100.7|" + hashlib.sha256(b"test-key").hexdigest()
    with cache._get_conn() as conn:
        conn.execute(
            "INSERT INTO osint_cache (indicator,provider,data,created_at) VALUES (?,?,?,?)",
            (stored_indicator, "greynoise", bad_data, time.time()),
        )
        conn.commit()

    fetched = []

    def fresh_query(url, **kwargs):
        with cache._get_conn() as conn:
            assert conn.execute("SELECT COUNT(*) FROM osint_cache").fetchone()[0] == 0
        fetched.append(url)
        return {"fresh": True}

    monkeypatch.setattr(osint, "_get_cache", lambda: cache)
    monkeypatch.setattr(osint, "_j_with_retry", fresh_query)
    definitions = [("greynoise", "greynoise", "GREYNOISE_KEY", "https://example.invalid/{indicator}", None, None)]
    result, hits = osint._query_providers("198.51.100.7", definitions, {"GREYNOISE_KEY": "test-key"})
    assert result == {"greynoise": {"fresh": True}}
    assert hits == 0 and fetched == ["https://example.invalid/198.51.100.7"]
    assert cache.get(stored_indicator, "greynoise") == {"fresh": True}


def test_cache_gzip_expansion_is_rejected_before_json_parse(tmp_path, monkeypatch):
    cache = OSINTCache(tmp_path / "cache.db")
    expanded = b'{"padding":"' + b"x" * (8 * 1024 * 1024) + b'"}'
    compressed = gzip.compress(expanded, mtime=0)
    assert len(compressed) < 8 * 1024 * 1024
    with cache._get_conn() as conn:
        conn.execute(
            "INSERT INTO osint_cache (indicator,provider,data,created_at) VALUES (?,?,?,?)",
            ("198.51.100.7", "greynoise", compressed, time.time()),
        )
        conn.commit()

    def fail_on_parse(*args, **kwargs):
        pytest.fail("JSON parser received an oversized disposable cache row")

    with monkeypatch.context() as patch:
        patch.setattr(blobs.json, "loads", fail_on_parse)
        assert cache.get("198.51.100.7", "greynoise") is None
    with cache._get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM osint_cache").fetchone()[0] == 0


def test_default_caches_resolve_the_shared_data_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "shared"))
    monkeypatch.setattr(osint_cache_module, "_cache", None)
    monkeypatch.setattr(rdns_cache_module, "_cache", None)

    osint_cache = osint_cache_module.get_osint_cache()
    rdns_cache = rdns_cache_module.get_rdns_cache()
    try:
        assert osint_cache.db_path == tmp_path / "shared" / "osint_cache.db"
        assert rdns_cache.db_path == tmp_path / "shared" / "rdns_cache.db"
    finally:
        osint_cache.close()
        rdns_cache.close()


def test_analysis_reads_mixed_legacy_and_current_blobs_and_rejects_future(tmp_path):
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="Case"))
    repo.save_analysis(Analysis(id="analysis1", case_id="case1", pcap_path="x.pcap", features={"flows": []}))
    with closing(repo._get_conn()) as conn, conn:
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
    with closing(repo._get_conn()) as conn, conn:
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
    assert Job.from_dict({"result_json": oversized}).result_json == oversized
    with pytest.raises(ValueError, match="size limit"):
        Job.from_dict({"result_json": oversized}, decode_result=True)
    manager.config_path.write_text(oversized)
    assert manager._read_saved() == {}


def test_supported_200k_flow_analysis_saves_reopens_and_lists_legacy_blob(tmp_path):
    """The default packet limit can produce one distinct flow per packet."""
    flows = []
    for index in range(200_000):
        ts = 1_700_000_000.0 + index / 1000
        flows.append(
            {
                "src": f"10.{index >> 16}.{(index >> 8) & 255}.{index & 255}",
                "dst": "198.51.100.7",
                "sport": "50000",
                "dport": "443",
                "proto": "tcp",
                "count": 1,
                "bytes": 64,
                "first_ts": ts,
                "last_ts": ts,
                "pkt_times": [ts],
                "pkt_lens": [64],
                "mac_src": "02:00:00:00:00:01",
                "mac_dst": "02:00:00:00:00:02",
            }
        )
    features = {"flows": flows, "artifacts": {"ips": [], "domains": []}}
    legacy_raw = json.dumps(features, separators=(",", ":")).encode("utf-8")
    assert len(legacy_raw) > 32 * 1024 * 1024
    legacy_blob = gzip.compress(legacy_raw, mtime=0)
    del legacy_raw

    repo = CaseRepository(str(tmp_path / "large.db"))
    repo.create_case(Case(id="large", title="Large capture"))
    analysis = Analysis(id="large-analysis", case_id="large", pcap_path="capture.pcap", features=features)
    repo.save_analysis(analysis)
    del analysis, features, flows
    gc.collect()

    assert len(repo.get_analysis("large-analysis").features["flows"]) == 200_000
    assert repo.list_case_summaries()[0][1][0].flow_count == 200_000

    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE analyses SET features_json=? WHERE id='large-analysis'", (legacy_blob,))
    from app.database.analysis_store import _flow_count_cache

    _flow_count_cache.clear()
    assert len(repo.get_analysis("large-analysis").features["flows"]) == 200_000
    assert repo.list_case_summaries()[0][1][0].flow_count == 200_000
