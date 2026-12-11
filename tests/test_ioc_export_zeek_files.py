"""Zeek files.log hashes join the existing IOC export paths."""

from __future__ import annotations

import json

from app.utils.ioc_export import IOCExporter
from app.utils.stix_export import STIXExporter, validate_stix_bundle

MD5 = "a" * 32
SHA1 = "b" * 40
SHA256 = "c" * 64
CARVED = "d" * 64


def _features() -> dict:
    return {
        "artifacts": {
            "ips": [],
            "domains": [],
            "hashes": [CARVED],
            "ja3": [],
        },
        "zeek_file_hashes": [
            {
                "fuid": "Fmalware",
                "md5": MD5,
                "sha1": SHA1,
                "sha256": SHA256,
                "conn_uids": ["Cfile"],
                "tx_hosts": ["10.17.0.5"],
                "rx_hosts": ["93.184.216.34"],
                "hash": SHA256,
            }
        ],
    }


def test_zeek_hashes_export_once_per_algorithm_with_transfer_context():
    iocs = IOCExporter(_features()).extract_iocs()
    hashes = {item.value: item for item in iocs if item.ioc_type == "hash"}
    assert set(hashes) == {CARVED, MD5, SHA1, SHA256}
    assert hashes[CARVED].context == "Carved file"
    context = hashes[SHA256].context
    assert context.startswith("Zeek files.log")
    assert "fuid=Fmalware" in context
    assert "conn_uids=Cfile" in context
    assert "tx_hosts=10.17.0.5" in context
    assert "rx_hosts=93.184.216.34" in context

    csv_data = IOCExporter(_features()).export_csv()
    assert SHA256.encode() in csv_data
    payload = json.loads(IOCExporter(_features()).export_json().decode("utf-8"))
    exported = {item["value"]: item["context"] for item in payload["iocs"] if item["type"] == "hash"}
    assert exported[SHA1].startswith("Zeek files.log")


def test_zeek_hash_stix_patterns_keep_length_based_types():
    iocs = [item for item in IOCExporter(_features()).extract_iocs() if item.ioc_type == "hash"]
    bundle = json.loads(STIXExporter().export_bundle(iocs).decode("utf-8"))
    indicators = [obj for obj in bundle["objects"] if obj["type"] == "indicator"]
    patterns = " ".join(item["pattern"] for item in indicators)
    assert f"[file:hashes.MD5 = '{MD5}']" in patterns
    assert f"[file:hashes.'SHA-1' = '{SHA1}']" in patterns
    assert f"[file:hashes.'SHA-256' = '{SHA256}']" in patterns
    files = [obj for obj in bundle["objects"] if obj["type"] == "file" and obj["hashes"].get("SHA-256") == SHA256]
    assert files[0]["x_pcap_hunter_context"].startswith("Zeek files.log")
    valid, errors = validate_stix_bundle(STIXExporter().export_bundle(iocs))
    assert valid, errors


def test_repeated_transfer_exports_every_fuid_and_connection():
    import pandas as pd

    from app.pipeline.zeek_files import extract_file_hashes

    digest = "ab" * 32
    frame = pd.DataFrame(
        [
            {
                "fuid": "F1",
                "sha256": digest,
                "uid": "C1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "192.0.2.10",
                "is_orig": False,
            },
            {
                "fuid": "F2",
                "sha256": digest,
                "uid": "C2",
                "id.orig_h": "10.0.0.8",
                "id.resp_h": "192.0.2.10",
                "is_orig": False,
            },
        ]
    )
    features = {
        "artifacts": {"ips": [], "domains": [], "hashes": [], "ja3": []},
        "zeek_file_hashes": extract_file_hashes(frame)["files"],
    }
    context = next(item.context for item in IOCExporter(features).extract_iocs() if item.value == digest)
    assert "fuid=F1,F2" in context
    assert "conn_uids=C1,C2" in context
    assert "tx_hosts=192.0.2.10" in context
    assert "rx_hosts=10.0.0.5,10.0.0.8" in context


def test_carved_only_fixture_is_unchanged_without_zeek_records():
    features = {
        "artifacts": {
            "ips": ["1.2.3.4", "5.6.7.8"],
            "domains": ["evil.com", "bad.net"],
            "hashes": ["a" * 64],
            "ja3": ["abc123"],
        }
    }
    iocs = IOCExporter(features).extract_iocs()
    assert len(iocs) == 6
    assert next(item for item in iocs if item.ioc_type == "hash").context == "Carved file"


def test_file_hash_export_deduplication_survives_finalized_ja3_pairs():
    from app.pipeline.ja3 import derive_ja3_evidence, populate_ja3_artifacts
    from tests.corpus.harness import CORPUS_ROOT

    features = _features()
    features["artifacts"]["hashes"].extend([SHA256, SHA256.upper(), SHA1, MD5])
    ssl_log = CORPUS_ROOT / "malicious/windows_ja3_c2/ssl.log"
    populate_ja3_artifacts(features, derive_ja3_evidence({"ssl.log": str(ssl_log)}).records)
    exported = IOCExporter(features).extract_iocs()
    hashes = [item.value for item in exported if item.ioc_type == "hash"]
    assert sorted(hashes) == sorted([CARVED, MD5, SHA1, SHA256])
    (tls,) = [item for item in exported if item.ioc_type == "ja3"]
    assert tls.value == "72a589da586844d7f0818ce684948eea"
    assert "b742b407517bac9536a77a7b0fee28e9" in tls.context
