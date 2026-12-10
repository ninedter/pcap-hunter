"""Saved evidence records, whole and split into parts, for the web privacy-view tests.

The web tests must see the records the application really saves, so this builds them with
``EvidenceStore.prepare`` from synthetic detector data that passed the capture-schema checks and a
round trip through the storage codec. The committed fixture is checked against a fresh build here.
Rewrite it with ``UPDATE_PRIVACY_FIXTURE=1 pytest tests/test_privacy_evidence_fixture.py``.
"""

from __future__ import annotations

import gzip
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from app.contracts.ui import EvidenceRecord
from app.database import evidence_store
from app.database.models import IOC, Analysis, Case, IOCType, Severity
from app.database.repository import CaseRepository
from app.detectors.registry import DetectionContext, run_detectors
from app.services import capture_schema

FIXTURE = Path(__file__).parents[1] / "web" / "tests-unit" / "fixtures" / "saved-evidence-parts.json.gz"

# Synthetic text only. The disposition sentence and the metadata key are the re-review's examples.
FREE_TEXT_DISPOSITION = "Reviewed near the north gate at 24.75, 120.90."
TECHNIQUE_NOTE = "Private technique memo near 25.05, 121.53."
RULE_DESCRIPTION = "Local rule description near 48.8566, 2.3522."
CUSTOM_META_KEY = "handover/site 43.60, 1.44"
CUSTOM_META_VALUE = "Ask the Toulouse desk before sharing"
PART_BYTES = evidence_store._DETECTOR_PART_BYTES

# Round-5 re-review repros: schema-valid values that privacy view once misread.
REPRO_FIXTURE = FIXTURE.with_name("saved-evidence-repros.json.gz")
REPRO_CASE_ID = "case_review44"
REPRO_SAMPLE_SHA256 = "ab54d286f1c6e2a1b0c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071829"
REPRO_FRAGMENT_META = {"text_fragment": "Rule author text kept beside the numbers", "part": 314159, "parts": 628318}
HTTP_ALERTS = {"ip_literal_host_count": 3, "suspicious_ua_count": 2, "periodic_post_count": 1, "basic_auth_count": 4}
RESPONSE_CODES = {"No Error": 5, "NO ERROR": 4, "NXDOMAIN": 2}
QUERY_TYPES = {"A": 5, "AAAA": 3, "locator": 1, "data": 2}
NOTICE_ALERTS = {"locator": 1, "data": 2}


def _technique(technique_id: str, disposition: str, note: str, evidence: list[str]) -> dict:
    return {
        "technique_id": technique_id,
        "technique_name": "Web Protocols",
        "tactic": "command-and-control",
        "confidence": 0.7,
        "evidence": evidence,
        "analytic_id": None,
        "data_components": ["Network Traffic Flow"],
        "limitations": ["Network evidence only."],
        "references": [],
        "disposition": disposition,
        "analyst_note": note,
    }


def _detector_data(*, oversized: bool) -> tuple[dict, dict]:
    """The same ATT&CK mapping and YARA results, padded past the part size when ``oversized``.

    The padding sits only in text privacy view withholds (analyst notes and rule metadata), so the
    whole and the split form must come out of privacy view identical.
    """
    # Non-ASCII text is six bytes a character in the canonical form, so these notes are saved as fragments.
    padding = " é" * 30_000 if oversized else ""
    attack_mapping = {
        "attack_version": "17",
        "mapping_schema_version": 2,
        "kill_chain_phase": "command-and-control",
        "overall_severity": "high",
        "tactics_summary": {"command-and-control": 2},
        "techniques": [
            _technique(
                "T1071.001", FREE_TEXT_DISPOSITION, TECHNIQUE_NOTE + padding, ["Beaconing detected with score 0.91"]
            ),
            _technique("T1041", "confirmed", "Second memo." + padding, ["Large upload to 203.0.113.10"]),
        ],
    }
    meta = {"description": RULE_DESCRIPTION, "severity": 3, CUSTOM_META_KEY: CUSTOM_META_VALUE}
    if oversized:
        meta |= {f"reference_{index}": "B" * 60_000 for index in range(3)}
    yara_results = {
        "scanned": 1,
        "matched": 1,
        "errors": 0,
        "rule_count": 4,
        "yara_available": True,
        "by_severity": {"high": 1},
        "results": [
            {
                "severity": "high",
                "has_matches": True,
                "file_hash": "",
                "matches": [
                    {
                        "rule_name": "Local_Beacon_Config",
                        "rule_tags": ["suspicious", "local"],
                        "strings": [{"offset": 12, "identifier": "$cfg", "data": "6265616b6f6e"}],
                        "meta": meta,
                    }
                ],
            }
        ],
    }
    assert all(capture_schema._TECHNIQUE(row) for row in attack_mapping["techniques"])
    assert all(capture_schema._YARA_MATCH(row) for row in yara_results["results"][0]["matches"])
    return attack_mapping, yara_results


def _saved(tmp_path, name: str, *, oversized: bool) -> dict:
    repo = CaseRepository(str(tmp_path / f"{name}.db"))
    repo.create_case(Case(id="case1", title="Case"))
    attack_mapping, yara_results = _detector_data(oversized=oversized)
    repo.save_analysis(
        Analysis(
            id=f"analysis-{name}",
            case_id="case1",
            pcap_path="sample.pcap",
            pcap_hash="abc123",
            analyzed_at=datetime(2026, 12, 10, tzinfo=UTC),
            attack_mapping=attack_mapping,
            yara_results=yara_results,
        )
    )
    # What comes back went through the storage codec.
    saved = repo.get_analysis(f"analysis-{name}")
    assert saved.attack_mapping == attack_mapping
    assert saved.yara_results == yara_results
    manifest, _, records = evidence_store.EvidenceStore(repo).prepare(saved)
    evidence = [
        EvidenceRecord.model_validate(json.loads(row[-1])).model_dump(mode="json")
        for row in records
        if row[2] == "evidence"
    ]
    return {
        "attack_mapping": saved.attack_mapping,
        "yara_results": saved.yara_results,
        "evidence": evidence,
        "warnings": manifest["warnings"],
    }


def _repro_data(*, oversized: bool) -> dict:
    """Detector sections holding the round-5 repros, padded past the part size when ``oversized``."""
    strings = [{"offset": 12, "identifier": "$cfg", "data": "6265616b6f6e"}]
    tactics = {"command-and-control": 1}
    if oversized:
        # Matched bytes push the match past the part size, so the store emits its ``meta`` block as one part.
        strings += [{"offset": 100 + index, "identifier": f"$pad{index}", "data": "00" * 30_000} for index in range(3)]
        # Count names that differ only in letter case, long enough for the store to save each count apart.
        for index in range(60):
            tactics[f"É{index:02d}" + "é" * 200] = index + 1
            tactics[f"é{index:02d}" + "é" * 200] = index + 2

    def match(name: str, tags: list[str], meta: dict, strings: list[dict]) -> dict:
        return {"rule_name": name, "rule_tags": tags, "strings": strings, "meta": meta}

    yara_results = {
        "scanned": 1,
        "matched": 1,
        "errors": 0,
        "rule_count": 2,
        "yara_available": True,
        "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "clean": 0},
        "warnings": ["job_deadline"],
        "results": [
            {
                "severity": "high",
                "has_matches": True,
                "file_hash": REPRO_SAMPLE_SHA256,
                "matches": [
                    match(REPRO_CASE_ID, [REPRO_SAMPLE_SHA256, "local"], REPRO_FRAGMENT_META, strings),
                    match("LocalRule", ["suspicious"], {"severity": 3}, strings[:1]),
                ],
            }
        ],
    }
    dns_analysis = {
        "total_records": 11,
        "records": 11,
        "unique_domains": 2,
        "query_types": QUERY_TYPES,
        "response_codes": RESPONSE_CODES,
        "alerts": {"dga_count": 0, "tunneling_count": 0, "fast_flux_count": 0},
    }
    attack_mapping = {
        "attack_version": "17",
        "mapping_schema_version": 2,
        "kill_chain_phase": "command-and-control",
        "overall_severity": "high",
        "tactics_summary": tactics,
        "techniques": [_technique("T1071.001", "confirmed", "", ["Beaconing detected with score 0.91"])],
    }
    features = {
        "http_analysis": {
            "ip_literal_hosts": [],
            "basic_auth": [],
            "suspicious_user_agents": [],
            "periodic_posts": [],
            "alerts": HTTP_ALERTS,
            "truncated": False,
        },
        "notice_analysis": {"notices": [], "findings": [], "alerts": NOTICE_ALERTS},
    }
    assert all(capture_schema._YARA_MATCH(row) for row in yara_results["results"][0]["matches"])
    for counts in (tactics, HTTP_ALERTS, RESPONSE_CODES, QUERY_TYPES, NOTICE_ALERTS, yara_results["by_severity"]):
        assert capture_schema._COUNT_MAP(counts)
    return {
        "yara_results": yara_results,
        "dns_analysis": dns_analysis,
        "attack_mapping": attack_mapping,
        "features": features,
    }


def _saved_repro(tmp_path, name: str, *, oversized: bool) -> dict:
    repo = CaseRepository(str(tmp_path / f"repro-{name}.db"))
    repo.create_case(Case(id=REPRO_CASE_ID, title="Case"))
    data = _repro_data(oversized=oversized)
    repo.save_analysis(
        Analysis(
            id=f"analysis-repro-{name}",
            case_id=REPRO_CASE_ID,
            pcap_path="sample.pcap",
            pcap_hash=REPRO_SAMPLE_SHA256,
            analyzed_at=datetime(2026, 12, 10, tzinfo=UTC),
            **data,
        )
    )
    saved = repo.get_analysis(f"analysis-repro-{name}")
    for key, value in data.items():
        assert getattr(saved, key) == value, key
    manifest, _, records = evidence_store.EvidenceStore(repo).prepare(saved)
    evidence = [
        EvidenceRecord.model_validate(json.loads(row[-1])).model_dump(mode="json")
        for row in records
        if row[2] == "evidence"
    ]
    return {
        "case_id": REPRO_CASE_ID,
        "sample_sha256": REPRO_SAMPLE_SHA256,
        "yara_results": saved.yara_results,
        "dns_analysis": saved.dns_analysis,
        "attack_mapping": saved.attack_mapping,
        "evidence": evidence,
        "warnings": manifest["warnings"],
    }


def _check_fixture(path: Path, built: dict) -> None:
    text = json.dumps(built, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if os.environ.get("UPDATE_PRIVACY_FIXTURE"):
        path.write_bytes(gzip.compress(text.encode(), compresslevel=9, mtime=0))
    assert json.loads(gzip.decompress(path.read_bytes())) == json.loads(text), (
        "web fixture is stale: rerun with UPDATE_PRIVACY_FIXTURE=1"
    )


def test_repro_fixture_is_what_the_evidence_store_writes(tmp_path):
    built = {
        "whole": _saved_repro(tmp_path, "whole", oversized=False),
        "split": _saved_repro(tmp_path, "split", oversized=True),
    }
    whole = {(row["type"], row["value"]): row["context"] for row in built["whole"]["evidence"]}
    assert built["whole"]["warnings"] == []
    # Whole count maps, two of them with counts filed under "locator" and "data".
    assert whole[("dns", "query_types")] == QUERY_TYPES
    assert whole[("dns", "response_codes")] == RESPONSE_CODES
    assert whole[("http", "alerts")] == HTTP_ALERTS
    assert whole[("notice", "alerts")] == NOTICE_ALERTS
    first = whole[("yara", "results")][0]["matches"][0]
    assert (first["rule_name"], first["rule_tags"][0], first["meta"]) == (
        REPRO_CASE_ID,
        REPRO_SAMPLE_SHA256,
        REPRO_FRAGMENT_META,
    )

    split = built["split"]["evidence"]
    assert "detector_evidence_chunked_with_locators" in built["split"]["warnings"]
    parts = {
        (row["type"], row["value"], row["context"]["locator"]): row["context"]["data"]
        for row in split
        if isinstance(row["context"], dict) and isinstance(row["context"].get("locator"), str)
    }
    # The metadata block is one part: an object that looks like the store's own text fragment.
    assert parts[("yara", "results", "/0/matches/0/meta")] == REPRO_FRAGMENT_META
    assert parts[("yara", "results", "/0/matches/0/rule_name")] == REPRO_CASE_ID
    assert parts[("yara", "results", "/0/matches/0/rule_tags")] == [REPRO_SAMPLE_SHA256, "local"]
    # Each count of the oversized map is a part addressed by its name.
    tactic_parts = {key[2]: value for key, value in parts.items() if key[:2] == ("attack_mapping", "tactics_summary")}
    assert len(tactic_parts) == 121
    assert sum(tactic_parts.values()) == sum(built["split"]["attack_mapping"]["tactics_summary"].values())
    # The small count maps stay whole beside the split sections.
    by_key = {(row["type"], row["value"]): row["context"] for row in split}
    assert by_key[("dns", "query_types")] == QUERY_TYPES
    assert by_key[("notice", "alerts")] == NOTICE_ALERTS
    _check_fixture(REPRO_FIXTURE, built)


# Follow-up repro: a longer rule name and tag that hold the case ID and the sample hash between other
# identifier characters, where the ordinary patterns' word boundary does not fall.
YARA_IDS_FIXTURE = FIXTURE.with_name("saved-evidence-yara-ids.json.gz")
QUALIFIED_RULE_NAME = f"Review_{REPRO_CASE_ID}_Beacon"
QUALIFIED_TAG = f"sample_{REPRO_SAMPLE_SHA256}"
QUALIFIED_STRING = f"$cfg_{REPRO_CASE_ID}"


def _saved_yara_ids(tmp_path, name: str, *, oversized: bool) -> dict:
    strings = [{"offset": 12, "identifier": QUALIFIED_STRING, "data": "6265616b6f6e"}]
    if oversized:
        # Matched bytes push the match past the part size, so its name and tags are saved as parts.
        strings += [{"offset": 100 + index, "identifier": f"$pad{index}", "data": "00" * 30_000} for index in range(3)]
    yara_results = {
        "scanned": 1,
        "matched": 1,
        "errors": 0,
        "rule_count": 2,
        "yara_available": True,
        "by_severity": {"high": 1},
        "results": [
            {
                "severity": "high",
                "has_matches": True,
                "file_hash": REPRO_SAMPLE_SHA256,
                "matches": [
                    {
                        "rule_name": QUALIFIED_RULE_NAME,
                        "rule_tags": [QUALIFIED_TAG, "local"],
                        "strings": strings,
                        "meta": {},
                    },
                    {"rule_name": "LocalRule", "rule_tags": ["suspicious"], "strings": strings[:1], "meta": {}},
                ],
            }
        ],
    }
    assert all(capture_schema._YARA_MATCH(row) for row in yara_results["results"][0]["matches"])
    repo = CaseRepository(str(tmp_path / f"yara-ids-{name}.db"))
    repo.create_case(Case(id=REPRO_CASE_ID, title="Case"))
    repo.save_analysis(
        Analysis(
            id=f"analysis-yara-ids-{name}",
            case_id=REPRO_CASE_ID,
            pcap_path="sample.pcap",
            pcap_hash=REPRO_SAMPLE_SHA256,
            analyzed_at=datetime(2026, 12, 10, tzinfo=UTC),
            yara_results=yara_results,
        )
    )
    saved = repo.get_analysis(f"analysis-yara-ids-{name}")
    assert saved.yara_results == yara_results
    manifest, _, records = evidence_store.EvidenceStore(repo).prepare(saved)
    evidence = [
        EvidenceRecord.model_validate(json.loads(row[-1])).model_dump(mode="json")
        for row in records
        if row[2] == "evidence"
    ]
    return {
        "case_id": REPRO_CASE_ID,
        "sample_sha256": REPRO_SAMPLE_SHA256,
        "yara_results": saved.yara_results,
        "evidence": evidence,
        "warnings": manifest["warnings"],
    }


def test_yara_ids_fixture_is_what_the_evidence_store_writes(tmp_path):
    built = {
        "whole": _saved_yara_ids(tmp_path, "whole", oversized=False),
        "split": _saved_yara_ids(tmp_path, "split", oversized=True),
    }
    assert built["whole"]["warnings"] == []
    whole = {(row["type"], row["value"]): row["context"] for row in built["whole"]["evidence"]}
    first = whole[("yara", "results")][0]["matches"][0]
    assert (first["rule_name"], first["rule_tags"][0], first["strings"][0]["identifier"]) == (
        QUALIFIED_RULE_NAME,
        QUALIFIED_TAG,
        QUALIFIED_STRING,
    )

    assert "detector_evidence_chunked_with_locators" in built["split"]["warnings"]
    parts = {
        row["context"]["locator"]: row["context"]["data"]
        for row in built["split"]["evidence"]
        if row["type"] == "yara" and isinstance(row["context"], dict) and isinstance(row["context"].get("locator"), str)
    }
    # The rule name and tags are parts of their own.
    assert parts["/0/matches/0/rule_name"] == QUALIFIED_RULE_NAME
    assert parts["/0/matches/0/rule_tags"] == [QUALIFIED_TAG, "local"]
    _check_fixture(YARA_IDS_FIXTURE, built)


# Identifier-boundary repros: the case ID and file hashes joined to other text by underscores or
# letters, in every kind of string privacy view shows (the scoped review's two findings and its table).
IDENTIFIERS_FIXTURE = FIXTURE.with_name("saved-evidence-identifiers.json.gz")
SAMPLE_MD5 = "e7d705a3286e19ea42f587b344ee6865"
SAMPLE_SHA1 = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
SECOND_SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
# The MD5 of the second file, which no saved field holds: only a rule tag repeats it.
UNLISTED_MD5 = "c4ca4238a0b923820dcc509a6f75849b"
# A rule author's own `case_id` metadata. It is not the application's case ID, and it sits inside that MD5.
META_CASE_ID = UNLISTED_MD5[12:20]
JOINED_RULE_NAME = f"Review_{REPRO_CASE_ID}_Beacon"
JOINED_TAGS = [UNLISTED_MD5, f"sha256{SECOND_SHA256}", f"t_{SAMPLE_SHA1}_u", f"ref_{META_CASE_ID}"]
NOTICE_MSG = f"upload_{REPRO_CASE_ID}_{REPRO_SAMPLE_SHA256}_done"
IOC_CONTEXT = f"seen_in_{REPRO_CASE_ID}_sample_{REPRO_SAMPLE_SHA256}"
QUERIED_DOMAIN = f"x_{REPRO_CASE_ID}_y.example.test"
GLUED_QUERY_TYPES = {"A": 5, f"x{SAMPLE_MD5}": 7, f"_{SAMPLE_MD5}": 2}


def _identifier_data(*, oversized: bool, reverse: bool) -> dict:
    strings = [{"offset": 12, "identifier": "$cfg", "data": "6265616b6f6e"}]
    if oversized:
        # Matched bytes push each match past the part size, so its name and tags are saved as parts.
        strings += [{"offset": 100 + index, "identifier": f"$pad{index}", "data": "00" * 30_000} for index in range(3)]
    # One rule that matched both files. Its second tag names the second file's digest after a label.
    match = {
        "rule_name": JOINED_RULE_NAME,
        "rule_tags": JOINED_TAGS,
        "strings": strings,
        "meta": {"case_id": META_CASE_ID, "description": "Benign local rule"},
    }
    results = [
        {"severity": "high", "has_matches": True, "file_hash": digest, "src_ip": "203.0.113.7", "matches": [match]}
        for digest in (REPRO_SAMPLE_SHA256, SECOND_SHA256)
    ]
    yara_results = {
        "scanned": 2,
        "matched": 2,
        "errors": 0,
        "rule_count": 1,
        "yara_available": True,
        "by_severity": {"high": 2},
        "results": results[::-1] if reverse else results,
    }
    notice = {
        "src": "10.0.0.5",
        "dst": "203.0.113.7",
        "note": "Custom::Sample_Transfer",
        "severity": "high",
        "role": "",
        "subject": "",
        "uid": "CAbc123def456",
        "proto": "tcp",
        "msg": NOTICE_MSG,
        "ts": 1_700_000_000.0,
        "count": 1,
        "evidence": [],
        "evidence_sampled": False,
    }
    padding = [notice | {"note": "Custom::Padding", "msg": "é" * 30_000}] if oversized else []
    features = {
        "notice_analysis": {"notices": [notice, *padding], "findings": [notice], "alerts": {"high": 1}},
        "zeek_file_hashes": [
            {
                "fuid": "FqT1example",
                "mime_type": "application/octet-stream",
                "source": "HTTP",
                "filename": "payload.bin",
                "md5": SAMPLE_MD5,
                "sha1": SAMPLE_SHA1,
                "sha256": REPRO_SAMPLE_SHA256,
                "hash": REPRO_SAMPLE_SHA256,
                "fuids": ["FqT1example"],
                "conn_uids": ["CAbc123def456"],
                "tx_hosts": ["203.0.113.7"],
                "rx_hosts": ["10.0.0.5"],
                "evidence": [],
                "evidence_sampled": False,
            }
        ],
    }
    dns_analysis = {
        "total_records": 14,
        "records": 14,
        "unique_domains": 1,
        "top_queried": [{"domain": QUERIED_DOMAIN, "count": 9}],
        "query_types": GLUED_QUERY_TYPES,
        "alerts": {"dga_count": 0, "tunneling_count": 0, "fast_flux_count": 0},
    }
    assert all(capture_schema._YARA_MATCH(row) for result in results for row in result["matches"])
    assert all(capture_schema._notice_finding(row) for row in features["notice_analysis"]["notices"])
    assert capture_schema._COUNT_MAP(GLUED_QUERY_TYPES)
    return {"yara_results": yara_results, "dns_analysis": dns_analysis, "features": features}


def _saved_identifiers(tmp_path, name: str, *, oversized: bool = False, reverse: bool = False) -> dict:
    data = _identifier_data(oversized=oversized, reverse=reverse)
    # The findings the repository's own detector adapters write for these sections.
    findings, _ = run_detectors(
        DetectionContext(features=data["features"], dns=data["dns_analysis"], yara=data["yara_results"])
    )
    repo = CaseRepository(str(tmp_path / f"identifiers-{name}.db"))
    repo.create_case(Case(id=REPRO_CASE_ID, title="Case"))
    repo.save_analysis(
        Analysis(
            id=f"analysis-identifiers-{name}",
            case_id=REPRO_CASE_ID,
            pcap_path="sample.pcap",
            pcap_hash=REPRO_SAMPLE_SHA256,
            analyzed_at=datetime(2026, 12, 10, tzinfo=UTC),
            findings=findings,
            iocs=[
                IOC(ioc_type=IOCType.DOMAIN, value="files.example.test", context=IOC_CONTEXT, severity=Severity.HIGH)
            ],
            **data,
        )
    )
    saved = repo.get_analysis(f"analysis-identifiers-{name}")
    for key, value in data.items():
        assert getattr(saved, key) == value, key
    manifest, _, records = evidence_store.EvidenceStore(repo).prepare(saved)
    evidence = [
        EvidenceRecord.model_validate(json.loads(row[-1])).model_dump(mode="json")
        for row in records
        if row[2] == "evidence"
    ]
    return {
        "case_id": REPRO_CASE_ID,
        "sample_sha256": REPRO_SAMPLE_SHA256,
        "sample_sha1": SAMPLE_SHA1,
        "sample_md5": SAMPLE_MD5,
        "second_sha256": SECOND_SHA256,
        "unlisted_md5": UNLISTED_MD5,
        "meta_case_id": META_CASE_ID,
        "yara_results": saved.yara_results,
        "dns_analysis": saved.dns_analysis,
        "findings": [finding.to_dict() for finding in saved.findings],
        "evidence": evidence,
        "warnings": manifest["warnings"],
    }


def test_identifiers_fixture_is_what_the_evidence_store_writes(tmp_path):
    built = {
        "whole": _saved_identifiers(tmp_path, "whole"),
        "split": _saved_identifiers(tmp_path, "split", oversized=True),
        # The same scan with the second file listed first.
        "reversed": _saved_identifiers(tmp_path, "reversed", reverse=True),
    }
    for name in ("whole", "reversed"):
        assert built[name]["warnings"] == []
    whole = {(row["type"], row["value"]): row["context"] for row in built["whole"]["evidence"]}
    assert [row["file_hash"] for row in whole[("yara", "results")]] == [REPRO_SAMPLE_SHA256, SECOND_SHA256]
    assert whole[("yara", "results")][0]["matches"][0]["rule_tags"] == JOINED_TAGS
    assert whole[("yara", "results")][0]["matches"][0]["meta"]["case_id"] == META_CASE_ID
    assert whole[("notice", "notices")][0]["msg"] == NOTICE_MSG
    assert whole[("dns", "top_queried")] == [{"domain": QUERIED_DOMAIN, "count": 9}]
    assert whole[("dns", "query_types")] == GLUED_QUERY_TYPES
    assert whole[("files", "records")][0]["md5"] == SAMPLE_MD5
    assert whole[("domain", "files.example.test")] == IOC_CONTEXT
    # A file hash is an indicator row of its own, as for a carved file.
    assert ("hash", SAMPLE_SHA1) in whole
    reversed_rows = {(row["type"], row["value"]): row["context"] for row in built["reversed"]["evidence"]}
    assert [row["file_hash"] for row in reversed_rows[("yara", "results")]] == [SECOND_SHA256, REPRO_SAMPLE_SHA256]

    # The detector adapters copied the rule name and the notice message into finding text.
    by_detector = {row["detector"]: row for row in built["whole"]["findings"]}
    assert JOINED_RULE_NAME in by_detector["yara"]["title"] and JOINED_RULE_NAME in by_detector["yara"]["summary"]
    assert by_detector["notice"]["summary"] == NOTICE_MSG

    assert "detector_evidence_chunked_with_locators" in built["split"]["warnings"]
    parts = {
        (row["type"], row["value"], row["context"]["locator"]): row["context"]["data"]
        for row in built["split"]["evidence"]
        if isinstance(row["context"], dict) and isinstance(row["context"].get("locator"), str)
    }
    assert parts[("yara", "results", "/0/matches/0/rule_name")] == JOINED_RULE_NAME
    assert parts[("yara", "results", "/0/matches/0/rule_tags")] == JOINED_TAGS
    assert parts[("yara", "results", "/1/file_hash")] == SECOND_SHA256
    assert parts[("notice", "notices", "/0")]["msg"] == NOTICE_MSG
    _check_fixture(IDENTIFIERS_FIXTURE, built)


# Round-2 identifier repros: a two-character case ID, two cases whose IDs differ only in letter case, a
# software version that looks like an address, and a hash the Dashboard holds only in its own IOC row.
IDENTIFIERS_R2_FIXTURE = FIXTURE.with_name("saved-evidence-identifiers-r2.json.gz")
SHORT_CASE_ID = "c7"
LOWER_CASE_ID, UPPER_CASE_ID = "abcd12ef", "ABCD12EF"
SDK_USER_AGENT = "SDK_8.0.405.17_x64"
# The carved file the rule matched and the capture have hashes of their own; the sample's SHA-256 is an
# indicator, and the carved file's bytes hold it between other bytes.
CARVED_SHA256 = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
CAPTURE_SHA256 = "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"
MATCHED_BYTES = "00" * 40 + REPRO_SAMPLE_SHA256 + "ff" * 40
HASH_IOC_CONTEXT = f"sha256{REPRO_SAMPLE_SHA256}"
# A tag that holds the two-character ID's letters inside an ordinary word.
ORDINARY_TAG = "doc7x"


def _saved_identifiers_r2(repo: CaseRepository, case_id: str, *, oversized: bool = False) -> dict:
    from app.web.state import _evidence_rows

    strings = [{"offset": 12, "identifier": "$cfg", "data": MATCHED_BYTES}]
    if oversized:
        strings += [{"offset": 100 + index, "identifier": f"$pad{index}", "data": "00" * 30_000} for index in range(3)]
    match = {"rule_name": f"Beacon_{case_id}_Sample", "rule_tags": [ORDINARY_TAG], "strings": strings, "meta": {}}
    yara_results = {
        "scanned": 1,
        "matched": 1,
        "errors": 0,
        "rule_count": 1,
        "yara_available": True,
        "by_severity": {"high": 1},
        "results": [{"severity": "high", "has_matches": True, "file_hash": CARVED_SHA256, "matches": [match]}],
    }
    user_agent = {
        "src": "10.0.0.5",
        "dst": "203.0.113.7",
        "host": "files.example.test",
        "uid": "CAbc123def456",
        "uri": "/update",
        "user_agent": SDK_USER_AGENT,
        "reason": "rare",
        "count": 3,
        "evidence": [],
        "evidence_sampled": False,
    }
    features = {
        "http_analysis": {
            "ip_literal_hosts": [],
            "basic_auth": [],
            "suspicious_user_agents": [user_agent],
            "periodic_posts": [],
            "alerts": HTTP_ALERTS,
            "truncated": False,
        }
    }
    assert capture_schema._YARA_MATCH(match)
    assert capture_schema._HTTP_FINDINGS["suspicious_user_agents"](user_agent)
    if repo.get_case(case_id) is None:
        repo.create_case(Case(id=case_id, title="Case"))
    analysis_id = f"analysis-r2-{case_id}-{'split' if oversized else 'whole'}"
    repo.save_analysis(
        Analysis(
            id=analysis_id,
            case_id=case_id,
            pcap_path="sample.pcap",
            pcap_hash=CAPTURE_SHA256,
            analyzed_at=datetime(2026, 12, 10, tzinfo=UTC),
            iocs=[
                IOC(ioc_type=IOCType.HASH, value=REPRO_SAMPLE_SHA256, context=HASH_IOC_CONTEXT, severity=Severity.HIGH)
            ],
            yara_results=yara_results,
            features=features,
        )
    )
    saved = repo.get_analysis(analysis_id)
    assert saved.case_id == case_id
    assert saved.yara_results == yara_results
    assert saved.features == features
    manifest, _, records = evidence_store.EvidenceStore(repo).prepare(saved)
    evidence = [
        EvidenceRecord.model_validate(json.loads(row[-1])).model_dump(mode="json")
        for row in records
        if row[2] == "evidence"
    ]
    return {
        "case_id": saved.case_id,
        "sample_sha256": REPRO_SAMPLE_SHA256,
        "carved_sha256": CARVED_SHA256,
        "user_agent": SDK_USER_AGENT,
        "yara_results": saved.yara_results,
        # The rows the production Dashboard builder writes for this analysis.
        "dashboard_evidence": _evidence_rows(saved),
        "evidence": evidence,
        "warnings": manifest["warnings"],
    }


def test_identifiers_r2_fixture_is_what_the_evidence_store_writes(tmp_path):
    # One database: the case store keeps a two-character ID and two IDs that differ only in letter case.
    repo = CaseRepository(str(tmp_path / "identifiers-r2.db"))
    built = {
        "short": _saved_identifiers_r2(repo, SHORT_CASE_ID),
        "short_split": _saved_identifiers_r2(repo, SHORT_CASE_ID, oversized=True),
        "lower": _saved_identifiers_r2(repo, LOWER_CASE_ID),
        "upper": _saved_identifiers_r2(repo, UPPER_CASE_ID),
    }
    assert [built[name]["case_id"] for name in built] == [SHORT_CASE_ID, SHORT_CASE_ID, LOWER_CASE_ID, UPPER_CASE_ID]
    assert {case.id for case in repo.list_cases()} == {SHORT_CASE_ID, LOWER_CASE_ID, UPPER_CASE_ID}
    for name in ("short", "lower", "upper"):
        assert built[name]["warnings"] == []
    whole = {(row["type"], row["value"]): row["context"] for row in built["short"]["evidence"]}
    [match] = whole[("yara", "results")][0]["matches"]
    assert (match["rule_name"], match["rule_tags"], match["strings"][0]["data"]) == (
        "Beacon_c7_Sample",
        [ORDINARY_TAG],
        MATCHED_BYTES,
    )
    assert whole[("http", "suspicious_user_agents")][0]["user_agent"] == SDK_USER_AGENT
    # The evidence API names the indicator type "hash"; the Dashboard builder labels the same row "Hash".
    assert whole[("hash", REPRO_SAMPLE_SHA256)] == HASH_IOC_CONTEXT
    [hash_row] = [row for row in built["short"]["dashboard_evidence"] if row["value"] == REPRO_SAMPLE_SHA256]
    assert (hash_row["type"], hash_row["context"]) == ("Hash", HASH_IOC_CONTEXT)
    # No file-hash field of the scan holds the sample's digest: only the matched bytes do.
    assert built["short"]["yara_results"]["results"][0]["file_hash"] == CARVED_SHA256

    assert "detector_evidence_chunked_with_locators" in built["short_split"]["warnings"]
    parts = {
        row["context"]["locator"]: row["context"]["data"]
        for row in built["short_split"]["evidence"]
        if row["type"] == "yara" and isinstance(row["context"], dict) and isinstance(row["context"].get("locator"), str)
    }
    assert parts["/0/matches/0/rule_name"] == "Beacon_c7_Sample"
    assert built["upper"]["yara_results"]["results"][0]["matches"][0]["rule_name"] == "Beacon_ABCD12EF_Sample"
    _check_fixture(IDENTIFIERS_R2_FIXTURE, built)


def build(tmp_path) -> dict:
    return {
        "whole": _saved(tmp_path, "whole", oversized=False),
        "split": _saved(tmp_path, "split", oversized=True),
    }


def test_saved_evidence_fixture_is_what_the_evidence_store_writes(tmp_path):
    built = build(tmp_path)
    whole, split = built["whole"]["evidence"], built["split"]["evidence"]

    # Whole: one record per section key, with the detector value as its context.
    assert built["whole"]["warnings"] == []
    whole_contexts = {(row["type"], row["value"]): row["context"] for row in whole}
    assert whole_contexts[("attack_mapping", "techniques")][0]["disposition"] == FREE_TEXT_DISPOSITION
    assert whole_contexts[("yara", "results")][0]["matches"][0]["meta"][CUSTOM_META_KEY] == CUSTOM_META_VALUE

    # Split: the same values saved in parts addressed by JSON Pointer.
    assert "detector_evidence_chunked_with_locators" in built["split"]["warnings"]
    parts = {
        (row["type"], row["context"]["locator"]): row["context"]["data"]
        for row in split
        if isinstance(row["context"], dict) and "locator" in row["context"]
    }
    assert parts[("attack_mapping", "/0/disposition")] == FREE_TEXT_DISPOSITION
    assert parts[("attack_mapping", "/1/disposition")] == "confirmed"
    assert parts[("yara", "/0/matches/0/meta/handover~1site 43.60, 1.44")] == CUSTOM_META_VALUE
    assert parts[("yara", "/0/matches/0/meta/description")] == RULE_DESCRIPTION
    fragments = [
        row["context"]["data"]
        for row in split
        if row["type"] == "attack_mapping"
        and isinstance(row["context"], dict)
        and row["context"].get("locator") == "/0/analyst_note"
    ]
    assert len(fragments) > 1
    assert fragments[0]["text_fragment"].startswith(TECHNIQUE_NOTE)
    assert all(len(evidence_store.canonical(row["context"]).encode()) <= PART_BYTES + 64 for row in split)

    _check_fixture(FIXTURE, built)
