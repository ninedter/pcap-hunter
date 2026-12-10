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
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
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
