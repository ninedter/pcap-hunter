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

    text = json.dumps(built, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if os.environ.get("UPDATE_PRIVACY_FIXTURE"):
        FIXTURE.write_bytes(gzip.compress(text.encode(), compresslevel=9, mtime=0))
    assert json.loads(gzip.decompress(FIXTURE.read_bytes())) == json.loads(text), (
        "web fixture is stale: rerun with UPDATE_PRIVACY_FIXTURE=1"
    )
