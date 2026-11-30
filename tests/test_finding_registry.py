"""Versioned finding, detector, and persistence contracts."""

from __future__ import annotations

import json
import subprocess
import sys
from contextlib import closing
from dataclasses import replace

import pytest

from app.database.models import Analysis, Case
from app.database.repository import CaseRepository


def test_finding_id_is_stable_and_blob_upgrades_legacy_rows():
    from app.contracts.blobs import decode_blob, encode_blob
    from app.contracts.findings import EvidenceRef, Finding

    evidence = EvidenceRef(
        source="zeek:dns.log", uid="C123", frames=[4, 5], t0=12.0, t1=13.0, src="10.0.0.1", dst="192.0.2.1"
    )
    first = Finding.create(
        detector="dns_dga",
        detector_version="1",
        key={"domain": "example.test"},
        category="dns",
        severity="high",
        confidence=0.81,
        title="Generated domain",
        summary="High DGA score",
        entities={"domains": ["example.test"]},
        evidence_refs=[evidence],
    )
    updated = Finding.create(
        detector="dns_dga",
        detector_version="2",
        key={"domain": "example.test"},
        category="dns",
        severity="medium",
        confidence=0.73,
        title="Updated title",
        summary="Updated explanation",
        entities={"domains": ["example.test"]},
    )
    assert first.id == updated.id
    assert Finding.from_dict(first.to_dict()) == first
    legacy = first.to_dict() | {"schema_version": 0}
    assert Finding.from_dict(decode_blob("findings", encode_blob("findings", [legacy]))[0]).id == first.id
    with pytest.raises(ValueError, match="version"):
        Finding.from_dict(first.to_dict() | {"schema_version": 99})


def test_registry_covers_saved_stage_outputs_and_finalizer_persists_metadata(tmp_path):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.detectors.registry import registered_detectors
    from app.services.analysis import finalize_analysis

    names = set(registered_detectors())
    assert {
        "dns_dga",
        "dns_tunnel",
        "dns_fast_flux",
        "beacon",
        "tls_cert_alerts",
        "ja3",
        "flow_exfil",
        "yara",
        "osint_reputation",
        "correlation",
        "notice",
        "files",
        "http",
    } <= names
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="registry"))
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="sample.pcap",
        pcap_hash="a" * 64,
        packet_count=5,
        features={"flows": [], "artifacts": {"ips": ["8.8.8.8"], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis={
            "dga_detections": [{"domain": "xkqjzvbnmwpl.test", "score": 0.9, "is_dga": True, "reason": "random"}]
        },
        tls_analysis=None,
        beacon_records=[],
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["dns_analysis"],
        warnings=[],
        duration_seconds=1.0,
        report="",
        provenance=None,
        rdns_map={},
    )
    saved = finalize_analysis(source, repo=repo)
    reopened = repo.get_analysis(saved.id)
    assert any(f.detector == "dns_dga" for f in reopened.findings)
    assert reopened.detector_versions["dns_dga"]
    assert len(reopened.detection_profile_hash) == 64
    assert reopened.findings == saved.findings


def test_ja3_pair_from_saved_evidence_reaches_attack_mapping(tmp_path):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="paired TLS"))
    row = {
        "src": "10.0.0.5",
        "dst": "93.184.216.34",
        "ja3": "72a589da586844d7f0818ce684948eea",
        "ja3s": "b742b407517bac9536a77a7b0fee28e9",
    }
    saved = finalize_analysis(
        FinalizationInput(
            case_id=case_id,
            pcap_path="sample.pcap",
            pcap_hash="b" * 64,
            packet_count=1,
            features={"flows": [], "artifacts": {"ips": [row["src"], row["dst"]], "domains": [], "ja3": []}},
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            beacon_records=[],
            zeek_tables={},
            zeek_log_paths={},
            ja3=Ja3Evidence(records=[row], summary={}, coverage="complete"),
            carved_items=[],
            stages_run=["zeek"],
            warnings=[],
            duration_seconds=1.0,
            report="",
            provenance=None,
            rdns_map={},
        ),
        repo=repo,
    )
    assert {"ja3": row["ja3"], "ja3s": row["ja3s"]} in saved.features["artifacts"]["ja3"]
    assert any(f.detector == "ja3" and "Cobalt Strike" in f.summary for f in saved.findings)
    assert any(t.get("technique_id") == "T1071.001" for t in saved.attack_mapping.get("techniques", []))

    from app.web.state import _evidence_rows

    for analysis in (saved, replace(saved, id="without-iocs", iocs=[])):
        repo.save_analysis(analysis)
        with repo._get_conn() as conn:
            records = conn.execute(
                "SELECT record FROM evidence_records WHERE analysis_id=? AND type='ja3'",
                (analysis.id,),
            ).fetchall()
        evidence = [json.loads(record[0]) for record in records]
        assert len(evidence) == 1
        assert evidence[0]["value"] == row["ja3"]
        assert row["ja3s"] in evidence[0]["context"]
        preview = [item for item in _evidence_rows(analysis) if item["type"] == "JA3"]
        assert len(preview) == 1
        assert preview[0]["value"] == row["ja3"]
        assert row["ja3s"] in preview[0]["context"]


def test_ja3_database_evidence_imports_leave_pipeline_unloaded():
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import app.database.analysis_store; import app.database.evidence_store; "
            "assert 'app.pipeline.ja3' not in sys.modules",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_empty_finding_metadata_does_not_add_bootstrap_blob_reads(tmp_path, monkeypatch):
    from app.database import analysis_store
    from app.web.state import build_workbench_state

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="Capture without findings"))
    analysis = Analysis(case_id=case_id, pcap_path="sample.pcap", features={"flows": [], "artifacts": {}})
    repo.save_analysis(analysis)
    with closing(repo._get_conn()) as conn:
        row = conn.execute(
            "SELECT findings_json, detector_versions_json FROM analyses WHERE id=?", (analysis.id,)
        ).fetchone()
    assert tuple(row) == (None, None)

    decode = analysis_store.decode_blob

    def check_decode(kind, value):
        if kind in {"findings", "detector_versions"}:
            assert value is None
        return decode(kind, value)

    monkeypatch.setattr(analysis_store, "decode_blob", check_decode)
    assert build_workbench_state(repo)["active_analysis_id"] == analysis.id


def test_zeek_adapters_use_authoritative_detector_outputs():
    from app.detectors.registry import DetectionContext, run_detectors
    from app.pipeline.http_analysis import analyze_http
    from app.pipeline.zeek import load_zeek_any
    from app.pipeline.zeek_files import extract_file_hashes
    from app.pipeline.zeek_notice import analyze_notices
    from tests.corpus.harness import CORPUS_ROOT

    def table(relative_path):
        return load_zeek_any(str(CORPUS_ROOT / relative_path))

    notice = analyze_notices(table("malicious/zeek_port_scan/notice.log"))
    files = extract_file_hashes(table("malicious/malware_upload/files.log"))["files"]
    http = analyze_http(table("malicious/http_cleartext_c2/http.log"))
    findings, _ = run_detectors(
        DetectionContext(features={"notice_analysis": notice, "zeek_file_hashes": files, "http_analysis": http})
    )
    notices = [finding for finding in findings if finding.detector == "notice"]
    assert [(finding.severity, finding.evidence_refs[0].uid) for finding in notices] == [
        (record["severity"], record["uid"] or None) for record in notice["findings"]
    ]
    (file_finding,) = [finding for finding in findings if finding.detector == "files"]
    assert file_finding.entities["hashes"] == [files[0][algorithm] for algorithm in ("sha256", "sha1", "md5")]
    assert len([finding for finding in findings if finding.detector == "http"]) == sum(http["alerts"].values())
    assert any(finding.title == "Periodic HTTP POST" for finding in findings)
    assert not any("example-user" in finding.summary for finding in findings)
