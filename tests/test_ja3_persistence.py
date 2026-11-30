"""Full derived JA3 evidence survives cleanup of the source Zeek run directory."""

from __future__ import annotations

import builtins
import json
import shutil

import pandas as pd
import pytest
import streamlit as st

from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.ui.cases_tab import restore_analyses_to_session


def _ssl_log(path, src: str, ja3: str) -> str:
    path.mkdir(parents=True)
    log = path / "ssl.log"
    log.write_text(
        json.dumps(
            {
                "uid": "Cja3partial",
                "id.orig_h": src,
                "id.resp_h": "8.8.8.8",
                "id.orig_p": 54321,
                "id.resp_p": 443,
                "ja3": ja3,
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
                "server_name": "example.com",
                "version": "TLSv12",
                "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            }
        )
        + "\n"
    )
    return str(log)


def test_derive_ja3_retains_full_rows_and_distinguishes_coverage(tmp_path):
    from app.pipeline.ja3 import derive_ja3_evidence

    log_path = _ssl_log(tmp_path / "zeek", "10.0.0.1", "72a589da586844d7f0818ce684948eea")
    evidence = derive_ja3_evidence({"ssl.log": log_path})

    assert evidence.coverage == "complete"
    assert evidence.records[0]["src"] == "10.0.0.1"
    assert evidence.records[0]["dst"] == "8.8.8.8"
    assert evidence.records[0]["server_name"] == "example.com"
    assert evidence.summary["total_tls_sessions"] == 1
    assert derive_ja3_evidence({}).coverage == "not_run"
    assert derive_ja3_evidence({"ssl.log": str(tmp_path / "missing.log")}).coverage == "unavailable"

    (tmp_path / "empty.log").write_text('{"id.orig_h":"10.0.0.2","server_name":"example.org"}\n')
    empty = derive_ja3_evidence({"ssl.log": str(tmp_path / "empty.log")})
    assert empty.coverage == "complete"
    assert empty.records == []
    assert empty.summary["total_tls_sessions"] == 0


def test_derive_ja3_marks_corrupt_existing_log_unavailable_with_warning(tmp_path, caplog):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = tmp_path / "ssl.log"
    log.write_text("{broken json\n")

    evidence = derive_ja3_evidence({"ssl.log": str(log)})

    assert evidence.coverage == "unavailable"
    assert evidence.records == []
    assert evidence.summary == {}
    assert "JA3" in caplog.text


def test_derive_ja3_does_not_call_partly_corrupt_json_complete(tmp_path):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = _ssl_log(tmp_path / "zeek", "10.0.0.1", "72a589da586844d7f0818ce684948eea")
    with open(log, "a", encoding="utf-8") as output:
        output.write("{broken json\n")

    evidence = derive_ja3_evidence({"ssl.log": log})

    assert evidence.coverage == "unavailable"
    assert [row["ja3"] for row in evidence.records] == ["72a589da586844d7f0818ce684948eea"]
    assert [row["uid"] for row in evidence.records] == ["Cja3partial"]
    assert evidence.summary["total_tls_sessions"] == 1


@pytest.mark.parametrize(
    "contents",
    [
        "bad line\n#fields\tts\tja3\n1700000000\t-\n",
        "#fields\tts\tja3\n1700000000\t-\textra\n",
        "#fields ts ja3\n1700000000\t-\n",
    ],
)
def test_derive_ja3_rejects_malformed_zeek_tsv(tmp_path, contents):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = tmp_path / "ssl.log"
    log.write_text(contents)
    assert derive_ja3_evidence({"ssl.log": str(log)}).coverage == "unavailable"


def test_derive_ja3_accepts_valid_ascii_log_with_no_fingerprint(tmp_path):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = tmp_path / "ssl.log"
    log.write_text("#fields\tts\tja3\tja3s\n1700000000\t-\t-\n")

    evidence = derive_ja3_evidence({"ssl.log": str(log)})

    assert evidence.coverage == "complete"
    assert evidence.records == []
    assert evidence.summary["total_tls_sessions"] == 0


def test_derive_ja3_marks_unreadable_existing_log_unavailable_with_warning(tmp_path, monkeypatch, caplog):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = tmp_path / "ssl.log"
    log.write_text('{"ja3":"72a589da586844d7f0818ce684948eea"}\n')
    original_open = builtins.open

    def denied_open(path, *args, **kwargs):
        if str(path) == str(log):
            raise PermissionError("test denied read")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", denied_open)
    evidence = derive_ja3_evidence({"ssl.log": str(log)})

    assert evidence.coverage == "unavailable"
    assert evidence.records == []
    assert evidence.summary == {}
    assert "JA3" in caplog.text


def test_derive_ja3_marks_log_removed_after_stat_unavailable(tmp_path, monkeypatch):
    from app.pipeline.ja3 import derive_ja3_evidence

    log = tmp_path / "ssl.log"
    log.write_text('{"ja3":"72a589da586844d7f0818ce684948eea"}\n')
    original_open = builtins.open

    def removed_open(path, *args, **kwargs):
        if str(path) == str(log):
            log.unlink()
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", removed_open)

    evidence = derive_ja3_evidence({"ssl.log": str(log)})

    assert evidence.coverage == "unavailable"
    assert evidence.records == []


def test_single_and_batch_restore_read_saved_ja3_after_pruning(tmp_path):
    from app.pipeline.ja3 import derive_ja3_evidence

    st.session_state.clear()
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="JA3 restore"))
    saved = []
    for index, ja3 in enumerate(("72a589da586844d7f0818ce684948eea", "51c64c77e60f3980eea90869b68c58a8")):
        run_dir = tmp_path / f"zeek_{index}"
        log_path = _ssl_log(run_dir, f"10.0.0.{index + 1}", ja3)
        evidence = derive_ja3_evidence({"ssl.log": log_path})
        analysis = Analysis(
            case_id=case_id,
            pcap_path=f"sample_{index}.pcap",
            features={"flows": [], "artifacts": {"ips": [], "domains": [], "ja3": [ja3]}},
            session_artifacts={
                "zeek_log_paths": {"ssl.log": log_path},
                "ja3_records": evidence.records,
                "ja3_analysis": evidence.summary,
                "ja3_coverage": evidence.coverage,
            },
        )
        repo.save_analysis(analysis)
        saved.append(repo.get_analysis(analysis.id))
        shutil.rmtree(run_dir)

    restore_analyses_to_session([saved[0]])
    assert st.session_state["ja3_analysis"]["total_tls_sessions"] == 1
    assert st.session_state["ja3_df"].iloc[0]["src"] == "10.0.0.1"
    assert st.session_state["ja3_coverage"] == "complete"

    restore_analyses_to_session(saved)
    assert st.session_state["ja3_analysis"]["total_tls_sessions"] == 2
    assert set(st.session_state["ja3_df"]["src"]) == {"10.0.0.1", "10.0.0.2"}
    assert st.session_state["ja3_coverage"] == "complete"


def test_historical_analysis_without_saved_ja3_is_unavailable(tmp_path):
    st.session_state.clear()
    analysis = Analysis(
        case_id="old",
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
        session_artifacts={"zeek_log_paths": {"ssl.log": str(tmp_path / "pruned" / "ssl.log")}},
    )
    restore_analyses_to_session([analysis])
    assert isinstance(st.session_state["ja3_df"], pd.DataFrame)
    assert st.session_state["ja3_df"].empty
    assert st.session_state["ja3_coverage"] == "unavailable"


def test_historical_backfill_requires_explicit_call_and_existing_log(tmp_path):
    from app.ui.cases_tab import backfill_saved_ja3

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="old"))
    path = _ssl_log(tmp_path / "old_zeek", "10.0.0.9", "51c64c77e60f3980eea90869b68c58a8")
    analysis = Analysis(
        case_id=case_id,
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
        session_artifacts={"zeek_log_paths": {"ssl.log": path}},
    )
    repo.save_analysis(analysis)
    assert "ja3_records" not in repo.get_analysis(analysis.id).session_artifacts

    assert backfill_saved_ja3(repo, analysis.id) is True
    saved = repo.get_analysis(analysis.id)
    assert saved.session_artifacts["ja3_coverage"] == "complete"
    assert saved.session_artifacts["ja3_records"][0]["src"] == "10.0.0.9"
    assert backfill_saved_ja3(repo, analysis.id) is False

    shutil.rmtree(tmp_path / "old_zeek")
    other = Analysis(case_id=case_id, session_artifacts={"zeek_log_paths": {"ssl.log": path}})
    repo.save_analysis(other)
    assert backfill_saved_ja3(repo, other.id) is False
    assert "ja3_records" not in repo.get_analysis(other.id).session_artifacts


def test_preserve_saved_cases_still_prunes_expired_zeek_run_dirs(tmp_path, monkeypatch):
    import app.pipeline.runner as runner
    from app.pipeline.progress import CallbackProgress

    zeek_root = tmp_path / "zeek"
    zeek_root.mkdir()
    monkeypatch.setattr(runner.C, "ZEEK_DIR", zeek_root)
    monkeypatch.setenv("PCAP_HUNTER_PRESERVE_SAVED_DATA", "1")
    monkeypatch.setattr(runner, "run_zeek", lambda *_args, **_kwargs: {})
    pruned = []
    monkeypatch.setattr(runner, "_prune_stale_run_dirs", lambda *args: pruned.append(args))
    capture = tmp_path / "tiny.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    runner.run_pipeline(
        str(capture),
        "case1",
        runner.PipelineOptions(
            pre_count=False,
            do_pyshark=False,
            do_zeek=True,
            do_carve=False,
            do_yara=False,
            osint_enabled=False,
            llm_enabled=False,
        ),
        CallbackProgress(lambda _event: None),
    )

    assert pruned == [(zeek_root, runner.C.RUN_DIR_RETENTION_SECONDS)]


def test_backfill_keeps_valid_rows_from_partly_corrupt_historical_log(tmp_path):
    from app.ui.cases_tab import backfill_saved_ja3

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="historical partial JA3"))
    fingerprint = "72a589da586844d7f0818ce684948eea"
    path = _ssl_log(tmp_path / "zeek", "10.0.0.1", fingerprint)
    with open(path, "a", encoding="utf-8") as log:
        log.write("{broken json\n")
    analysis = Analysis(case_id=case_id, session_artifacts={"zeek_log_paths": {"ssl.log": path}})
    repo.save_analysis(analysis)

    assert backfill_saved_ja3(repo, analysis.id) is True
    artifacts = repo.get_analysis(analysis.id).session_artifacts
    assert artifacts["ja3_coverage"] == "unavailable"
    assert [row["ja3"] for row in artifacts["ja3_records"]] == [fingerprint]
    assert "ja3_unavailable" in artifacts["pipeline_warnings"]
