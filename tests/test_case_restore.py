"""Restoring a saved case analysis must repopulate dashboard session state.

The Dashboard tab reads ``st.session_state["features"]`` / ``"dash_aggregates"``
/ ``"osint"`` / ``"dns_analysis"`` / ``"tls_analysis"``. Opening a saved case
loads Analysis objects from SQLite, but before this fix nothing wrote them back
into session state, so the Top-10 charts rendered empty for restored cases.

Streamlit session_state works as a plain dict in bare (non-``streamlit run``)
mode, so these tests exercise the real helper without a script run context.
"""

from __future__ import annotations

from datetime import datetime
from unittest.mock import patch

import pandas as pd
import streamlit as st

from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.ui.cases_tab import (
    _quick_save_analysis,
    _render_case_detail,
    _restore_analysis_to_session,
    restore_analyses_to_session,
)


def _make_analysis(**overrides) -> Analysis:
    """Production-shape Analysis: flow dicts match parse_pcap_pyshark output."""
    base = dict(
        id="an-123",
        case_id="case-1",
        pcap_path="/tmp/sample.pcap",
        packet_count=42,
        analyzed_at=datetime(2026, 1, 2, 3, 4, 5),
        features={
            "flows": [
                {"src": "10.0.0.1", "dst": "8.8.8.8", "sport": "5000", "dport": "53", "proto": "dns", "count": 10},
                {"src": "10.0.0.1", "dst": "1.1.1.1", "sport": "5001", "dport": "53", "proto": "dns", "count": 5},
                {"src": "10.0.0.2", "dst": "8.8.8.8", "sport": "5002", "dport": "443", "proto": "tls", "count": 20},
            ],
        },
        osint={"8.8.8.8": {"abuse_score": 0}},
        dns_analysis={"top_queried": [{"domain": "example.com", "count": 7}]},
        tls_analysis={"certificates": []},
        yara_results={"matches": [{"rule": "apt_beacon", "file": "carved_1.bin"}]},
        report="# Threat Report\n\nSuspicious beaconing observed.",
    )
    base.update(overrides)
    return Analysis(**base)


def test_background_recovery_uses_persisted_job_kind(tmp_path, monkeypatch):
    import json

    from app.database.models import Job, JobKind
    from app.ui import background_analysis as background

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="report"))
    repo.create_job(
        Job(
            case_id=case_id,
            pcap_path="capture.pcap",
            kind=JobKind.LLM_REPORT,
            options_json=json.dumps({"_origin": "streamlit", "_analysis_id": "saved"}),
        )
    )
    monkeypatch.setattr(background, "get_background_repo", lambda: repo)

    recovered = background.find_recoverable_background_run()

    assert recovered["report_only"] is True


class TestRestoreAnalysisToSession:
    def setup_method(self):
        st.session_state.clear()

    def test_features_restored(self):
        analysis = _make_analysis()
        _restore_analysis_to_session(analysis)
        assert st.session_state["features"] is analysis.features

    def test_dash_aggregates_computed_with_flow_weighting(self):
        """Aggregates must match the dashboard fast path: top_n=10, weight='flows'."""
        _restore_analysis_to_session(_make_analysis())
        agg = st.session_state["dash_aggregates"]
        # weight="flows" → one increment per flow row, NOT summed packet counts
        assert agg["top_src_ips"][0] == ("10.0.0.1", 2)
        assert agg["top_dst_ips"][0] == ("8.8.8.8", 2)
        assert ("53", 2) in agg["top_dst_ports"]
        assert agg["top_protos"][0] == ("dns", 2)

    def test_other_dashboard_keys_populated(self):
        analysis = _make_analysis()
        _restore_analysis_to_session(analysis)
        assert st.session_state["osint"] == {"8.8.8.8": {"abuse_score": 0}}
        assert st.session_state["dns_analysis"] == {"top_queried": [{"domain": "example.com", "count": 7}]}
        assert st.session_state["tls_analysis"] == {"certificates": []}

    def test_persisted_yara_and_report_restored(self):
        """yara_results and report ARE persisted on Analysis — restore them
        instead of resetting, so the Results/Report tabs match the case."""
        analysis = _make_analysis()
        _restore_analysis_to_session(analysis)
        assert st.session_state["yara_results"] == {"matches": [{"rule": "apt_beacon", "file": "carved_1.bin"}]}
        assert st.session_state["report"] == "# Threat Report\n\nSuspicious beaconing observed."

    def test_persisted_findings_restored(self):
        correlation = {"indicator": "8.8.8.8", "signals": [{"name": "beacon_score"}]}
        event = {"event_type": "c2_beacon", "timestamp": "2026-01-01T00:00:00+00:00"}
        _restore_analysis_to_session(_make_analysis(correlations=[correlation], attack_timeline=[event]))
        assert st.session_state["correlations"] == [correlation]
        assert st.session_state["attack_timeline"] == [event]

    def test_saved_asymmetry_correlation_survives_restore_with_session_artifacts(self):
        from app.analysis.narrator import build_saved_findings

        flow = {
            "src": "10.0.0.1",
            "dst": "8.8.8.8",
            "sport": "55000",
            "dport": "443",
            "proto": "tcp",
            "count": 100,
            "bytes": 2_000_000,
            "first_ts": 1_700_000_000,
            "last_ts": 1_700_000_100,
        }
        features = {"flows": [flow], "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"]}}
        saved, _ = build_saved_findings(features=features)
        assert saved and saved[0]["signals"][0]["name"] == "flow_asymmetry"
        analysis = _make_analysis(
            features=features,
            correlations=saved,
            session_artifacts={"pipeline_stages": ["pyshark_pass"]},
            osint={},
            dns_analysis={},
            tls_analysis={},
            yara_results={},
        )

        with patch("app.analysis.correlation.correlate_indicators") as correlate_mock:
            _restore_analysis_to_session(analysis)

        assert st.session_state["correlations"] == saved
        assert st.session_state["flow_asymmetry"][0].dst == "8.8.8.8"
        correlate_mock.assert_not_called()

    def test_legacy_findings_recompute_with_asymmetry_results(self):
        flow = {
            "src": "10.0.0.1",
            "dst": "8.8.8.8",
            "sport": "55000",
            "dport": "443",
            "proto": "tcp",
            "count": 100,
            "bytes": 2_000_000,
            "first_ts": 1_700_000_000,
            "last_ts": 1_700_000_100,
        }
        _restore_analysis_to_session(
            _make_analysis(
                features={"flows": [flow], "artifacts": {"ips": ["8.8.8.8"]}},
                correlations=None,
                session_artifacts={"pipeline_stages": ["pyshark_pass"]},
                osint={},
                dns_analysis={},
                tls_analysis={},
                yara_results={},
            )
        )

        assert any(signal.name == "flow_asymmetry" for signal in st.session_state["correlations"][0].signals)

    def test_saved_empty_correlations_are_not_recomputed(self):
        analysis = _make_analysis(
            features={
                "flows": [
                    {"src": "10.0.0.1", "dst": "8.8.8.8", "sport": "55000", "dport": "443", "proto": "tcp", "count": 10}
                ],
                "artifacts": {"ips": ["10.0.0.1", "8.8.8.8"]},
            },
            correlations=[],
        )
        with patch("app.analysis.correlation.correlate_indicators") as correlate_mock:
            _restore_analysis_to_session(analysis)

        correlate_mock.assert_not_called()
        assert st.session_state["correlations"] == []

    def test_empty_report_normalized_to_none(self):
        """Model default is "" but the app's no-report sentinel is None."""
        _restore_analysis_to_session(_make_analysis(report=""))
        assert st.session_state["report"] is None

    def test_stale_beacon_df_reset(self):
        """beacon_df is not persisted on Analysis — stale rows from a previously
        analyzed capture must not survive a restore."""
        st.session_state["beacon_df"] = pd.DataFrame([{"src": "9.9.9.9"}])
        _restore_analysis_to_session(_make_analysis())
        assert isinstance(st.session_state["beacon_df"], pd.DataFrame)
        assert st.session_state["beacon_df"].empty

    def test_stale_non_persisted_keys_reset(self):
        """An analysis with no saved findings must not reuse a prior run's values."""
        st.session_state["ja3_df"] = pd.DataFrame([{"ja3": "abc"}])
        st.session_state["ja3_analysis"] = {"suspicious": ["abc"]}
        st.session_state["zeek_tables"] = {"dns.log": pd.DataFrame([{"query": "old.example"}])}
        st.session_state["carved"] = [{"sha256": "deadbeef"}]
        st.session_state["correlations"] = [{"signal": "old"}]
        st.session_state["flow_asymmetry"] = [{"src": "9.9.9.9"}]
        st.session_state["port_anomalies"] = [{"port": 31337}]
        st.session_state["rdns_map"] = {"9.9.9.9": "old.host"}
        _restore_analysis_to_session(_make_analysis(correlations=None))
        assert st.session_state["ja3_df"].empty
        assert st.session_state["ja3_analysis"] == {}
        assert st.session_state["zeek_tables"] == {}
        assert st.session_state["carved"] == []
        # Unknown historical coverage keeps the "not available" UI state.
        assert st.session_state["correlations"] is None
        assert st.session_state["flow_asymmetry"] is None
        assert st.session_state["port_anomalies"] is None
        assert st.session_state["rdns_map"] == {}

    def test_durable_background_artifacts_restored(self):
        analysis = _make_analysis(
            features={
                "flows": [],
                "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []},
            },
            session_artifacts={
                "beacon_records": [{"src": "10.0.0.1", "dst": "8.8.8.8", "score": 0.9}],
                "zeek_tables": {"dns.log": [{"query": "durable.example"}]},
                "carved": [{"sha256": "abc123", "path": "/tmp/carved.bin"}],
                "pipeline_warnings": ["zeek_no_logs"],
                "pipeline_stages": ["pyshark_pass", "carve"],
                "rdns_map": {"8.8.8.8": "dns.google"},
            },
        )

        _restore_analysis_to_session(analysis)

        assert st.session_state["beacon_df"].iloc[0]["score"] == 0.9
        assert st.session_state["zeek_tables"]["dns.log"].iloc[0]["query"] == "durable.example"
        assert st.session_state["carved"][0]["sha256"] == "abc123"
        assert st.session_state["pipeline_warnings"] == ["zeek_no_logs"]
        assert st.session_state["pipeline_stages"] == ["pyshark_pass", "carve"]
        assert st.session_state["rdns_map"] == {"8.8.8.8": "dns.google"}

    def test_stale_dashboard_filters_cleared(self):
        """Filters reference IPs/time ranges from the prior capture; leaving them
        active would keep filtered_flows empty — the exact symptom being fixed."""
        st.session_state["filter_ips"] = {"172.16.0.9"}
        st.session_state["filter_protos"] = {"tcp"}
        st.session_state["filter_time"] = (0.0, 1.0)
        _restore_analysis_to_session(_make_analysis())
        assert st.session_state["filter_ips"] == set()
        assert st.session_state["filter_protos"] == set()
        assert st.session_state["filter_time"] is None

    def test_restore_marker_set(self):
        """Marker lets render code skip re-restoring on every Streamlit rerun."""
        _restore_analysis_to_session(_make_analysis(id="an-9"))
        assert st.session_state["restored_analysis_id"] == "an-9"

    def test_empty_features(self):
        _restore_analysis_to_session(_make_analysis(features={}))
        assert st.session_state["features"] == {}
        assert st.session_state["dash_aggregates"]["top_src_ips"] == []

    def test_none_features(self):
        _restore_analysis_to_session(_make_analysis(features=None))
        assert st.session_state["features"] == {}
        assert st.session_state["dash_aggregates"]["top_dst_ips"] == []

    def test_none_osint_normalized_to_empty_dict(self):
        _restore_analysis_to_session(_make_analysis(osint=None))
        assert st.session_state["osint"] == {}

    def test_none_dns_and_tls_passed_through(self):
        _restore_analysis_to_session(_make_analysis(dns_analysis=None, tls_analysis=None))
        assert st.session_state["dns_analysis"] is None
        assert st.session_state["tls_analysis"] is None


def test_batch_restore_replaces_prior_timeline_with_bounded_chronological_events():
    from datetime import timedelta, timezone

    from app.analysis.narrator import MAX_TIMELINE_EVENTS, TimelineEvent

    st.session_state.clear()
    st.session_state["attack_timeline"] = [
        TimelineEvent(datetime(2025, 1, 1, tzinfo=timezone.utc), "old_case", "Old case", "critical").to_dict()
    ]
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def analysis_with_events(analysis_id: str, offset: int) -> Analysis:
        return _make_analysis(
            id=analysis_id,
            pcap_path=f"/tmp/{analysis_id}.pcap",
            features={"flows": [], "artifacts": {"ips": [], "domains": [], "ja3": []}},
            osint={},
            dns_analysis={},
            tls_analysis={},
            yara_results={},
            attack_timeline=[
                TimelineEvent(start + timedelta(minutes=offset + minute), "c2_beacon", analysis_id, "high").to_dict()
                for minute in range(30)
            ],
        )

    # Input order differs from event chronology, as it can for a restored batch.
    restore_analyses_to_session([analysis_with_events("later", 60), analysis_with_events("earlier", 0)])

    timeline = st.session_state["attack_timeline"]
    assert len(timeline) == MAX_TIMELINE_EVENTS
    assert [event["timestamp"] for event in timeline] == sorted(event["timestamp"] for event in timeline)
    assert timeline[0]["description"] == "earlier"
    assert timeline[-1]["description"] == "later"
    assert all(event["event_type"] != "old_case" for event in timeline)

    empty_one = analysis_with_events("empty-one", 0)
    empty_two = analysis_with_events("empty-two", 0)
    empty_one.attack_timeline = []
    empty_two.attack_timeline = []
    restore_analyses_to_session([empty_one, empty_two])
    assert st.session_state["attack_timeline"] == []


class TestDetailViewAutoRestoreGuard:
    """The case-detail auto-restore must be a one-shot keyed on restored_analysis_id.

    Saving the live session into a case sets ``restored_analysis_id`` to the new
    analysis id, so navigating to the detail view must NOT re-restore it — the
    restore resets non-persisted keys (beacon_df, zeek_tables, carved, JA3,
    correlations) and would wipe live results that were never written to disk.
    """

    def setup_method(self):
        st.session_state.clear()

    def _repo_with_case(self, tmp_path) -> tuple[str, str]:
        """Create a tmp-db repo holding one case with one saved analysis."""
        repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
        case_id = repo.create_case(Case(title="guard-case"))
        analysis = _make_analysis(id="", case_id=case_id)
        repo.save_analysis(analysis)  # assigns analysis.id, as production does
        st.session_state["case_repo"] = repo
        return case_id, analysis.id

    def test_no_restore_when_marker_matches_latest(self, tmp_path):
        """Matching ids (the just-saved live analysis) must skip the restore."""
        case_id, analysis_id = self._repo_with_case(tmp_path)
        st.session_state["restored_analysis_id"] = analysis_id
        with (
            patch("app.ui.cases_tab._restore_analysis_to_session") as restore_mock,
            patch("app.ui.cases_tab.st.rerun") as rerun_mock,
        ):
            _render_case_detail(case_id)
        restore_mock.assert_not_called()
        rerun_mock.assert_not_called()

    def test_restore_invoked_when_ids_differ(self, tmp_path):
        """A different (or absent) marker still auto-restores the latest analysis."""
        case_id, analysis_id = self._repo_with_case(tmp_path)
        st.session_state["restored_analysis_id"] = "some-other-analysis"
        with (
            patch("app.ui.cases_tab._restore_analysis_to_session") as restore_mock,
            patch("app.ui.cases_tab.st.rerun"),
        ):
            _render_case_detail(case_id)
        restore_mock.assert_called_once()
        assert restore_mock.call_args[0][0].id == analysis_id


def test_legacy_quick_save_persists_live_correlations_and_timeline(tmp_path):
    import json

    from app.analysis.correlation import CorrelationResult, CorrelationSignal
    from app.pipeline.ja3 import derive_ja3_evidence

    st.session_state.clear()
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    st.session_state["case_repo"] = repo
    st.session_state["features"] = {"flows": [], "artifacts": {"ips": ["8.8.8.8"]}}
    st.session_state["beacon_df"] = pd.DataFrame.from_records(
        [
            {
                "src": "10.0.0.1",
                "dst": "8.8.8.8",
                "dport": 443,
                "score": 0.9,
                "cv": 0.1,
                "pkts": 20,
                "first_ts": 1700000000,
            }
        ]
    )
    ssl_log = tmp_path / "ssl.log"
    ssl_log.write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "8.8.8.8",
                "ja3": "51c64c77e60f3980eea90869b68c58a8",
                "ja3s": "efgh5678efgh5678efgh5678efgh5678",
                "server_name": "example.com",
            }
        )
        + "\n"
    )
    ja3 = derive_ja3_evidence({"ssl.log": str(ssl_log)})
    st.session_state["ja3_df"] = pd.DataFrame.from_records(ja3.records)
    st.session_state["ja3_analysis"] = ja3.summary
    st.session_state["ja3_coverage"] = ja3.coverage
    st.session_state["correlations"] = [
        CorrelationResult(
            indicator="8.8.8.8",
            indicator_type="ip",
            composite_score=0.9,
            verdict="critical",
            signals=[CorrelationSignal("beacon_score", 0.9, 0.9, "beacon")],
        )
    ]
    with patch("app.ui.cases_tab.st.rerun"):
        _quick_save_analysis()
    saved = repo.get_case(st.session_state["selected_case_id"]).analyses[0]
    assert saved.correlations[0]["signals"][0]["name"] == "beacon_score"
    assert saved.attack_timeline[0]["event_type"] == "c2_beacon"
    assert saved.session_artifacts["ja3_records"] == ja3.records
    assert saved.session_artifacts["ja3_analysis"] == ja3.summary
    assert saved.session_artifacts["ja3_coverage"] == "complete"
    st.session_state.clear()
