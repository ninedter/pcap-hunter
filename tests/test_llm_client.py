import ast
import re
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.llm.client import fetch_models


def test_connection_hides_provider_error_body_and_api_key():
    import httpx
    from openai import AuthenticationError

    from app.llm import client

    secret = "dummy-provider-key"
    response = httpx.Response(401, request=httpx.Request("POST", "https://models.example/v1/chat/completions"))
    error = AuthenticationError(f"provider echoed {secret}", response=response, body={"error": secret})
    with patch.object(client, "OpenAI") as sdk:
        sdk.return_value.chat.completions.create.side_effect = error
        message = client.test_connection("https://models.example/v1", secret, "demo-model")

    assert "Authentication failed" in message
    assert secret not in message


def test_connection_keeps_an_actionable_policy_denial():
    import httpx
    from openai import APIConnectionError

    from app.llm import client
    from app.security.egress import EgressDenied

    error = APIConnectionError(request=httpx.Request("POST", "http://localhost:1234/v1/chat/completions"))
    error.__cause__ = EgressDenied("LLM destination is blocked by the intel-only egress policy")
    with patch.object(client, "OpenAI") as sdk:
        sdk.return_value.chat.completions.create.side_effect = error
        message = client.test_connection("http://localhost:1234/v1", "dummy-key", "demo-model")

    assert "blocked by the intel-only egress policy" in message


def test_model_fetch_logs_category_without_url_or_error_body(caplog):
    endpoint = "https://models.example/private-deployment/v1"
    with patch("app.llm.client.OpenAI") as sdk:
        sdk.return_value.models.list.side_effect = RuntimeError("provider echoed dummy-model-fetch-key")
        assert fetch_models(endpoint, "dummy-model-fetch-key") == []

    assert "model list" in caplog.text.lower()
    assert endpoint not in caplog.text
    assert "dummy-model-fetch-key" not in caplog.text


def test_model_fetch_keeps_an_actionable_policy_denial(caplog):
    import httpx
    import pytest
    from openai import APIConnectionError

    from app.security.egress import EgressDenied

    error = APIConnectionError(request=httpx.Request("GET", "http://localhost:1234/v1/models"))
    error.__cause__ = EgressDenied("LLM destination is blocked by the intel-only egress policy")
    with patch("app.llm.client.OpenAI") as sdk:
        sdk.return_value.models.list.side_effect = error
        with pytest.raises(EgressDenied, match="blocked by the intel-only egress policy"):
            fetch_models("http://localhost:1234/v1", "dummy-key")
    assert "dummy-key" not in caplog.text


class TestLLMClient(unittest.TestCase):
    @patch("app.llm.client.OpenAI")
    def test_fetch_models_success(self, mock_openai_cls):
        # Setup the mock client returned by OpenAI constructor
        mock_client_instance = MagicMock()
        mock_openai_cls.return_value = mock_client_instance

        # Mock models.list() response
        mock_model_1 = MagicMock()
        mock_model_1.id = "model-a"
        mock_model_2 = MagicMock()
        mock_model_2.id = "model-b"

        # models.list() returns an iterable
        mock_client_instance.models.list.return_value = [mock_model_1, mock_model_2]

        models = fetch_models("http://test", "key")

        # Verify OpenAI was called with correct args (bare URLs are normalized to carry /v1)
        mock_openai_cls.assert_called_once()
        call_kwargs = mock_openai_cls.call_args
        self.assertEqual(call_kwargs.kwargs.get("base_url"), "http://test/v1")
        self.assertEqual(call_kwargs.kwargs.get("api_key"), "key")
        self.assertEqual(models, ["model-a", "model-b"])

    @patch("app.llm.client.OpenAI")
    def test_fetch_models_failure(self, mock_openai_cls):
        # Setup exception
        mock_openai_cls.side_effect = Exception("Connection error")
        models = fetch_models("http://test", "key")
        self.assertEqual(models, [])  # Should return empty list on error

    @patch("app.llm.client.OpenAI")
    def test_generate_report(self, mock_openai_cls):
        # Import inside test to avoid early import issues with mocks
        from app.llm.client import generate_report

        # Mock client
        mock_client_instance = MagicMock()
        mock_openai_cls.return_value = mock_client_instance

        # Mock completions.create
        mock_completion = MagicMock()
        mock_completion.choices = [MagicMock(message=MagicMock(content="Section Content"))]
        mock_client_instance.chat.completions.create.return_value = mock_completion

        # Call generate_report
        context = {"features": {}, "osint": {}, "zeek": {}, "packet_count": 100}
        report = generate_report("http://test", "key", "model-x", context, language="US English")

        # Verify calls - Should be called 9 times (once per section, incl. IOC Summary)
        self.assertEqual(mock_client_instance.chat.completions.create.call_count, 9)

        # Verify output concatenation
        # Logic appends "## Title\n\nContent" for each section
        self.assertIn("## Executive Summary", report)
        self.assertIn("## IOC Summary", report)
        self.assertIn("Section Content", report)
        # Just checking basic structure
        self.assertTrue(report.startswith("## Executive Summary"))


def _production_context() -> dict:
    """Production-shape LLM context: real dataclasses, not lookalike dicts.

    flow_asymmetry/port_anomalies carry the actual FlowAsymmetryResult /
    PortAnomalyResult dataclasses main.py stores in session state, and
    correlations carry CorrelationResult with nested CorrelationSignal.
    """
    from app.analysis.correlation import CorrelationResult, CorrelationSignal
    from app.analysis.flow_analysis import FlowAsymmetryResult, PortAnomalyResult

    return {
        "features": {
            "flows": [
                {
                    "src": "10.0.0.5",
                    "dst": "34.12.37.224",
                    "sport": 55004,
                    "dport": 6888,
                    "proto": "TCP",
                    "count": 1200,
                    "bytes": 524288,
                },
            ],
            "artifacts": {"ips": ["34.12.37.224"], "domains": ["evil.example"], "urls": [], "hashes": [], "ja3": []},
        },
        "osint": {
            "ips": {
                "34.12.37.224": {
                    "vt": {"data": {"attributes": {"reputation": -12, "last_analysis_stats": {"malicious": 5}}}},
                    "ptr": "c2.bad.example",
                    "country": "Czechia",
                    "city": "Prague",
                },
            },
            "domains": {},
        },
        "zeek": {},
        "beaconing": [{"src": "10.0.0.5", "dst": "34.12.37.224", "dport": 6888, "score": 0.96, "count": 120}],
        "packet_count": 5234,
        "correlations": [
            CorrelationResult(
                indicator="34.12.37.224",
                indicator_type="ip",
                signals=[
                    CorrelationSignal("vt_detections", -12, 0.12, "virustotal"),
                    CorrelationSignal("beacon_score", 0.96, 0.96, "beacon"),
                ],
                composite_score=0.85,
                verdict="critical",
            ),
        ],
        "flow_asymmetry": [
            FlowAsymmetryResult(
                src="10.0.0.5",
                dst="34.12.37.224",
                outbound_bytes=52_000_000,
                inbound_bytes=400_000,
                ratio=130.0,
                total_packets=4200,
                score=0.9,
                is_suspicious=True,
                reason="130:1 outbound ratio",
            ),
            FlowAsymmetryResult(
                src="10.0.0.6",
                dst="1.1.1.1",
                outbound_bytes=1000,
                inbound_bytes=900,
                ratio=1.1,
                total_packets=10,
                score=0.0,
                is_suspicious=False,
                reason="",
            ),
        ],
        "port_anomalies": [
            PortAnomalyResult(
                src="10.0.0.5",
                dst="34.12.37.224",
                port=4444,
                proto="tcp",
                anomaly_type="c2_port",
                expected_service="",
                score=0.8,
                reason="Known C2 framework port 4444",
            ),
        ],
        "ja3_analysis": {
            "total_tls_sessions": 40,
            "unique_ja3": 6,
            "malware_detected": True,
            "malware_ja3": [
                {
                    "ja3": "6734f37431670b3ab4292b8f60f29984",
                    "ja3_client": "Trickbot",
                    "src": "10.0.0.5",
                    "dst": "34.12.37.224",
                },
            ],
            "unknown_ja3": 2,
            "top_clients": {"Chrome": 20, "Trickbot": 4},
        },
        "rdns_map": {"34.12.37.224": "c2.bad.example", "142.250.204.110": "syd09s25.1e100.net"},
    }


def _capture_section_prompts(context: dict, language: str = "US English"):
    """Run generate_report with a mocked client; return (report, {title: user_prompt}, system_prompt)."""
    from app.llm import client as llm_client

    with patch.object(llm_client, "OpenAI") as mock_openai:
        completion = MagicMock()
        completion.choices = [MagicMock(message=MagicMock(content="Body"))]
        mock_openai.return_value.chat.completions.create.return_value = completion
        report = llm_client.generate_report("http://test", "key", "model-x", context, language=language)
        calls = mock_openai.return_value.chat.completions.create.call_args_list

    prompts: dict[str, str] = {}
    system_prompt = ""
    for call in calls:
        messages = call.kwargs["messages"]
        system_prompt = messages[0]["content"]
        user = messages[1]["content"]
        m = re.search(r"Write ONLY the body content for the '([^']+)' section", user)
        assert m, f"section prompt missing title preamble: {user[:120]}"
        prompts[m.group(1)] = user
    return report, prompts, system_prompt


RISK_TABLE_HEADER = "| Category | Key Findings | Likelihood | Impact | Risk |"
IOC_TABLE_HEADER = "| Indicator | Type | Verdict | Score | Key Signals |"


class TestRiskMatrixTableInstruction(unittest.TestCase):
    """The Risk Assessment section must demand a real GFM table, in every language."""

    def test_risk_section_contains_exact_table_header(self):
        _, prompts, _ = _capture_section_prompts(_production_context())
        risk = prompts["Risk Assessment"]
        self.assertIn(RISK_TABLE_HEADER, risk)
        self.assertIn("|---|---|---|---|---|", risk)
        self.assertIn("None observed", risk)
        self.assertIn("| Network / C2 |", risk)
        self.assertIn("| Data Exposure |", risk)

    def test_translated_risk_instruction_still_carries_table_spec(self):
        # zh-tw keeps the English instruction (and its table spec); the older static
        # translations replace it wholesale, so the fallback must re-append the spec.
        for language, title in (("Traditional Chinese (zh-tw)", "風險評估"), ("Japanese", "リスク評価")):
            with self.subTest(language=language):
                _, prompts, _ = _capture_section_prompts(_production_context(), language=language)
                risk = prompts[title]
                self.assertIn(RISK_TABLE_HEADER, risk)
                self.assertIn("|---|---|---|---|---|", risk)
                self.assertEqual(risk.count(RISK_TABLE_HEADER), 1)


class TestIOCSummarySection(unittest.TestCase):
    """Every report ends with a copy-paste IOC table grounded in correlations."""

    def test_ioc_summary_is_final_section_with_table_header(self):
        report, prompts, _ = _capture_section_prompts(_production_context())
        self.assertIn("IOC Summary", prompts)
        ioc = prompts["IOC Summary"]
        self.assertIn(IOC_TABLE_HEADER, ioc)
        # Real correlation data quoted for the model — indicator + signal names
        self.assertIn("34.12.37.224", ioc)
        self.assertIn("beacon_score", ioc)
        self.assertIn("critical", ioc)
        # Wired in after Recommended Actions
        self.assertLess(report.index("## Recommended Actions"), report.index("## IOC Summary"))

    def test_ioc_summary_empty_correlations_instructs_none_row(self):
        context = {"features": {}, "osint": {}, "zeek": {}, "packet_count": 10}
        _, prompts, _ = _capture_section_prompts(context)
        ioc = prompts["IOC Summary"]
        self.assertIn(IOC_TABLE_HEADER, ioc)
        self.assertIn("| None | - | - | - | No scored indicators |", ioc)


class TestEvidenceGrounding(unittest.TestCase):
    """Anti-hallucination rules + new evidence blocks wired into section prompts."""

    def test_system_prompt_contains_grounding_rules(self):
        from app.llm.client import SYSTEM_INSTRUCTIONS

        self.assertIn("Use ONLY facts present in the DATA blocks", SYSTEM_INSTRUCTIONS)
        self.assertIn("Never invent indicators, counts,", SYSTEM_INSTRUCTIONS)
        self.assertIn("Quote indicator values verbatim", SYSTEM_INSTRUCTIONS)
        self.assertIn("state that no findings were observed", SYSTEM_INSTRUCTIONS)
        # The no-heading-echo instruction must remain intact alongside the new rules
        _, prompts, system_prompt = _capture_section_prompts(_production_context())
        self.assertIn("Use ONLY facts present in the DATA blocks", system_prompt)
        self.assertIn("Do NOT include the section title", prompts["Executive Summary"])

    def test_flow_asymmetry_wired_into_beacon_section(self):
        _, prompts, _ = _capture_section_prompts(_production_context())
        beacon = prompts["Beaconing / C2 Analysis"]
        self.assertIn("Flow asymmetry", beacon)
        self.assertIn('"mb_out":52.0', beacon)  # compact JSON, MB out/in + ratio
        self.assertIn('"ratio":130.0', beacon)
        self.assertIn("34.12.37.224", beacon)
        self.assertIn("exfiltration", beacon.lower())
        # Non-suspicious pairs must not be fed to the model
        self.assertNotIn("1.1.1.1", beacon)

    def test_port_anomalies_wired_into_beacon_section(self):
        _, prompts, _ = _capture_section_prompts(_production_context())
        beacon = prompts["Beaconing / C2 Analysis"]
        self.assertIn("Port anomalies", beacon)
        self.assertIn("4444", beacon)
        self.assertIn("c2_port", beacon)

    def test_ja3_wired_into_dns_tls_section(self):
        _, prompts, _ = _capture_section_prompts(_production_context())
        dns_tls = prompts["DNS & TLS Analysis"]
        self.assertIn("JA3", dns_tls)
        self.assertIn("6734f37431670b3ab4292b8f60f29984", dns_tls)
        self.assertIn("Trickbot", dns_tls)

    def test_host_identities_wired_into_executive_summary(self):
        _, prompts, _ = _capture_section_prompts(_production_context())
        exec_summary = prompts["Executive Summary"]
        self.assertIn("host_identities", exec_summary)
        self.assertIn("c2.bad.example", exec_summary)
        self.assertIn("Prague, Czechia", exec_summary)

    def test_recommended_actions_cites_real_top_threat_iocs(self):
        _, prompts, _ = _capture_section_prompts(_production_context())
        actions = prompts["Recommended Actions"]
        self.assertIn("34.12.37.224", actions)
        self.assertIn("VERBATIM", actions)

    def test_absent_evidence_leaves_sections_clean(self):
        # No flow asymmetry / port anomalies / ja3 → no fabricated discussion hooks
        context = {"features": {}, "osint": {}, "zeek": {}, "packet_count": 10}
        _, prompts, _ = _capture_section_prompts(context)
        beacon = prompts["Beaconing / C2 Analysis"]
        self.assertNotIn("Flow asymmetry", beacon)
        self.assertNotIn("Port anomalies", beacon)
        self.assertNotIn("JA3 TLS client fingerprints", prompts["DNS & TLS Analysis"])

    def test_network_only_limits_are_explicit_in_every_section(self):
        from app.llm.client import SYSTEM_INSTRUCTIONS

        self.assertIn("A PCAP can show network behavior", SYSTEM_INSTRUCTIONS)
        self.assertIn("Flow asymmetry is not confirmed exfiltration", SYSTEM_INSTRUCTIONS)
        self.assertIn("beacon periodicity is not confirmed C2", SYSTEM_INSTRUCTIONS)
        _, prompts, _ = _capture_section_prompts(_production_context())
        self.assertIn("never call beaconing confirmed C2", prompts["Executive Summary"])
        self.assertIn("confirmed exfiltration", prompts["Beaconing / C2 Analysis"])

    def test_missing_coverage_is_unknown_not_clean(self):
        from app.llm.client import _extract_analysis_scope

        scope = _extract_analysis_scope({"config": {"do_zeek": True}})
        self.assertFalse(scope["coverage_metadata_available"])
        self.assertIn("cannot establish clean traffic", scope["limitations"][0])

    def test_osint_provider_failure_is_preserved(self):
        from app.llm.client import _extract_osint_coverage

        coverage = _extract_osint_coverage(
            {"ips": {"203.0.113.10": {"vt": {"_error": "auth failed (HTTP 401)"}}}, "domains": {}}
        )
        self.assertEqual(coverage["provider_status"]["virustotal"], "auth_failed")
        self.assertEqual(coverage["provider_status"]["greynoise"], "none")

    def test_detector_error_is_not_reported_as_successful_zero(self):
        from app.llm.client import _extract_dns_summary, _extract_tls_summary

        dns = _extract_dns_summary({"error": "No DNS log data", "records": 0})
        tls = _extract_tls_summary({"error": "tshark timed out", "total_certificates": 0})
        self.assertEqual(dns, {"available": False, "status": "error", "error": "No DNS log data"})
        self.assertEqual(tls, {"available": False, "status": "error", "error": "tshark timed out"})

    def test_full_correlation_set_drives_risk_even_when_details_are_bounded(self):
        from app.llm.client import _summarize_correlations

        rows = [
            {
                "indicator": f"192.0.2.{index}",
                "type": "ip",
                "verdict": "low",
                "composite_score": 0.1,
                "signals": [],
            }
            for index in range(12)
        ]
        rows.append(
            {
                "indicator": "198.51.100.250",
                "type": "ip",
                "verdict": "critical",
                "composite_score": 0.91,
                "signals": [{"name": "vt_detections", "value": "20/70", "source": "virustotal"}],
            }
        )

        summary = _summarize_correlations(rows, max_details=10)

        self.assertEqual(summary["pre_computed_risk"], "CRITICAL")
        self.assertEqual(summary["verdict_distribution"], {"critical": 1, "high": 0, "medium": 0, "low": 12})
        self.assertEqual(summary["correlation_count"], 13)
        self.assertEqual(summary["detail_rows_omitted"], 3)

    def test_top_flow_samples_are_selected_by_volume(self):
        from app.llm.client import _select_top_flows

        flows = [
            {"src": "10.0.0.1", "dst": "192.0.2.1", "count": 5, "bytes": 500},
            {"src": "10.0.0.2", "dst": "192.0.2.2", "count": 500, "bytes": 5_000},
            {"src": "10.0.0.3", "dst": "192.0.2.3", "count": 50, "bytes": 50_000},
        ]
        selected = _select_top_flows(flows, 2)
        self.assertEqual([row["src"] for row in selected], ["10.0.0.3", "10.0.0.2"])

    def test_yara_finding_prevents_no_findings_instruction(self):
        context = {"features": {}, "osint": {}, "zeek": {}, "packet_count": 10, "yara_results": {"matched": 1}}
        _, prompts, _ = _capture_section_prompts(context)
        self.assertNotIn("No detector supplied a significant finding", prompts["Executive Summary"])


class TestStripDuplicateHeading(unittest.TestCase):
    """The LLM sometimes echoes the section title; _strip_duplicate_heading removes it."""

    def setUp(self):
        from app.llm.client import _strip_duplicate_heading

        self.strip = _strip_duplicate_heading
        self.aliases = {"Executive Summary"}

    def test_plain_title_stripped(self):
        content = "Executive Summary\n\nBody text starts here."
        result = self.strip(content, self.aliases)
        self.assertEqual(result, "Body text starts here.")

    def test_bold_title_stripped(self):
        content = "**Executive Summary**\n\nBody text."
        self.assertEqual(self.strip(content, self.aliases), "Body text.")

    def test_markdown_h2_stripped(self):
        content = "## Executive Summary\n\nBody text."
        self.assertEqual(self.strip(content, self.aliases), "Body text.")

    def test_markdown_h1_stripped(self):
        content = "# Executive Summary\n\nBody text."
        self.assertEqual(self.strip(content, self.aliases), "Body text.")

    def test_leading_blanks_skipped(self):
        content = "\n\nExecutive Summary\n\nBody text."
        self.assertEqual(self.strip(content, self.aliases), "Body text.")

    def test_case_insensitive(self):
        content = "executive SUMMARY\n\nBody."
        self.assertEqual(self.strip(content, self.aliases), "Body.")

    def test_translated_alias_stripped(self):
        content = "摘要\n\n報告內容"
        result = self.strip(content, {"Executive Summary", "摘要"})
        self.assertEqual(result, "報告內容")

    def test_no_match_passes_through(self):
        content = "The captured traffic shows...\n\nMore details."
        self.assertEqual(self.strip(content, self.aliases), content)

    def test_empty_content(self):
        self.assertEqual(self.strip("", self.aliases), "")

    def test_only_heading_returns_empty(self):
        # If the entire content is just the heading, return empty (edge case)
        self.assertEqual(self.strip("## Executive Summary", self.aliases), "")


class TestProbeTimeouts:
    def test_test_connection_sets_timeout(self):
        from app.llm import client as llm_client

        with patch.object(llm_client, "OpenAI") as mock_openai:
            mock_openai.return_value.chat.completions.create.return_value = MagicMock()
            llm_client.test_connection("http://localhost:1234/v1", "", "test-model")
        assert mock_openai.call_args.kwargs.get("timeout") == 15.0

    def test_fetch_models_sets_timeout(self):
        from app.llm import client as llm_client

        mock_model = MagicMock()
        mock_model.id = "model-a"

        with patch.object(llm_client, "OpenAI") as mock_openai:
            mock_openai.return_value.models.list.return_value = [mock_model]
            result = llm_client.fetch_models("http://localhost:1234/v1", "")
        assert mock_openai.call_args.kwargs.get("timeout") == 15.0
        assert result == ["model-a"]


class TestNormalizeBaseUrl:
    """The OpenAI SDK appends /chat/completions to base_url verbatim, so a bare
    host:port URL must gain /v1 or LM Studio rejects the request."""

    def test_bare_host_port_gets_v1(self):
        from app.llm.client import _normalize_base_url

        assert _normalize_base_url("http://localhost:1234") == "http://localhost:1234/v1"

    def test_trailing_slash_stripped_then_v1_appended(self):
        from app.llm.client import _normalize_base_url

        assert _normalize_base_url("http://h:1234/") == "http://h:1234/v1"

    def test_existing_v1_path_unchanged(self):
        from app.llm.client import _normalize_base_url

        assert _normalize_base_url("http://h:1234/v1") == "http://h:1234/v1"

    def test_existing_custom_path_unchanged(self):
        from app.llm.client import _normalize_base_url

        assert _normalize_base_url("http://h:1234/api/v0") == "http://h:1234/api/v0"

    def test_docker_local_compatible_rewrites_host_lan_ip(self):
        from app.llm.client import _normalize_base_url

        with patch.dict("os.environ", {"PCAP_HUNTER_DOCKER_HOST_FALLBACK": "1"}):
            assert _normalize_base_url("http://192.168.2.114:1234", local_compatible=True) == (
                "http://host.docker.internal:1234/v1"
            )

    def test_cloud_endpoint_is_not_rewritten_by_local_fallback(self):
        from app.llm.client import _normalize_base_url

        with patch.dict("os.environ", {"PCAP_HUNTER_DOCKER_HOST_FALLBACK": "1"}):
            assert _normalize_base_url("https://10.0.0.9:9000/v1") == "https://10.0.0.9:9000/v1"

    def test_empty_string_passes_through(self):
        from app.llm.client import _normalize_base_url

        assert _normalize_base_url("") == ""

    def test_test_connection_passes_normalized_url_to_openai(self):
        from app.llm import client as llm_client

        with patch.object(llm_client, "OpenAI") as mock_openai:
            mock_openai.return_value.chat.completions.create.return_value = MagicMock()
            llm_client.test_connection("http://host.docker.internal:1234", "", "test-model")
        assert mock_openai.call_args.kwargs.get("base_url") == "http://host.docker.internal:1234/v1"

    def test_fetch_models_passes_normalized_url_to_openai(self):
        from app.llm import client as llm_client

        mock_model = MagicMock()
        mock_model.id = "model-a"

        with patch.object(llm_client, "OpenAI") as mock_openai:
            mock_openai.return_value.models.list.return_value = [mock_model]
            llm_client.fetch_models("http://localhost:1234", "")
        assert mock_openai.call_args.kwargs.get("base_url") == "http://localhost:1234/v1"

    def test_generate_report_passes_normalized_url_to_openai(self):
        from app.llm import client as llm_client

        # Keep this normalization assertion independent from the Docker-only
        # host-bridge rewrite, which has its own focused coverage above.
        with (
            patch.dict("os.environ", {"PCAP_HUNTER_DOCKER_HOST_FALLBACK": "0"}),
            patch.object(llm_client, "OpenAI") as mock_openai,
        ):
            mock_completion = MagicMock()
            mock_completion.choices = [MagicMock(message=MagicMock(content="Body"))]
            mock_openai.return_value.chat.completions.create.return_value = mock_completion
            context = {"features": {}, "osint": {}, "zeek": {}, "packet_count": 1}
            llm_client.generate_report("http://localhost:1234", "key", "model-x", context)
        assert mock_openai.call_args.kwargs.get("base_url") == "http://localhost:1234/v1"


class TestProviderConfigDefaults(unittest.TestCase):
    """Multi-provider config defaults must be present in app.config."""

    def test_provider_and_model_defaults(self):
        from app import config as C

        self.assertEqual(C.LLM_PROVIDER_DEFAULT, "lmstudio")
        self.assertEqual(C.OPENAI_MODEL_DEFAULT, "gpt-4o")
        self.assertEqual(C.ANTHROPIC_MODEL_DEFAULT, "claude-opus-4-8")

    def test_config_manager_seeds_provider_keys(self):
        from app.utils.config_manager import DEFAULT_CONFIG, SENSITIVE_KEYS

        self.assertEqual(DEFAULT_CONFIG.get("cfg_llm_provider"), "lmstudio")
        self.assertEqual(DEFAULT_CONFIG.get("cfg_openai_model"), "gpt-4o")
        self.assertEqual(DEFAULT_CONFIG.get("cfg_anthropic_model"), "claude-opus-4-8")
        # New cloud keys are encrypted at rest
        self.assertIn("cfg_openai_cloud_key", SENSITIVE_KEYS)
        self.assertIn("cfg_anthropic_key", SENSITIVE_KEYS)


# ---------------------------------------------------------------------------
# Uncited prompt evidence must match what the producing stages write (D-9, D-14, D-15)
# ---------------------------------------------------------------------------


def test_artifact_hashes_are_grouped_by_their_real_algorithm():
    import hashlib

    from app.llm.client import _extract_artifact_details

    body = b"MZ sample transfer body"
    md5, sha1, sha256 = (hashlib.new(name, body).hexdigest() for name in ("md5", "sha1", "sha256"))
    features = {
        "artifacts": {"hashes": sorted({md5, sha1, sha256})},
        "zeek_file_hashes": [{"fuid": "FhX0aB1", "md5": md5, "sha1": sha1, "sha256": sha256}],
    }
    carved = [{"file_name": "payload.bin", "sha256": sha256, "size": len(body), "src": "203.0.113.9"}]

    details = _extract_artifact_details(features, carved)

    assert "sha256" not in details
    assert details["file_hashes"] == {"MD5": [md5], "SHA-1": [sha1], "SHA-256": [sha256]}
    assert details["carved_files"][0]["sha256"] == sha256


def test_beacon_prompt_reads_the_fields_rank_beaconing_emits():
    from app.llm.client import _extract_beacon_details
    from app.pipeline.beacon import rank_beaconing

    flow = {
        "src": "10.0.0.5",
        "dst": "203.0.113.9",
        "sport": 50_000,
        "dport": 443,
        "proto": "TCP",
        "count": 20,
        "pkt_times": [1_700_000_000.0 + 30 * index for index in range(20)],
        "pkt_lens": [120] * 20,
        "first_ts": 1_700_000_000.0,
        "last_ts": 1_700_000_570.0,
    }
    ranked = rank_beaconing([flow]).to_dict("records")
    row = next(item for item in ranked if item.get("pkts") == 20)
    assert row["cv"] == 0.0

    entry = _extract_beacon_details([row])[0]

    assert entry["packets"] == 20
    assert entry["mean_interval_sec"] == 30.0
    assert entry["coefficient_of_variation"] == 0.0


def test_beacon_prompt_keeps_legacy_aliases_and_marks_missing_values_absent():
    from app.llm.client import _extract_beacon_details

    legacy = {"src": "10.0.0.5", "dst": "203.0.113.9", "dport": 443, "score": 0.7, "count": 9, "mean_interval": 60.0}
    entry = _extract_beacon_details([legacy, {"src": "10.0.0.6", "dst": "203.0.113.9", "score": None}])

    assert entry[0]["packets"] == 9
    assert entry[0]["mean_interval_sec"] == 60.0
    assert "coefficient_of_variation" not in entry[0]
    assert "packets" not in entry[1]
    assert entry[1]["score"] == 0


def _dns_stage_output_with_tunneling_and_dga():
    import random

    import pandas as pd

    from app.pipeline.dns_analysis import analyze_dns

    rnd = random.Random(7)
    rows = []
    start = 1_700_000_000.0
    for index in range(400):
        label = "".join(rnd.choice("abcdef0123456789") for _ in range(60))
        rows.append(
            {
                "ts": start + index,
                "uid": f"Dtun{index}",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "10.0.0.53",
                "query": f"{label}.t.exfil-example.com",
                "qtype_name": "TXT",
                "rcode_name": "NOERROR",
                "answers": "-",
                "TTLs": "-",
            }
        )
    for index, name in enumerate(["xkqzjvwpthrmbnd.com", "qpzmxnvbclkjhgf.net", "www.example.com"]):
        rows.append(
            {
                "ts": start + 500 + index,
                "uid": f"Ddga{index}",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "10.0.0.53",
                "query": name,
                "qtype_name": "A",
                "rcode_name": "NXDOMAIN",
                "answers": "-",
                "TTLs": "-",
            }
        )
    return analyze_dns({"dns.log": pd.DataFrame(rows)})


def test_dns_prompt_reports_entropy_and_tunneling_domains_from_the_dns_stage():
    from app.llm.client import _extract_dns_summary

    dns = _dns_stage_output_with_tunneling_and_dga()
    flagged = [row["domain"] for row in dns["tunneling_detections"] if row.get("is_tunneling")]
    assert dns["alerts"]["tunneling_count"] == len(flagged) >= 1
    first_dga = dns["dga_detections"][0]
    assert first_dga["score"] != first_dga["entropy"]

    summary = _extract_dns_summary(dns)

    assert summary["tunneling_domains"] == flagged[:5]
    assert summary["dga_domains"][0]["entropy"] == round(first_dga["entropy"], 2)
    assert summary["dga_domains"][0]["score"] == round(first_dga["score"], 2)


# ---------------------------------------------------------------------------
# Provider error text stays out of logs and report text (D-5)
# ---------------------------------------------------------------------------

_PROVIDER_ECHO = "CASE-TEXT-MARKER echoed sk-FAKE-0123456789"


def _provider_rejection():
    import httpx
    from openai import BadRequestError

    response = httpx.Response(
        400,
        request=httpx.Request("POST", "http://localhost:1234/v1/chat/completions"),
        headers={"x-request-id": "req_8f2c1a"},
    )
    return BadRequestError(f"Error code: 400 - {_PROVIDER_ECHO}", response=response, body={"error": _PROVIDER_ECHO})


def test_failed_report_sections_keep_provider_text_out_of_report_and_logs(caplog):
    from app.llm import client as llm_client
    from app.llm.deadline import ReportFailure

    with patch("app.llm.client.OpenAI") as sdk, caplog.at_level("INFO"):
        sdk.return_value.chat.completions.create.side_effect = _provider_rejection()
        report = llm_client.generate_report(
            "http://localhost:1234", "lm-studio", "model-x", {"features": {}, "osint": {}, "packet_count": 1}
        )

    assert isinstance(report, ReportFailure)
    assert "The provider rejected the request" in report
    assert "CASE-TEXT-MARKER" not in report and "sk-FAKE" not in report
    assert "CASE-TEXT-MARKER" not in caplog.text and "sk-FAKE" not in caplog.text
    assert "BadRequestError" in caplog.text
    assert "400" in caplog.text and "req_8f2c1a" in caplog.text


def test_one_failed_section_among_successes_shows_a_generic_notice(caplog):
    from app.llm import client as llm_client

    completion = MagicMock()
    completion.choices = [MagicMock(message=MagicMock(content="Section body."))]
    responses = [_provider_rejection()] + [completion] * 20

    with patch("app.llm.client.OpenAI") as sdk:
        sdk.return_value.chat.completions.create.side_effect = responses
        report = llm_client.generate_report(
            "http://localhost:1234", "lm-studio", "model-x", {"features": {}, "osint": {}, "packet_count": 1}
        )

    assert "Section body." in report
    assert "_Error generating section: The provider rejected the request." in report
    assert "CASE-TEXT-MARKER" not in report
    assert "CASE-TEXT-MARKER" not in caplog.text


if __name__ == "__main__":
    unittest.main()


def _zeek_http_context() -> dict:
    """LLM context whose ``zeek`` block is a Zeek http.log as the job worker converts it for the prompt."""
    import pandas as pd

    from app.services.job_worker import _json_safe_records

    http_log = pd.DataFrame(
        [
            {
                "ts": 1_700_000_000.0,
                "uid": "CexportTok1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "10.0.0.9",
                "method": "GET",
                "host": "intranet.example",
                "uri": "/api/export?session_token=ZEEKSECRET-0123&format=csv",
                "referrer": "https://portal.example/login?next=%2Fadmin&sso=ZEEKSSO-55#ZEEKFRAG",
                "user_agent": "curl/8.4.0",
                "status_code": 200,
            },
            {
                "ts": 1_700_000_060.0,
                "uid": "CstageTwo1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "203.0.113.9",
                "method": "GET",
                "host": "203.0.113.9",
                "uri": "http://svc:ZEEKUSERINFO@203.0.113.9/stage2?id=ZEEKID-777",
                "referrer": "-",
                "user_agent": "python-requests/2.31",
                "status_code": 200,
            },
        ]
    )
    return {"features": {}, "osint": {}, "zeek": {"http.log": _json_safe_records(http_log)}, "packet_count": 40}


def test_chunked_prompt_zeek_http_samples_keep_paths_and_parameter_names_but_not_query_values():
    context = _zeek_http_context()

    _, prompts, _ = _capture_section_prompts(context)

    evidence = prompts["Indicators & Evidence"]
    assert '"zeek_samples": {"http.log"' in evidence
    for secret in ("ZEEKSECRET", "ZEEKSSO", "ZEEKFRAG", "ZEEKUSERINFO", "ZEEKID"):
        assert all(secret not in prompt for prompt in prompts.values())
    assert "/api/export?session_token=[removed]&format=[removed]" in evidence
    assert "https://portal.example/login?next=[removed]&sso=[removed]" in evidence
    assert "http://203.0.113.9/stage2?id=[removed]" in evidence


# ---------------------------------------------------------------------------
# Report language: the value the settings screens save must reach the prompt
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_LLM_SETTINGS = REPO_ROOT / "web" / "src" / "features" / "settings" / "LlmSettings.jsx"
# The value both settings screens save, and the misspelling releases before the rename saved.
ZH_TW_SPELLINGS = ["Traditional Chinese (zh-tw)", "Tradition Chinese (zh-tw)"]
TAIWAN_INSTRUCTION = (
    "IMPORTANT: You MUST write the entire report in Traditional Chinese (using Taiwan usage/wording/vocabulary)."
)
MAINLAND_INSTRUCTION = (
    "IMPORTANT: You MUST write the entire report in Simplified Chinese (using Mainland China usage/wording/vocabulary)."
)
CHUNKED_SECTIONS = [
    "Executive Summary",
    "Key Findings",
    "Indicators & Evidence",
    "OSINT Corroboration",
    "Beaconing / C2 Analysis",
    "DNS & TLS Analysis",
    "Risk Assessment",
    "Recommended Actions",
    "IOC Summary",
]
ZH_TW_CHUNKED_HEADINGS = [
    "執行摘要",
    "主要發現",
    "指標與證據",
    "OSINT 情報驗證",
    "信標 / C2 分析",
    "DNS 與 TLS 分析",
    "風險評估",
    "建議處置行動",
    "IOC 摘要",
]
# Mainland vocabulary that has a different Taiwan term (協定, 網路, 資訊, 資料, 軟體, 預設, 伺服器,
# 連接埠, 使用者, 品質, 影片, 網域). 隧道 is not listed: Taiwan uses it for tunneling too.
MAINLAND_TERMS = [
    "協議",
    "網絡",
    "信息",
    "數據",
    "軟件",
    "默認",
    "服務器",
    "端口",
    "用戶",
    "質量",
    "視頻",
    "域名",
]
_PREAMBLE_END = "Start directly with the first sentence or bullet of the section body.\n\n"


def _parse_web_report_languages(source: str) -> list[str]:
    """Return the report-language options from LlmSettings.jsx source, in display order.

    The option array is read as a list of literals, so single- or double-quoted options both
    count, and anything that is not a plain string (a variable, a template literal) fails loudly.
    """
    match = re.search(r'onChange\("cfg_llm_language".*?\{\[(?P<options>[^\]]*)\]\.map', source, re.S)
    assert match, "LlmSettings.jsx no longer lists report languages inline; update _parse_web_report_languages"
    options = ast.literal_eval(f"[{match.group('options')}]")
    assert all(isinstance(option, str) for option in options), options
    return options


def _web_report_languages() -> list[str]:
    """Return the report languages the React settings screen offers, in display order."""
    return _parse_web_report_languages(WEB_LLM_SETTINGS.read_text(encoding="utf-8"))


def _headings(report: str) -> list[str]:
    return [line[3:] for line in report.splitlines() if line.startswith("## ")]


def _section_instruction(prompt: str) -> str:
    """Return a section prompt's instruction: the text between the heading preamble and the accuracy check."""
    from app.llm.client import SECTION_ACCURACY_REMINDER

    start = prompt.index(_PREAMBLE_END) + len(_PREAMBLE_END)
    return prompt[start : prompt.index(SECTION_ACCURACY_REMINDER)]


def _section_data(prompt: str) -> str:
    return prompt[prompt.index("=== ANALYSIS OVERVIEW ===") :]


@pytest.mark.parametrize("language", ZH_TW_SPELLINGS)
def test_traditional_chinese_report_gets_taiwan_instruction_and_all_nine_headings(language):
    """The settings value (and the misspelling older releases saved) must produce a Taiwan-wording report."""
    from app.llm import client as llm_client

    report, prompts, system_prompt = _capture_section_prompts(_production_context(), language=language)

    assert system_prompt == f"{llm_client.SYSTEM_INSTRUCTIONS}\n\n{TAIWAN_INSTRUCTION}"
    assert list(prompts) == ZH_TW_CHUNKED_HEADINGS
    assert _headings(report) == ZH_TW_CHUNKED_HEADINGS
    for prompt in prompts.values():
        assert TAIWAN_INSTRUCTION in prompt


@pytest.mark.parametrize("language", ZH_TW_SPELLINGS)
@pytest.mark.parametrize("context_name", ["production", "no findings"])
def test_traditional_chinese_sections_keep_the_english_instruction_and_evidence(language, context_name):
    """Translated guidance may add to a section prompt, but never replace its evidence or analysis conditions."""
    context = _production_context() if context_name == "production" else {"features": {}, "packet_count": 10}
    _, english, _ = _capture_section_prompts(context)
    _, zh_tw, _ = _capture_section_prompts(context, language=language)

    for title, heading in zip(CHUNKED_SECTIONS, ZH_TW_CHUNKED_HEADINGS, strict=True):
        assert _section_instruction(english[title]).strip() in _section_instruction(zh_tw[heading]), title
        assert _section_data(zh_tw[heading]) == _section_data(english[title]), title


def test_traditional_chinese_sections_carry_the_evidence_the_english_report_cites():
    """The production fixture's flow ratio, C2 port and flagged JA3 hash reach the same sections in zh-tw."""
    _, english, _ = _capture_section_prompts(_production_context())
    _, zh_tw, _ = _capture_section_prompts(_production_context(), language="Traditional Chinese (zh-tw)")

    for token in ['"ratio":130.0', '"mb_out":52.0', "4444", "c2_port"]:
        assert token in english["Beaconing / C2 Analysis"]
        assert token in zh_tw["信標 / C2 分析"]
    for token in ["6734f37431670b3ab4292b8f60f29984", "Trickbot"]:
        assert token in english["DNS & TLS Analysis"]
        assert token in zh_tw["DNS 與 TLS 分析"]
    assert "Do not infer that the environment is enterprise/home/server/IoT" in zh_tw["執行摘要"]


def test_simplified_chinese_report_keeps_mainland_instruction_and_titles():
    from app.llm import client as llm_client

    report, prompts, system_prompt = _capture_section_prompts(_production_context(), "Simplified Chinese (zh-cn)")

    assert system_prompt == f"{llm_client.SYSTEM_INSTRUCTIONS}\n\n{MAINLAND_INSTRUCTION}"
    assert "执行摘要" in prompts
    assert "## 风险评估" in report
    assert _headings(report)[-1] == "IOC Summary"  # unchanged by the zh-tw fix


def test_us_english_report_has_no_language_instruction_and_english_titles():
    from app.llm import client as llm_client

    report, prompts, system_prompt = _capture_section_prompts(_production_context(), "US English")

    assert system_prompt == llm_client.SYSTEM_INSTRUCTIONS
    assert list(prompts) == CHUNKED_SECTIONS
    assert _headings(report) == CHUNKED_SECTIONS


def test_every_report_language_the_web_settings_offer_is_one_the_backend_supports():
    """The React list and the backend list must stay identical, so a label change cannot silently drift."""
    from app.llm import client as llm_client

    assert _web_report_languages() == list(llm_client.REPORT_LANGUAGES)


def test_web_settings_show_a_legacy_saved_language_as_the_backend_reads_it():
    from app.llm import client as llm_client

    source = WEB_LLM_SETTINGS.read_text(encoding="utf-8")
    match = re.search(r"const LEGACY_LANGUAGES = (?P<aliases>\{[^}]*\});", source)
    assert match, "LlmSettings.jsx no longer defines LEGACY_LANGUAGES inline; update this test"

    assert ast.literal_eval(match.group("aliases")) == llm_client.LANGUAGE_ALIASES


def test_web_language_parser_reads_every_quote_style_and_rejects_non_literals():
    source = 'onChange("cfg_llm_language", event.target.value)}>\n{["US English", \'Dutch\',].map((lang) =>'

    assert _parse_web_report_languages(source) == ["US English", "Dutch"]
    with pytest.raises((ValueError, SyntaxError)):
        _parse_web_report_languages(source.replace("'Dutch'", "DUTCH"))
    with pytest.raises((ValueError, SyntaxError)):
        _parse_web_report_languages(source.replace("'Dutch'", "`Dutch`"))


@pytest.mark.parametrize("language", _web_report_languages())
def test_each_offered_language_is_handled_specially_or_falls_through_deliberately(language):
    """US English gets no instruction; Chinese variants get regional wording; the rest get the generic line.

    Every language except US English also has translated section titles. Traditional Chinese
    translates every section of both report formats; the older tables still leave IOC Summary
    and the single-shot-only sections in English.
    """
    from app.llm import client as llm_client

    instruction = llm_client.language_instruction(language)
    translations = llm_client._get_translations()
    if language == llm_client.LANGUAGE_US_ENGLISH:
        assert instruction == ""
        assert language not in translations
        return
    single_shot_only = {"Threat Correlation", "Beaconing & Network"}
    if language == llm_client.LANGUAGE_ZH_TW:
        assert set(translations[language]) == set(CHUNKED_SECTIONS) | single_shot_only
    else:
        assert set(translations[language]) == set(CHUNKED_SECTIONS) - {"IOC Summary"}
    regional = {
        llm_client.LANGUAGE_ZH_TW: TAIWAN_INSTRUCTION,
        llm_client.LANGUAGE_ZH_CN: MAINLAND_INSTRUCTION,
    }
    assert instruction == regional.get(language, f"IMPORTANT: You MUST write the entire report in {language}.")


def test_backend_language_tables_name_only_supported_languages():
    """A misspelled key in a backend table is unreachable from the UI; catch it here."""
    from app.llm import client as llm_client

    supported = set(llm_client.REPORT_LANGUAGES)
    assert set(llm_client._get_translations()) == supported - {llm_client.LANGUAGE_US_ENGLISH}
    assert set(llm_client.LANGUAGE_ALIASES.values()) <= supported
    assert not set(llm_client.LANGUAGE_ALIASES) & supported


def _zh_tw_prompt_text() -> str:
    from app.llm import client as llm_client

    zh_tw = llm_client._get_translations()[llm_client.LANGUAGE_ZH_TW]
    return "".join(entry["title"] + entry.get("guidance", "") for entry in zh_tw.values())


def test_traditional_chinese_prompts_use_taiwan_vocabulary():
    assert [term for term in MAINLAND_TERMS if term in _zh_tw_prompt_text()] == []


def test_traditional_chinese_guidance_allows_an_inconclusive_outcome_and_avoids_literal_clean():
    from app.llm import client as llm_client

    zh_tw = llm_client._get_translations()[llm_client.LANGUAGE_ZH_TW]

    assert "證據不足，無法判定" in zh_tw["Beaconing / C2 Analysis"]["guidance"]
    assert "未發現可疑跡象" in zh_tw["Risk Assessment"]["guidance"]
    assert "清潔" not in _zh_tw_prompt_text()
    assert "描述網路類型" not in _zh_tw_prompt_text()  # the English prompt forbids inferring the environment
