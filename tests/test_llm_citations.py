"""Evidence-cited report contracts and provider behavior."""

from __future__ import annotations

import json

import pytest

from app.agents.evidence import EvidenceService
from app.database.models import IOC, Analysis, Case, IOCType, Severity
from app.database.repository import CaseRepository
from app.llm import providers


def _saved_evidence(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "cited.db"))
    case_id = repo.create_case(Case(title="cited report"))
    analysis = Analysis(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="a" * 64,
        packet_count=12,
        features={"flows": [], "artifacts": {"ips": ["198.51.100.7"]}},
        iocs=[IOC(ioc_type=IOCType.IP, value="198.51.100.7", severity=Severity.HIGH, context="Observed beacon")],
    )
    analysis.id = repo.save_analysis(analysis)
    service = EvidenceService(repo)
    page = service.query(analysis, "llm-test", limit=20)
    return repo, analysis, page["items"], page["snapshot_id"]


def test_valid_claim_resolves_saved_evidence_and_persists(tmp_path, monkeypatch):
    from app.services.analysis import update_analysis_report

    repo, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    record = records[0]
    response = {
        "summary": "Confirmed APT28 intrusion with credential theft.",
        "claims": [
            {
                "statement": "The IP was observed in the capture.",
                "severity": "high",
                "confidence": "high",
                "evidence_ids": [record["id"]],
                "techniques": [],
            }
        ],
    }
    monkeypatch.setattr(providers, "_request_cited_json", lambda **kwargs: json.dumps(response))

    report = providers.synthesize_cited_report(
        "lmstudio",
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={"packet_count": 12, "features": analysis.features},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )
    update_analysis_report(
        analysis, narrative=report.summary, stages=["llm"], warnings=[], cited_report=report, repo=repo
    )
    saved = repo.get_analysis(analysis.id)

    assert report.outcome == "resolved"
    assert report.dropped_claims == 0
    assert response["summary"] not in report.summary
    assert response["summary"] not in saved.report
    assert response["claims"][0]["statement"] in saved.report
    assert record["id"] in saved.report
    assert report.claims[0].evidence[0].id == record["id"]
    assert report.claims[0].evidence[0].investigate_url == record["investigate_url"]
    assert saved.session_artifacts["llm_report"]["claims"][0]["evidence_ids"] == [record["id"]]
    assert saved.session_artifacts["llm_report"]["snapshot_id"] == snapshot_id


def test_mixed_known_and_unknown_ids_drop_entire_claim(tmp_path, monkeypatch):
    _, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    response = {
        "summary": "Unsupported conclusion",
        "claims": [
            {
                "statement": "Unsupported claim",
                "severity": "critical",
                "confidence": "high",
                "evidence_ids": [records[0]["id"], "fabricated-id"],
                "techniques": [],
            }
        ],
    }
    monkeypatch.setattr(providers, "_request_cited_json", lambda **kwargs: json.dumps(response))

    report = providers.synthesize_cited_report(
        "openai",
        base_url="",
        api_key="test",
        model="test",
        context={"packet_count": 12, "features": analysis.features},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )

    assert report.outcome == "insufficient_evidence"
    assert report.claims == []
    assert report.dropped_claims == 1
    assert "Unsupported" not in report.summary


def test_invalid_json_retries_once_then_uses_deterministic_summary(tmp_path, monkeypatch):
    _, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    calls = []

    def invalid(**kwargs):
        calls.append(kwargs)
        return "not JSON"

    monkeypatch.setattr(providers, "_request_cited_json", invalid)
    report = providers.synthesize_cited_report(
        "anthropic",
        base_url="",
        api_key="test",
        model="test",
        context={"packet_count": 12, "features": analysis.features},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )

    assert len(calls) == 2
    assert report.outcome == "fallback"
    assert "12 packets" in report.summary
    assert report.claims == []


_ENGLISH_REPORT_TEXT = {
    "heading": "Model-generated claims linked to saved evidence.",
    "citation": " (Evidence IDs: {ids})",
    "insufficient": "Insufficient evidence to support model claims. Review the saved deterministic findings.",
    "fallback": (
        "The saved analysis contains 12 packets and 0 flows. Review deterministic findings. AI claims are unavailable."
    ),
    "no_saved_evidence": "Insufficient saved evidence for AI claims. Review the deterministic findings.",
    "no_context_space": "Insufficient context space for saved evidence. Review the deterministic findings.",
}
_ZH_TW_REPORT_TEXT = {
    "heading": "以下論點由模型產生，皆連結至已儲存的證據。",
    "citation": "（證據 ID：{ids}）",
    "insufficient": "證據不足以支持模型的論點。請檢視已儲存的確定性偵測結果。",
    "fallback": "已儲存的分析包含：12 個封包、0 筆流量紀錄。請檢視確定性偵測結果。目前無法提供 AI 論點。",
    "no_saved_evidence": "已儲存的證據不足，無法產生 AI 論點。請檢視確定性偵測結果。",
    "no_context_space": "上下文空間不足，無法放入已儲存的證據。請檢視確定性偵測結果。",
}


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("US English", _ENGLISH_REPORT_TEXT),
        ("Japanese", _ENGLISH_REPORT_TEXT),
        ("Traditional Chinese (zh-tw)", _ZH_TW_REPORT_TEXT),
        ("Tradition Chinese (zh-tw)", _ZH_TW_REPORT_TEXT),
    ],
)
def test_text_the_application_writes_into_a_cited_report_uses_the_report_language(
    tmp_path, monkeypatch, language, text
):
    _, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    record_id = records[0]["id"]
    statement = "IP 位址 198.51.100.7 在擷取檔中出現週期性連線。"
    claim = {"statement": statement, "severity": "high", "confidence": "medium", "evidence_ids": [record_id]}

    def run(raw, rows=records):
        monkeypatch.setattr(providers, "_request_cited_json", lambda **_: raw)
        return providers.synthesize_cited_report(
            "lmstudio",
            base_url="http://localhost:1234",
            api_key="local",
            model="test",
            context={"packet_count": 12, "features": analysis.features},
            evidence_records=rows,
            snapshot_id=snapshot_id,
            language=language,
        )

    resolved = run(json.dumps({"summary": "摘要", "claims": [{**claim, "techniques": []}]}))
    assert resolved.summary == f"{text['heading']}\n\n- {statement}{text['citation'].format(ids=record_id)}"
    assert (resolved.claims[0].severity, resolved.claims[0].evidence_ids) == ("high", [record_id])
    unsupported = {**claim, "evidence_ids": ["fabricated-id"], "techniques": []}
    assert run(json.dumps({"summary": "摘要", "claims": [unsupported]})).summary == text["insufficient"]
    assert run("not JSON").summary == text["fallback"]
    assert run("unused", rows=[]).summary == text["no_saved_evidence"]
    monkeypatch.setattr(providers, "estimate_messages", lambda *_: 10**9)
    assert run("unused").summary == text["no_context_space"]


def test_severity_ranking_precedes_evidence_limit(tmp_path):
    repo = CaseRepository(db_path=str(tmp_path / "ranked.db"))
    analysis = Analysis(
        case_id=repo.create_case(Case(title="Rank evidence")),
        pcap_path="capture.pcap",
        pcap_hash="b" * 64,
        iocs=[IOC(ioc_type=IOCType.DOMAIN, value=f"low-{index}.example", severity=Severity.LOW) for index in range(205)]
        + [IOC(ioc_type=IOCType.DOMAIN, value="critical.example", severity=Severity.CRITICAL)],
    )
    analysis.id = repo.save_analysis(analysis)
    page = EvidenceService(repo).query(analysis, "llm-report", limit=40, order_by_severity=True)
    assert len(page["items"]) == 40
    assert page["items"][0]["value"] == "critical.example"


def test_openai_json_mode_rejection_retries_without_format(tmp_path, monkeypatch):
    import httpx

    _, _, records, snapshot_id = _saved_evidence(tmp_path)
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        if "response_format" in requests[-1]:
            return httpx.Response(400, json={"error": {"message": "Unsupported response_format"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"summary":"Missing claims"}'}}]})

    monkeypatch.setattr(providers, "policy_http_client", lambda _: httpx.Client(transport=httpx.MockTransport(handler)))
    report = providers.synthesize_cited_report(
        "lmstudio",
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={"packet_count": 12},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )

    assert requests[0]["response_format"] == {"type": "json_object"}
    assert len(requests) >= 3
    assert "response_format" not in requests[1]
    assert "previous response was invalid" in requests[-1]["messages"][1]["content"]
    assert report.outcome == "fallback"


def _valid_response(record):
    return {
        "summary": "A high priority indicator was observed.",
        "claims": [
            {
                "statement": "The capture includes an observed IP.",
                "severity": "high",
                "confidence": "high",
                "evidence_ids": [record["id"]],
                "techniques": [],
            }
        ],
    }


def test_openai_json_mode_resolves_transport_response(tmp_path, monkeypatch):
    import httpx

    _, _, records, snapshot_id = _saved_evidence(tmp_path)
    requests = []
    payload = _valid_response(records[0])
    payload["claims"].append({**payload["claims"][0], "evidence_ids": ["fabricated-id"]})

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload)}}]})

    monkeypatch.setattr(providers, "policy_http_client", lambda _: httpx.Client(transport=httpx.MockTransport(handler)))
    report = providers.synthesize_cited_report(
        "openai",
        base_url="",
        api_key="test",
        model="test",
        context={},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )

    assert len(requests) == 1
    assert requests[0]["response_format"] == {"type": "json_object"}
    assert report.outcome == "resolved"
    assert report.dropped_claims == 1
    assert [claim.evidence_ids for claim in report.claims] == [[records[0]["id"]]]


def test_anthropic_tool_transport(tmp_path, monkeypatch):
    import sys
    from types import SimpleNamespace

    _, _, records, snapshot_id = _saved_evidence(tmp_path)

    def create(**payload):
        assert payload["tool_choice"] == {"type": "tool", "name": "submit_report"}
        assert payload["tools"][0]["input_schema"] == providers.ModelCitedReport.model_json_schema()
        assert records[0]["id"] in payload["messages"][0]["content"]
        return SimpleNamespace(
            content=[SimpleNamespace(type="tool_use", name="submit_report", input=_valid_response(records[0]))]
        )

    fake_client = SimpleNamespace(messages=SimpleNamespace(create=create))
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(Anthropic=lambda **_: fake_client))
    report = providers.synthesize_cited_report(
        "anthropic",
        base_url="",
        api_key="test",
        model="test",
        context={},
        evidence_records=records,
        snapshot_id=snapshot_id,
    )
    assert report.outcome == "resolved"
    assert report.claims[0].evidence_ids == [records[0]["id"]]


def test_subscription_json_instruction_and_policy(tmp_path, monkeypatch):
    import pytest

    _, _, records, snapshot_id = _saved_evidence(tmp_path)
    calls = []

    def generate(cli, *, system_prompt, prompt, **kwargs):
        calls.append(cli)
        assert "Output JSON only." in system_prompt
        assert records[0]["id"] in prompt
        return json.dumps(_valid_response(records[0]))

    monkeypatch.setattr(providers.subscription, "generate", generate)
    options = dict(
        base_url="",
        api_key="",
        model="",
        context={},
        evidence_records=records,
        snapshot_id=snapshot_id,
        auth_mode=providers.AUTH_SUBSCRIPTION,
    )
    with pytest.raises(providers.EgressDenied):
        providers.synthesize_cited_report("openai", egress_policy="offline", **options)
    assert calls == []
    assert providers.synthesize_cited_report("openai", **options).outcome == "resolved"
    assert calls == [providers.CLI_FOR_PROVIDER["openai"]]


def test_json_mode_fallback_obeys_deadline(tmp_path, monkeypatch):
    import time

    import httpx

    _, _, records, snapshot_id = _saved_evidence(tmp_path)
    requests = []
    deadline = time.monotonic() + 10
    real_monotonic = time.monotonic

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(422, json={"error": {"param": "response_format"}})

    def deliver_rejection(call, *_args, **_kwargs):
        try:
            return call()
        finally:
            monkeypatch.setattr(providers.time, "monotonic", lambda: max(real_monotonic(), deadline))

    monkeypatch.setattr(providers, "call_until_deadline", deliver_rejection)
    monkeypatch.setattr(providers, "policy_http_client", lambda _: httpx.Client(transport=httpx.MockTransport(handler)))
    report = providers.synthesize_cited_report(
        "lmstudio",
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={},
        evidence_records=records,
        snapshot_id=snapshot_id,
        deadline_monotonic=deadline,
    )
    assert len(requests) == 1
    assert report.outcome == "fallback"


def test_empty_snapshot_skips_provider(monkeypatch):
    import pytest

    monkeypatch.setattr(providers, "_request_cited_json", lambda **_: pytest.fail("no evidence may be sent"))
    report = providers.synthesize_cited_report(
        "lmstudio",
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={},
        evidence_records=[],
        snapshot_id="empty",
    )
    assert report.outcome == "insufficient_evidence"
    assert report.prompted_evidence_count == 0


def test_redirect_hook_denial_propagates_once_and_preserves_saved_report(tmp_path, monkeypatch):
    import httpx
    import pytest

    from app.api import queue
    from app.database.models import Job, JobKind

    repo, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    analysis.report = "Existing saved report"
    repo.save_analysis(analysis)
    attempts = []

    def redirect(request):
        attempts.append(request.url)
        return httpx.Response(302, headers={"location": "https://example.test/v1/chat/completions"})

    policy_client = providers.policy_http_client

    def mock_policy_client(policy):
        with policy_client(policy) as client:
            return httpx.Client(transport=httpx.MockTransport(redirect), event_hooks=client.event_hooks)

    monkeypatch.setattr(providers, "policy_http_client", mock_policy_client)
    base_url = "http://localhost:1234/v1"
    with pytest.raises(providers.EgressDenied):
        providers.synthesize_cited_report(
            "lmstudio",
            base_url=base_url,
            api_key="local",
            model="test",
            context={},
            evidence_records=records,
            snapshot_id=snapshot_id,
            egress_policy="offline",
        )
    assert len(attempts) == 1

    monkeypatch.setattr(
        queue, "_load_llm_settings", lambda: ("lmstudio", base_url, "local", "test", "en", 32000, False, "api_key")
    )
    options = {"_job_type": "llm_report", "_analysis_id": analysis.id, "llm_enabled": True, "egress_policy": "offline"}
    job = Job(
        case_id=analysis.case_id,
        pcap_path=analysis.pcap_path,
        kind=JobKind.LLM_REPORT,
        options_json=json.dumps(options),
    )
    job.id = repo.create_job(job)
    queue._run_llm_report_job(job, options, repo)

    saved = repo.get_analysis(analysis.id)
    assert len(attempts) == 2
    assert saved.report == "Existing saved report"
    assert saved.capture_metrics["report_egress"]["llm"]["blocked"] is True
    assert queue.WARNING_CLOUD_LLM_BLOCKED in saved.session_artifacts["report_warnings"]


def test_legacy_saved_report_uses_snapshot_and_persists_claims(tmp_path, monkeypatch):
    from app.ui.report_synthesis import synthesize_session_report

    repo, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    payload = _valid_response(records[0])
    monkeypatch.setattr(providers, "_request_cited_json", lambda **_: json.dumps(payload))

    narrative, preview = synthesize_session_report(
        "lmstudio",
        analysis_id=analysis.id,
        repo=repo,
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={},
    )

    saved = repo.get_analysis(analysis.id)
    assert preview is None
    assert narrative == saved.report
    assert payload["claims"][0]["statement"] in saved.report
    assert saved.session_artifacts["llm_report"]["snapshot_id"] == snapshot_id
    assert saved.session_artifacts["llm_report"]["claims"][0]["evidence_ids"] == [records[0]["id"]]


def test_legacy_unsaved_model_text_only_returns_as_preview(monkeypatch):
    from app.ui.report_synthesis import synthesize_session_report

    monkeypatch.setattr(providers, "synthesize_report", lambda *_, **__: "Unverified model text")
    narrative, preview = synthesize_session_report(
        "lmstudio",
        analysis_id=None,
        repo=None,
        base_url="http://localhost:1234",
        api_key="local",
        model="test",
        context={},
    )
    assert narrative is None
    assert preview == "Unverified model text"


def test_legacy_first_save_excludes_unverified_model_text(tmp_path, monkeypatch):
    from app.ui import cases_tab

    repo, analysis, _, _ = _saved_evidence(tmp_path)
    monkeypatch.setattr(
        cases_tab.st,
        "session_state",
        {
            "features": analysis.features,
            "__total_pkts": analysis.packet_count,
            "report": "Stale uncited model text",
            "llm_preview": "Unverified draft",
        },
    )
    saved = cases_tab._save_current_analysis(analysis.case_id, repo)
    assert repo.get_analysis(saved.id).report == ""


def _http_evidence_page(tmp_path, extra_rows=()):
    """Saved HTTP detector evidence exactly as the cited report reads it from a snapshot page."""
    import pandas as pd

    from app.pipeline.http_analysis import analyze_http

    http = analyze_http(
        pd.DataFrame(
            [
                {
                    "ts": 1_700_000_000.0,
                    "uid": "CbasicAuth1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "10.0.0.9",
                    "host": "intranet.example",
                    "method": "GET",
                    "uri": "/api/export?session_token=FAKE-TOKEN-0123456789&format=csv",
                    "username": "alice",
                    "password": "FAKE-PASSWORD",
                    "user_agent": "curl/8.4.0",
                },
                {
                    "ts": 1_700_000_060.0,
                    "uid": "CipLiteral1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "203.0.113.9",
                    "host": "203.0.113.9",
                    "method": "GET",
                    "uri": "http://svc:FAKE-USERINFO@203.0.113.9/stage2?id=FAKE-ID-777#FAKE-FRAGMENT",
                },
                *extra_rows,
            ]
        )
    )
    repo = CaseRepository(db_path=str(tmp_path / "http.db"))
    analysis = Analysis(
        case_id=repo.create_case(Case(title="http evidence")),
        pcap_path="capture.pcap",
        pcap_hash="c" * 64,
        packet_count=40,
        features={
            "flows": [],
            "http_analysis": http,
            "artifacts": {"urls": ["https://portal.example/login?next=%2Fhome&sso=FAKE-SSO-55"]},
        },
    )
    analysis.id = repo.save_analysis(analysis)
    page = EvidenceService(repo).query(analysis, "llm-test", limit=100)
    return analysis, page["items"]


def test_cited_prompt_keeps_http_paths_and_parameter_names_but_not_query_values(tmp_path):
    _, records = _http_evidence_page(tmp_path)
    serialized_records = json.dumps(records)
    assert "FAKE-TOKEN-0123456789" in serialized_records  # the saved snapshot still holds the full URI

    prompt = providers._cited_prompt({"packet_count": 40}, records, "US English")

    for secret in ("FAKE-TOKEN", "FAKE-USERINFO", "FAKE-ID-777", "FAKE-FRAGMENT", "FAKE-SSO-55", "FAKE-PASSWORD"):
        assert secret not in prompt
    assert "/api/export?session_token=[removed]&format=[removed]" in prompt
    assert "http://203.0.113.9/stage2?id=[removed]" in prompt
    assert "https://portal.example/login?next=[removed]&sso=[removed]" in prompt
    assert "intranet.example" in prompt and "basic_auth" in prompt


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/?a8Kq2ZpL0x", "/"),
        ("/?4111111111111111", "/"),
        ("/?1234567890123456789012345678=1", "/"),
        ("/?5f4dcc3b5aa765d61d8327deb882cf99&wsdl", "/?wsdl"),
        ("/?deadbeefdeadbeef=1", "/"),
        ("/?dG9rZW4tc2VjcmV0LXZhbHVl==", "/"),
        ("/?c2VjcmV0LXNlc3Npb24taWQtMDAwMQ=", "/"),
        ("/?YWJjZGU=", "/"),
        ("/?YWJjZGU==private&sort=", "/?sort=[removed]"),
        ("/?YWJjZA===private", "/"),
        ("/?eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc=", "/"),
        ("/?SESSIONTOKENa8Kq2ZpL0xYw=1", "/"),
        ("/?q=1&S3cr3tT0k3n9", "/?q=[removed]"),
        ("/?%64ebug=1&a+b=1&=x", "/"),
        ("/?WSDL&x&sort=&a=b=c", "/?WSDL&x&sort=[removed]&a=[removed]"),
        ("/?alice.smith&john.doe-1987&v2.test_flag&hunter2", "/?alice.smith&john.doe-1987&v2.test_flag&hunter2"),
        ("/?Ab7Xr2Qk9Np4Vj8M", "/"),
        ("/?abcdefghijklmnopqrstuvwxyz1234567890", "/"),
        ("/?debug%2Ftoken&x=1", "/?x=[removed]"),
        ("http://[bad/path?Ab7Xr2Qk9Np4Vj8M", "http://[bad/path"),
        ("/?dry-run&v2.test_flag&flag=123", "/?dry-run&v2.test_flag&flag=[removed]"),
        ("/download?file", "/download?file"),
        ("/search?q&x=1", "/search?q&x=[removed]"),
        ("/a?flag&token=FAKE-TOKEN#FAKE-FRAGMENT", "/a?flag&token=[removed]"),
        # An unclosed IPv6 bracket defeats urlsplit: the path and parameter names stay, values and userinfo go.
        ("http://[::1/admin/export?token=FAKE-TOKEN&debug", "http://[::1/admin/export?token=[removed]&debug"),
        ("http://svc:FAKE-USERINFO@[bad/stage2?id=FAKE-ID#FAKE-FRAGMENT", "http://[bad/stage2?id=[removed]"),
        ("/?AKIAIOSFODNN7EXAMPLE", "/"),
        ("/?xkqj9vbn2wpl4z8m1r5t", "/"),
        ("/?dG9rZW4tc2VjcmV0LXZhbHVl", "/"),
        ("/?eyJhbGciOiJSUzI1NiJ9", "/"),
        ("/?ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ", "/"),
        ("/?AbCdEfGhIjKlMnOpQrSt", "/"),
        ("/?qwertzuiopasdfghjklm", "/"),
        ("/?token_9f8e7d6c5b4a3210", "/"),
        ("/?debug&v2&json", "/?debug&v2&json"),
        ("/?debug&AKIAIOSFODNN7EXAMPLE&v2&xkqj9vbn2wpl4z8m1r5t&json&token=secret", "/?debug&v2&json&token=[removed]"),
        ("/?long_identifier_parameter=secret&dG9rZW4tc2VjcmV0LXZhbHVl", "/?long_identifier_parameter=[removed]"),
        # Finding 2: short/medium tokens, mostly-digit IDs, and ordinary/camelCase flags
        ("/?xkqjzvbnmwplr", "/"),
        ("/?QWERTZUIOPASD", "/"),
        ("/?a8f3k2m", "/"),
        ("/?4111-1111-1111-1111", "/"),
        ("/?123-45-6789", "/"),
        (
            "/?ipv6only&base64url&oauth2callback&withCredentials&showHiddenFiles&disablepagination",
            "/?ipv6only&base64url&oauth2callback&withCredentials&showHiddenFiles&disablepagination",
        ),
        # Finding 3: rule boundary pairs (non-hex so each rule is independently exercised)
        ("/?wxyz123", "/?wxyz123"),
        ("/?wxyz1234", "/"),
        ("/?there123", "/?there123"),
        ("/?there12345", "/"),
        ("/?THERE123", "/"),
        ("/?tag_deadbee", "/?tag_deadbee"),
        ("/?tag_deadbeef", "/"),
        ("/?xkqjzvbn2", "/"),
        ("/?qzxWvbKrtm", "/"),
        ("/?zpailxnsrongjqm", "/"),
        ("/?xkqjzvbnp", "/?xkqjzvbnp"),
        ("/?xkqjzvbnpm", "/"),
        ("/?GgHhJjKkGhg", "/?GgHhJjKkGhg"),
        ("/?GgHhJjKkMmG", "/"),
        ("/?abcd-efgh-ijkl-mnop", "/"),
        # Flag-only camelCase (...Id/...Js), PascalCase, and ALL-CAPS rescues
        (
            "/?customerId&enableJsApi&Authorization&SAMLResponse&__EVENTVALIDATION&__VIEWSTATEGENERATOR&__EVENTARGUMENT",
            "/?customerId&enableJsApi&Authorization&SAMLResponse&__EVENTVALIDATION&__VIEWSTATEGENERATOR&__EVENTARGUMENT",
        ),
        # Finding 4 (round 2): conservative key=value name check keeps ordinary names and drops 16+ char random keys
        ("/?Authorization=Bearer&customerId=42", "/?Authorization=[removed]&customerId=[removed]"),
        (
            "/?customerId=1&merchantId=2&transactionId=3&workspaceId=4&categoryId=5&advertisingId=6&enableJsApi=1",
            "/?customerId=[removed]&merchantId=[removed]&transactionId=[removed]&workspaceId=[removed]&categoryId=[removed]&advertisingId=[removed]&enableJsApi=[removed]",
        ),
        (
            "/?Authorization=x&AWSAccessKeyId=x&X-Amz-Security-Token=x&SAMLRequest=x&SAMLResponse=x",
            "/?Authorization=[removed]&AWSAccessKeyId=[removed]&X-Amz-Security-Token=[removed]&SAMLRequest=[removed]&SAMLResponse=[removed]",
        ),
        (
            "/?__EVENTVALIDATION=x&__VIEWSTATEGENERATOR=x&__EVENTARGUMENT=x&es2015=1&b2b2c=1&x1y2=1",
            "/?__EVENTVALIDATION=[removed]&__VIEWSTATEGENERATOR=[removed]&__EVENTARGUMENT=[removed]&es2015=[removed]&b2b2c=[removed]&x1y2=[removed]",
        ),
        ("/?xkqj9vbn2wpl4z8m1r5t=1", "/"),
        ("/?qwertzuiopasdfghjklm=secret", "/"),
        ("/?AKIAIOSFODNN7EXAMPLE=", "/"),
        ("/?4111-1111-1111-1111=1", "/"),
        (
            "/?ipv6only=1&withCredentials=true&qwertzuiopasdfghjklm=secret&deadbeef=1",
            "/?ipv6only=[removed]&withCredentials=[removed]",
        ),
        (
            "/api/v1/pods?allowWatchBookmarks=true&watch=true",
            "/api/v1/pods?allowWatchBookmarks=[removed]&watch=[removed]",
        ),
        (
            "/?allowWatchBookmarks=1&ignoreDefaultVisibility=1",
            "/?allowWatchBookmarks=[removed]&ignoreDefaultVisibility=[removed]",
        ),
        ("/?k9m2p7q4x8z3n6w1=1", "/"),
    ],
)
def test_request_target_keeps_flag_names_and_paths(target, expected):
    assert providers._minimize_request_target(target) == expected


def test_cited_prompt_keeps_flag_parameter_names_and_unparsed_paths(tmp_path):
    flag_rows = [
        {
            "ts": 1_700_000_120.0 + offset,
            "uid": uid,
            "id.orig_h": "10.0.0.5",
            "id.resp_h": host,
            "host": host,
            "method": "GET",
            "uri": uri,
        }
        for offset, (uid, host, uri) in enumerate(
            [
                ("CflagOnly1", "198.51.100.20", "/download?file&Ab7Xr2Qk9Np4Vj8M&deadbeefdeadbeef=1&key=FAKE-KEY-31"),
                ("CbadBracket1", "198.51.100.21", "http://[::1/admin/export?token=FAKE-TOKEN-99"),
            ]
        )
    ]
    _, records = _http_evidence_page(tmp_path, extra_rows=flag_rows)
    saved = json.dumps(records)
    assert "FAKE-KEY-31" in saved and "FAKE-TOKEN-99" in saved  # both rows reached saved evidence

    prompt = providers._cited_prompt({"packet_count": 40}, records, "US English")

    assert "/download?file&key=[removed]" in prompt
    assert "http://[::1/admin/export?token=[removed]" in prompt
    assert "deadbeefdeadbeef" in saved and "deadbeefdeadbeef" not in prompt
    assert "Ab7Xr2Qk9Np4Vj8M" in saved and "Ab7Xr2Qk9Np4Vj8M" not in prompt
    assert "FAKE-KEY-31" not in prompt and "FAKE-TOKEN-99" not in prompt
    assert "[unparsed request target]" not in prompt


def test_cited_request_failure_logs_error_class_not_provider_text(tmp_path, monkeypatch, caplog):
    import httpx
    from openai import BadRequestError

    _, analysis, records, snapshot_id = _saved_evidence(tmp_path)
    echo = "CASE-TEXT-MARKER echoed sk-FAKE-0123456789"
    response = httpx.Response(
        400,
        request=httpx.Request("POST", "http://localhost:1234/v1/chat/completions"),
        headers={"x-request-id": "req_8f2c1a"},
    )

    def reject(**kwargs):
        raise BadRequestError(f"Error code: 400 - {echo}", response=response, body={"error": echo})

    monkeypatch.setattr(providers, "_request_cited_json", reject)
    with caplog.at_level("INFO"):
        report = providers.synthesize_cited_report(
            "lmstudio",
            base_url="http://localhost:1234",
            api_key="local",
            model="test",
            context={"packet_count": 12, "features": analysis.features},
            evidence_records=records,
            snapshot_id=snapshot_id,
        )

    assert report.outcome == "fallback"
    assert "CASE-TEXT-MARKER" not in caplog.text and "sk-FAKE" not in caplog.text
    assert "BadRequestError" in caplog.text and "400" in caplog.text and "req_8f2c1a" in caplog.text
