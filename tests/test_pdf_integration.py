"""End-to-end PDF generation tests.

These tests exercise the complete PDF export path with **production-shape**
data — real dataclass instances (``CorrelationSignal``), real pandas
DataFrames for beacon scoring, and the same nested dict shapes the pipeline
produces. Unit tests alone missed bugs like the ``CorrelationSignal`` join
crash because they used simplified synthetic inputs.

Every production code path that contributes to the PDF has at least one
end-to-end assertion here. When adding new PDF sections, extend the
``test_full_pdf_with_all_sections`` fixture and add a targeted assertion.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import replace
from datetime import datetime

import pandas as pd
import pytest

from app.analysis.correlation import CorrelationResult, CorrelationSignal
from app.analysis.narrator import TimelineEvent
from app.contracts.findings import Finding
from app.detectors.registry import DetectionContext, run_detectors
from app.pipeline.http_analysis import analyze_http
from app.reports.pdf_generator import WEASYPRINT_AVAILABLE, PDFReportGenerator, ReportConfig

# ---------------------------------------------------------------------------
# Realistic fixtures — shaped exactly like live-pipeline output
# ---------------------------------------------------------------------------


@pytest.fixture
def realistic_features() -> dict:
    """Features dict matching parse_pcap_pyshark output structure."""
    return {
        "packet_count": 5_234,
        "pcap_hash": "a1b2c3d4e5f6",
        "flows": [
            {
                "src": "10.0.0.5",
                "dst": "8.8.8.8",
                "sport": 55001,
                "dport": 443,
                "proto": "TCP",
                "count": 245,
                "bytes": 32_768,
                "pkt_times": [1_700_000_000, 1_700_000_000 + 2],
                "first_ts": 1_700_000_000,
                "last_ts": 1_700_000_000 + 2,
            },
            {
                "src": "10.0.0.5",
                "dst": "1.1.1.1",
                "sport": 55002,
                "dport": 53,
                "proto": "UDP",
                "count": 40,
                "bytes": 2_048,
                "pkt_times": [1_700_000_060, 1_700_000_060 + 2],
                "first_ts": 1_700_000_060,
                "last_ts": 1_700_000_060 + 2,
            },
            {
                "src": "10.0.0.5",
                "dst": "34.12.37.224",
                "sport": 55004,
                "dport": 6888,
                "proto": "TCP",
                "count": 1_200,
                "bytes": 524_288,
                "pkt_times": [1_700_000_120, 1_700_000_120 + 2],
                "first_ts": 1_700_000_120,
                "last_ts": 1_700_000_120 + 2,
            },
            {
                "src": "10.0.0.6",
                "dst": "142.250.204.110",
                "sport": 55005,
                "dport": 443,
                "proto": "TCP",
                "count": 85,
                "bytes": 12_345,
                "pkt_times": [1_700_000_180, 1_700_000_180 + 2],
                "first_ts": 1_700_000_180,
                "last_ts": 1_700_000_180 + 2,
            },
        ],
        "artifacts": {
            "ips": ["8.8.8.8", "1.1.1.1", "34.12.37.224", "142.250.204.110", "10.0.0.5"],
            "domains": ["example.com", "malicious.dga.xyz", "dns.google"],
            "urls": ["https://example.com/api"],
            "hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
            "ja3": ["771,4865-4866-4867,0-23-65281-10-11-35,29-23-24,0"],
            "macs": ["aa:bb:cc:dd:ee:ff"],
        },
    }


@pytest.fixture
def realistic_correlations() -> list[CorrelationResult]:
    """CorrelationResult objects with nested CorrelationSignal dataclasses.

    The CorrelationSignal bug (TypeError on .join) would be caught here
    because we pass the real dataclass, not a dict or string list.
    """
    return [
        CorrelationResult(
            indicator="34.12.37.224",
            indicator_type="ip",
            signals=[
                CorrelationSignal("vt_detections", -12, 0.12, "virustotal"),
                CorrelationSignal("beacon_score", 0.96, 0.96, "beacon"),
                CorrelationSignal("abuseipdb", 85, 0.85, "abuseipdb"),
            ],
            composite_score=0.85,
            verdict="critical",
        ),
        CorrelationResult(
            indicator="malicious.dga.xyz",
            indicator_type="domain",
            signals=[
                CorrelationSignal("dga_domain", 0.92, 0.92, "dns"),
                CorrelationSignal("vt_detections", "5/94", 0.053, "virustotal"),
            ],
            composite_score=0.62,
            verdict="high",
        ),
        CorrelationResult(
            indicator="8.8.8.8",
            indicator_type="ip",
            signals=[
                CorrelationSignal("greynoise_malicious", "benign", 0.0, "greynoise"),
            ],
            composite_score=0.15,
            verdict="low",
        ),
    ]


@pytest.fixture
def realistic_beacon_df() -> pd.DataFrame:
    """beacon_df shape matching rank_beaconing output (emits "pkts", not "count")."""
    return pd.DataFrame(
        [
            {"src": "10.0.0.5", "dst": "34.12.37.224", "dport": 6888, "score": 0.964, "cv": 0.106, "pkts": 120},
            {"src": "54.254.33.127", "dst": "10.0.0.5", "dport": 58663, "score": 0.949, "cv": 0.052, "pkts": 85},
            {"src": "10.0.0.5", "dst": "142.250.204.110", "dport": 443, "score": 0.542, "cv": 0.312, "pkts": 42},
        ]
    )


@pytest.fixture
def realistic_osint() -> dict:
    return {
        "ips": {
            "34.12.37.224": {
                "vt": {"data": {"attributes": {"reputation": -12, "last_analysis_stats": {"malicious": 5}}}},
                "abuseipdb": {"data": {"abuseConfidenceScore": 85}},
                "greynoise": {"classification": "malicious"},
            },
            "8.8.8.8": {
                "vt": {"data": {"attributes": {"reputation": 0}}},
                "greynoise": {"classification": "benign"},
            },
        },
        "domains": {
            "malicious.dga.xyz": {
                "vt": {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 89}}}},
            },
        },
    }


@pytest.fixture
def realistic_dns_analysis() -> dict:
    return {
        "total_records": 106,
        "unique_domains": 32,
        "alerts": {"dga_count": 1, "tunneling_count": 0, "fast_flux_count": 2},
        "dga_detections": [
            {"domain": "malicious.dga.xyz", "score": 0.92, "is_dga": True},
        ],
        "tunneling_detections": [],
    }


@pytest.fixture
def realistic_tls_analysis() -> dict:
    return {
        "total_certs": 3,
        "certificates": [
            {"subject": "example.com", "issuer": "Let's Encrypt", "valid_until": "2026-12-01"},
        ],
        "alerts": [
            {"type": "self_signed", "dst_ip": "34.12.37.224", "severity": "high", "cert": "CN=bad.local"},
        ],
    }


@pytest.fixture
def realistic_yara_results() -> dict:
    return {
        "scanned": 8,
        "matched": 1,
        "yara_available": True,
        "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "clean": 7},
        "results": [
            {
                "file_name": "payload_1.bin",
                "src_ip": "34.12.37.224",
                "severity": "high",
                "has_matches": True,
                "matches": [{"rule_name": "CobaltStrike_Beacon", "rule_tags": ["apt", "c2"]}],
            },
        ],
    }


@pytest.fixture
def realistic_geoip_data() -> list[dict]:
    return [
        {"ip": "8.8.8.8", "country": "United States", "city": "Mountain View", "lat": 37.386, "lon": -122.083},
        {"ip": "1.1.1.1", "country": "Australia", "city": "Sydney", "lat": -33.494, "lon": 143.210},
        {"ip": "34.12.37.224", "country": "United States", "city": "Kansas City", "lat": 39.099, "lon": -94.578},
    ]


@pytest.fixture
def realistic_findings() -> list[Finding]:
    """Detector findings from the real HTTP analyzer and registry, as ``Analysis.findings`` holds them.

    The registry emits a high "Cleartext HTTP Basic authentication" finding and a medium
    "Suspicious HTTP User-Agent" finding. The medium one is then marked benign the way
    ``FindingStore._apply_finding_suppressions`` overlays a rule, so the report must
    leave it out of the active list.
    """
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
                    "uri": "/admin",
                    "username": "alice",
                    "password": "not-a-real-password",
                },
                {
                    "ts": 1_700_000_060.0,
                    "uid": "CtoolingUA1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "34.12.37.224",
                    "host": "34.12.37.224",
                    "method": "GET",
                    "uri": "/stage2",
                    "user_agent": "python-requests/2.31",
                },
            ]
        )
    )
    features = {"flows": [], "http_analysis": http, "artifacts": {"ips": ["10.0.0.5", "34.12.37.224"]}}
    findings, _versions = run_detectors(DetectionContext(features=features))
    by_title = {finding.title: finding for finding in findings}
    assert set(by_title) == {"Cleartext HTTP Basic authentication", "Suspicious HTTP User-Agent"}
    assert by_title["Cleartext HTTP Basic authentication"].severity == "high"
    return [
        by_title["Cleartext HTTP Basic authentication"],
        replace(by_title["Suspicious HTTP User-Agent"], suppressed=True, suppression_reason="Approved scanner"),
    ]


@pytest.fixture
def full_report_html(
    realistic_features,
    realistic_correlations,
    realistic_beacon_df,
    realistic_osint,
    realistic_dns_analysis,
    realistic_tls_analysis,
    realistic_yara_results,
    realistic_geoip_data,
    realistic_findings,
) -> str:
    """Complete report HTML built from the production-shape fixtures above.

    Section structure (numbering, TOC, headings, timestamps) is asserted on
    the HTML directly, so no WeasyPrint render is required.
    """
    gen = PDFReportGenerator(ReportConfig(title="Section Registry Test"))
    return gen._build_html(
        # Realistic LLM output includes its own numbered headings — they must
        # never collide with the registry's numbered section <h2>s.
        report_md="# Test\n\n## 2. Key Findings\n\nBody.\n\n## 3. Recommendations\n\nMore.",
        features=realistic_features,
        osint=realistic_osint,
        yara_results=realistic_yara_results,
        dns_analysis=realistic_dns_analysis,
        tls_analysis=realistic_tls_analysis,
        case_info={"id": "CASE-001", "title": "Registry Test"},
        beacon_df=realistic_beacon_df,
        correlations=realistic_correlations,
        geoip_data=realistic_geoip_data,
        findings=realistic_findings,
    )


# ---------------------------------------------------------------------------
# End-to-end tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint not installed")
class TestFullPDFGeneration:
    """Exercise the complete generate() path with production-shape data."""

    def test_full_pdf_with_all_sections(
        self,
        realistic_features,
        realistic_correlations,
        realistic_beacon_df,
        realistic_osint,
        realistic_dns_analysis,
        realistic_tls_analysis,
        realistic_yara_results,
        realistic_geoip_data,
        realistic_findings,
    ):
        """Full report with every section populated and every data type realistic.

        This is the canonical pre-commit smoke test for PDF export. If this
        fails, the LLM-Analysis 'Generate PDF Report' button is broken.
        """
        gen = PDFReportGenerator(
            ReportConfig(
                title="Integration Test Report",
                analyst="pytest",
                organization="pcap-hunter CI",
                classification="TLP:CLEAR",
            )
        )

        pdf = gen.generate(
            report_md=(
                "# Executive Summary\n\n"
                "Critical C2 beacon to 34.12.37.224 observed with high regularity.\n\n"
                "## Key Findings\n- DGA domain\n- Self-signed cert\n"
            ),
            features=realistic_features,
            osint=realistic_osint,
            yara_results=realistic_yara_results,
            dns_analysis=realistic_dns_analysis,
            tls_analysis=realistic_tls_analysis,
            case_info={"id": "CASE-001", "title": "E2E Test", "severity": "critical"},
            beacon_df=realistic_beacon_df,
            correlations=realistic_correlations,
            geoip_data=realistic_geoip_data,
            findings=realistic_findings,
        )

        assert pdf is not None, "PDF generation returned None — see error logs"
        assert len(pdf.content) > 10_000, "PDF unreasonably small — likely missing sections"
        assert pdf.page_count >= 3, f"Expected at least 3 pages, got {pdf.page_count}"
        assert pdf.content[:4] == b"%PDF", "Output is not a valid PDF file"
        assert pdf.filename.endswith(".pdf")
        assert isinstance(pdf.generated_at, datetime)

    def test_html_contains_every_expected_section(
        self,
        realistic_features,
        realistic_correlations,
        realistic_beacon_df,
        realistic_osint,
        realistic_dns_analysis,
        realistic_tls_analysis,
        realistic_yara_results,
        realistic_geoip_data,
        realistic_findings,
        monkeypatch,
    ):
        """Verify section IDs and key tokens appear in the generated HTML."""
        gen = PDFReportGenerator(ReportConfig(title="Section Coverage Test"))

        def reject_subprocess(*args, **kwargs):
            pytest.fail("PDF chart rendering attempted to start a subprocess")

        monkeypatch.setattr(subprocess, "Popen", reject_subprocess)
        timeline = [
            TimelineEvent(
                timestamp=datetime(2026, 1, 1),
                event_type="c2_beacon",
                description="Observed beacon",
                severity="high",
                dest_ip="34.12.37.224",
            ).to_dict()
        ]
        html = gen._build_html(
            report_md="# Test\n\nBody.",
            cited_report=_resolved_cited_report(),
            features=realistic_features,
            osint=realistic_osint,
            yara_results=realistic_yara_results,
            dns_analysis=realistic_dns_analysis,
            tls_analysis=realistic_tls_analysis,
            case_info=None,
            beacon_df=realistic_beacon_df,
            correlations=realistic_correlations,
            geoip_data=realistic_geoip_data,
            attack_timeline=timeline,
            findings=realistic_findings,
        )

        # Section anchors
        assert 'id="summary"' in html
        assert 'id="llm-claims"' in html
        assert "evidence-001" in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "<script>alert(1)</script>" not in html
        # Detector findings: the active high finding is listed; the benign-marked one is only counted.
        assert 'id="findings"' in html
        findings_section = html.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
        assert "<td>Cleartext HTTP Basic authentication</td>" in findings_section
        assert "<td>Suspicious HTTP User-Agent</td>" not in findings_section
        assert "intranet.example" in findings_section
        assert "1 finding marked benign is not listed" in findings_section
        assert 'id="charts"' in html
        charts = html.split('<section id="charts">', 1)[1].split("</section>", 1)[0]
        assert "data:image/png" not in charts
        blocks = re.findall(r'<div class="chart-block"><h3>([^<]+)</h3>(.*?)</div>', charts, re.S)
        assert [title for title, _ in blocks] == [
            "Protocol Distribution",
            "Top Source IPs",
            "Top Destination IPs",
            "Top Destination Ports",
            "Flow Timeline",
            "Network Graph",
            "Geographic Distribution",
            "Attack Timeline",
        ]
        for _, svg in blocks:
            assert "<svg " in svg
            assert 'role="img"' in svg
            assert 'aria-label="' in svg

        assert 'id="correlations"' in html
        assert 'id="iocs"' in html
        assert 'id="osint"' in html
        assert 'id="dns"' in html
        assert 'id="tls"' in html
        assert 'id="yara"' in html
        assert 'id="beacons"' in html
        assert 'id="flows"' in html
        assert 'id="appendix"' in html

        # CorrelationSignal rendering — the bug that started this whole test file
        assert "34.12.37.224" in html
        assert "vt_detections" in html
        assert "beacon_score" in html
        assert "critical" in html.lower()
        assert "Geographic Distribution" in html
        assert "Attack Timeline" in html

        # Beacon DataFrame rendering
        assert "0.964" in html or "0.96" in html  # beacon score
        # Packets column must read the "pkts" key emitted by rank_beaconing
        assert "<td>120</td>" in html

        # YARA match rendering
        assert "CobaltStrike_Beacon" in html

    def test_html_document_carries_the_pdf_sections_with_screen_styles(
        self,
        realistic_features,
        realistic_correlations,
        realistic_beacon_df,
        realistic_osint,
        realistic_dns_analysis,
        realistic_tls_analysis,
        realistic_yara_results,
        realistic_geoip_data,
    ):
        """The on-screen HTML report renders the same sections as the PDF body, without script."""
        gen = PDFReportGenerator(ReportConfig(title='Case <script>alert("t")</script>'))
        inputs = {
            "report_md": "# Findings\n\nBeacon <script>alert(1)</script> observed.",
            "features": realistic_features,
            "osint": realistic_osint,
            "yara_results": realistic_yara_results,
            "dns_analysis": realistic_dns_analysis,
            "tls_analysis": realistic_tls_analysis,
            "case_info": None,
            "beacon_df": realistic_beacon_df,
            "correlations": realistic_correlations,
            "geoip_data": realistic_geoip_data,
        }

        document = gen.render_html_document(**inputs)
        pdf_html = gen._build_html(**inputs)

        section_ids = re.findall(r'<section id="([^"]+)"', pdf_html)
        assert section_ids
        assert re.findall(r'<section id="([^"]+)"', document) == section_ids
        assert "<script" not in document.lower()
        assert "<title>Case &lt;script&gt;" in document
        head = document.split("</head>", 1)[0]
        assert '<meta name="viewport"' in head
        assert "@page" in head and "@media screen" in head
        assert "<svg " in document

    def test_pdf_without_charts_still_works(self, realistic_features):
        """include_charts=False skips the section cleanly."""
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        pdf = gen.generate(report_md="# T\n\nBody.", features=realistic_features)
        assert pdf is not None
        assert b"%PDF" in pdf.content[:10]

    def test_correlation_edge_cases_do_not_crash(self):
        """Empty signals, mixed dict/dataclass — none should blow up generation."""
        gen = PDFReportGenerator()

        # Mix: dataclass, dict-with-list-of-dicts, dict-with-strings, empty signals
        correlations = [
            CorrelationResult(indicator="1.1.1.1", indicator_type="ip", signals=[], composite_score=0.0, verdict="low"),
            {"indicator": "2.2.2.2", "verdict": "medium", "signals": [{"name": "beacon_score"}]},
            {"indicator": "3.3.3.3", "verdict": "high", "signals": ["legacy_string_signal"]},
            {"indicator": "4.4.4.4", "verdict": "info", "signals": "single_string"},
        ]
        html = gen._render_correlation_section(correlations)
        # Every indicator should appear in the output
        for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"):
            assert ip in html, f"Missing indicator {ip} in correlation section"

    def test_pdf_generation_with_missing_optional_fields(self):
        """Verify the minimum-data path (no osint, no yara, etc.) works."""
        gen = PDFReportGenerator()
        pdf = gen.generate(
            report_md="# Minimal",
            features={"flows": [], "artifacts": {"ips": [], "domains": [], "urls": [], "hashes": [], "ja3": []}},
        )
        assert pdf is not None
        assert b"%PDF" in pdf.content[:10]


class TestSectionRegistry:
    """One ordered registry drives section numbering and the TOC.

    Regression targets: the report used to ship TWO sections numbered "2.",
    unnumbered correlation/beacon sections, a beacon heading duplicated across
    the empty/data code paths, and a hand-built TOC that could disagree with
    the rendered body.
    """

    def test_section_numbering_is_sequential_and_unique(self, full_report_html):
        nums = [int(m.group(1)) for m in re.finditer(r"<h2>(\d+)\. ", full_report_html)]
        assert nums, "no numbered <h2> section headings found"
        assert nums == list(range(1, len(nums) + 1)), f"section numbers broken: {nums}"

    def test_toc_entries_match_rendered_sections_in_order(self, full_report_html):
        toc_ids = re.findall(r'<li><a href="#([a-z-]+)">', full_report_html)
        body_ids = [b for b in re.findall(r'<section id="([a-z-]+)"', full_report_html) if b in toc_ids]
        assert toc_ids, "TOC rendered no entries"
        assert toc_ids == body_ids

    def test_beacon_heading_appears_once(self, full_report_html):
        assert full_report_html.count("C2 Beacon Analysis</h2>") == 1

    def test_llm_content_headings_demoted_below_section_level(self, full_report_html):
        """LLM markdown headings (## N. Foo) must become h4 inside the summary,
        never h2 — h2 is reserved for registry-numbered section headings."""
        assert "<h4>2. Key Findings</h4>" in full_report_html
        assert "<h2>2. Key Findings</h2>" not in full_report_html
        assert "<h4>3. Recommendations</h4>" in full_report_html

    def test_beacon_heading_appears_once_with_empty_dataframe(self, realistic_features):
        """The empty-DataFrame path must emit the same single heading."""
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        html = gen._build_html(
            report_md="# T\n\nBody.",
            features=realistic_features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            beacon_df=pd.DataFrame(),
            correlations=None,
        )
        assert html.count("C2 Beacon Analysis</h2>") == 1

    def test_numbering_stays_sequential_when_conditional_sections_absent(self, realistic_features):
        """With charts/correlations/beacons/osint/dns/tls/yara absent, the
        surviving sections must still be numbered 1..N and match the TOC."""
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        html = gen._build_html(
            report_md="# T\n\nBody.",
            features=realistic_features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            beacon_df=None,
            correlations=None,
        )
        nums = [int(m.group(1)) for m in re.finditer(r"<h2>(\d+)\. ", html)]
        assert nums == list(range(1, len(nums) + 1)), f"section numbers broken: {nums}"
        toc_ids = re.findall(r'<li><a href="#([a-z-]+)">', html)
        body_ids = [b for b in re.findall(r'<section id="([a-z-]+)"', html) if b in toc_ids]
        assert toc_ids == body_ids
        assert toc_ids == ["summary", "iocs", "flows", "appendix"]

    def test_report_timestamp_is_timezone_aware(self, full_report_html):
        assert re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})? [A-Z]{2,5}", full_report_html)

    def test_detector_findings_follow_the_summary_in_toc(self, full_report_html):
        toc_ids = re.findall(r'<li><a href="#([a-z-]+)">', full_report_html)
        assert toc_ids[:2] == ["summary", "findings"]
        assert "<h2>2. Detector Findings</h2>" in full_report_html

    def test_cited_claims_and_detector_findings_number_in_registry_order(self, realistic_features, realistic_findings):
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        html = gen._build_html(
            report_md="# T\n\nBody.",
            cited_report=_resolved_cited_report(),
            features=realistic_features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            findings=realistic_findings,
        )
        toc_ids = re.findall(r'<li><a href="#([a-z-]+)">', html)
        body_ids = [b for b in re.findall(r'<section id="([a-z-]+)"', html) if b in toc_ids]
        assert toc_ids == body_ids
        assert toc_ids == ["summary", "llm-claims", "findings", "iocs", "flows", "appendix"]
        assert "<h2>2. Evidence-Cited AI Claims</h2>" in html
        assert "<h2>3. Detector Findings</h2>" in html


def _resolved_cited_report() -> dict:
    """A resolved cited report in the saved shape the renderer validates with CitedReport."""
    return {
        "schema_version": 1,
        "outcome": "resolved",
        "summary": "Observed indicator.",
        "claims": [
            {
                "statement": "Observed <script>alert(1)</script> indicator",
                "severity": "high",
                "confidence": "medium",
                "evidence_ids": ["evidence-001"],
                "techniques": [],
                "evidence": [
                    {
                        "id": "evidence-001",
                        "type": "ip",
                        "value": "198.51.100.7",
                        "investigate_url": "/investigate",
                    }
                ],
            }
        ],
        "snapshot_id": "snapshot-001",
        "prompted_evidence_count": 1,
        "dropped_claims": 0,
    }


def _findings_section(html: str) -> str:
    return html.split('<section id="findings">', 1)[1].split("</section>", 1)[0]


class TestDetectorFindingsSection:
    """The handoff report carries the detector findings the Findings screen shows (D-V2 / F-2)."""

    def _html(self, realistic_features, findings) -> str:
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        return gen._build_html(
            report_md="",
            features=realistic_features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            findings=findings,
        )

    def test_active_findings_rank_by_severity_with_escaped_text(self, realistic_features, realistic_findings):
        active_high = realistic_findings[0]
        medium = Finding.create(
            detector="http",
            detector_version="1",
            key={"kind": "ua", "src": "10.0.0.6"},
            category="http",
            severity="medium",
            confidence=0.6,
            title="Suspicious <b>agent</b>",
            summary="Host <script>alert(1)</script> used a tooling User-Agent",
            entities={"ips": ["10.0.0.6"], "hosts": ["tools.example"]},
            mitre_techniques=["T1071.001"],
        )
        section = _findings_section(self._html(realistic_features, [medium, active_high]))

        assert section.index("Cleartext HTTP Basic authentication") < section.index("Suspicious &lt;b&gt;agent")
        assert "<script>" not in section and "<b>agent" not in section
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in section
        assert "T1071.001" in section
        assert "2 active findings" in section

    def test_every_finding_marked_benign_leaves_a_clear_note(self, realistic_features, realistic_findings):
        suppressed = [
            replace(finding, suppressed=True, suppression_reason="Reviewed") for finding in realistic_findings
        ]
        section = _findings_section(self._html(realistic_features, suppressed))

        assert "No active detector findings." in section
        assert "2 findings marked benign are not listed" in section
        assert "Cleartext HTTP Basic authentication" not in section

    def test_empty_finding_list_says_none_were_recorded(self, realistic_features):
        section = _findings_section(self._html(realistic_features, []))
        assert "No detector findings were recorded for this analysis." in section

    def test_saved_finding_dicts_render_like_dataclasses(self, realistic_features, realistic_findings):
        section = _findings_section(self._html(realistic_features, [item.to_dict() for item in realistic_findings]))
        assert "<td>Cleartext HTTP Basic authentication</td>" in section
        assert "1 finding marked benign is not listed" in section

    def test_section_is_omitted_when_findings_are_not_supplied(self, realistic_features):
        assert 'id="findings"' not in self._html(realistic_features, None)

    def test_malformed_findings_are_counted_without_failing_the_report(self, realistic_features, realistic_findings):
        good = realistic_findings[0]
        gap_in_entities = replace(
            good, id="f-gap", title="Entity list with a gap", entities={"ips": [None, "10.0.0.77"]}
        )
        null_entities = replace(good, id="f-null-entities", title="Null entity map", entities=None)
        null_severity = replace(good, id="f-null-severity", title="Null severity", severity=None)
        saved_null_entities = {**good.to_dict(), "id": "f-saved-null", "title": "Saved null entities", "entities": None}

        html = self._html(
            realistic_features,
            [gap_in_entities, null_entities, null_severity, saved_null_entities, "not a finding", good],
        )
        section = _findings_section(html)

        assert "<td>Cleartext HTTP Basic authentication</td>" in section
        assert "<td>Entity list with a gap</td>" in section
        assert "<td>ips: 10.0.0.77</td>" in section
        for title in ("Null entity map", "Null severity", "Saved null entities"):
            assert title not in section
        assert "2 active findings, ordered by severity." in section
        assert "4 malformed findings could not be shown." in section
        assert 'id="iocs"' in html and 'id="appendix"' in html  # the rest of the report still renders

    def test_one_malformed_finding_uses_the_singular_note(self, realistic_features, realistic_findings):
        broken = replace(realistic_findings[0], mitre_techniques=None)
        section = _findings_section(self._html(realistic_features, [broken]))
        assert "No active detector findings." in section
        assert "1 malformed finding could not be shown." in section


_HOSTILE_COUNT = '<img src=x onerror=alert(1)><b class="injected">'


def _report_section(html: str, sec_id: str) -> str:
    return html.split(f'<section id="{sec_id}">', 1)[1].split("</section>", 1)[0]


class TestHostileCountFields:
    """Saved counts and scores are report text, so a result that skipped validation cannot inject markup (N-2)."""

    def test_hostile_counts_and_scores_render_as_escaped_text(
        self, realistic_features, realistic_yara_results, realistic_beacon_df
    ):
        from app.pipeline.dns_analysis import analyze_dns
        from app.pipeline.tls_certs import analyze_certificates

        # Real stage output, then the count fields replaced the way an unvalidated agent result could hold them.
        dns_log = pd.DataFrame(
            [
                {
                    "ts": 1_700_000_000.0 + index,
                    "query": query,
                    "qtype_name": "A",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "10.0.0.1",
                    "rcode_name": "NOERROR",
                    "answers": "-",
                    "TTLs": "-",
                }
                for index, query in enumerate(["xkqzvbwtplmrnf.com", "www.google.com"])
            ]
        )
        dns = analyze_dns({"dns.log": dns_log})
        assert dns["dga_detections"], "the DGA-like name must reach the DGA table"
        dns.update(total_records=_HOSTILE_COUNT, unique_domains=_HOSTILE_COUNT, unique_dns_servers=_HOSTILE_COUNT)
        dns["alerts"].update(dga_count=_HOSTILE_COUNT, tunneling_count=_HOSTILE_COUNT, fast_flux_count=_HOSTILE_COUNT)
        dns["dga_detections"][0]["score"] = _HOSTILE_COUNT

        tls = analyze_certificates(zeek_tables={})
        tls.update(total_certificates=_HOSTILE_COUNT, self_signed=_HOSTILE_COUNT, expired=_HOSTILE_COUNT)
        tls["certificates"] = [
            {
                "subject_cn": "c2-panel.net",
                "issuer_cn": "c2-panel.net",
                "not_after": "2027-01-01T00:00:00+00:00",
                "is_self_signed": True,
                "risk_score": _HOSTILE_COUNT,
            }
        ]

        severities = ("critical", "high", "medium", "low", "clean")
        yara = {
            **realistic_yara_results,
            "scanned": _HOSTILE_COUNT,
            "matched": _HOSTILE_COUNT,
            "rule_count": _HOSTILE_COUNT,
            "by_severity": dict.fromkeys(severities, _HOSTILE_COUNT),
        }
        beacons = realistic_beacon_df.assign(pkts=_HOSTILE_COUNT)
        features = {
            **realistic_features,
            "flows": [{**flow, "count": _HOSTILE_COUNT} for flow in realistic_features["flows"]],
        }

        html = PDFReportGenerator(ReportConfig(include_charts=False)).render_html_document(
            report_md="",
            features=features,
            yara_results=yara,
            dns_analysis=dns,
            tls_analysis=tls,
            beacon_df=beacons,
        )

        assert '<b class="injected">' not in html and "<img src=x" not in html
        escaped = "&lt;img src=x onerror=alert(1)&gt;&lt;b class=&quot;injected&quot;&gt;"
        expected = {"dns": 7, "tls": 4, "yara": 8, "beacons": len(beacons), "flows": len(features["flows"])}
        assert {sec_id: _report_section(html, sec_id).count(escaped) for sec_id in expected} == expected
        assert "<td>c2-panel.net</td>" in _report_section(html, "tls")
        assert "<td>CobaltStrike_Beacon</td>" in _report_section(html, "yara")

    def test_numeric_counts_and_scores_keep_their_display(self, full_report_html):
        dns = _report_section(full_report_html, "dns")
        assert '<span class="stat-value">106</span>' in dns
        assert "DGA Detection: 1 suspicious domains" in dns and "Fast Flux: 2 domains" in dns
        assert "<td>malicious.dga.xyz</td><td>0.92</td>" in dns
        assert "<td>0.96</td><td>120</td>" in _report_section(full_report_html, "beacons")  # numpy score and pkts
        yara = _report_section(full_report_html, "yara")
        assert '<div class="stat-box alert-box">' in yara and "Clean: 7" in yara
        assert "<td>1200</td>" in _report_section(full_report_html, "flows")


class TestExecutiveSummaryFallback:
    """An analysis without a saved narrative must not open on a blank section (F-2)."""

    @pytest.mark.parametrize("report_md", ["", "   \n\n  "])
    def test_missing_narrative_renders_a_sentence(self, realistic_features, report_md):
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        html = gen._build_html(
            report_md=report_md,
            features=realistic_features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
        )
        summary = html.split('<div class="summary-content">', 1)[1].split("</div>", 1)[0]
        assert "No AI narrative has been generated for this analysis." in summary
        assert "<h2>1. Executive Summary</h2>" in html


class TestLLMMarkdownTableRendering:
    """The LLM Risk Matrix / IOC Summary are emitted as GitHub-flavored pipe
    tables. They must render as real <table> HTML inside the summary section,
    not leak as literal pipe characters."""

    RISK_MATRIX_MD = (
        "## Risk Assessment\n\n"
        "Overall risk is HIGH.\n\n"
        "| Category | Key Findings | Likelihood | Impact | Risk |\n"
        "|---|---|---|---|---|\n"
        "| Network / C2 | Beacon to 34.12.37.224 at 60s intervals | High | High | Critical |\n"
        "| DNS | None observed | Low | Low | Low |\n"
        "| TLS / Encryption | Self-signed cert on port 6888 | Medium | Medium | Medium |\n"
    )

    def _summary_html(self, realistic_features) -> str:
        gen = PDFReportGenerator(ReportConfig(include_charts=False))
        html = gen._build_html(
            report_md=self.RISK_MATRIX_MD,
            features=realistic_features,
            osint=None,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
            beacon_df=None,
            correlations=None,
        )
        # Slice out the summary section so assertions can't pass via the
        # registry-rendered .data-table sections elsewhere in the document.
        start = html.index('class="summary-content"')
        end = html.index("</section>", start)
        return html[start:end]

    def test_pipe_table_renders_as_html_table_in_summary(self, realistic_features):
        summary = self._summary_html(realistic_features)
        assert "<table>" in summary
        assert "<th>Category</th>" in summary
        assert "<th>Likelihood</th>" in summary
        assert "<td>None observed</td>" in summary
        assert "34[.]12[.]37[.]224" in summary

    def test_pipe_table_does_not_leak_as_literal_text(self, realistic_features):
        summary = self._summary_html(realistic_features)
        assert "| Category |" not in summary
        assert "|---|" not in summary

    def test_summary_tables_are_styled_by_generic_table_css(self):
        """LLM content lives in .summary-content; the stylesheet's generic
        table/th/td rules (border, navy header, padding) must cover it."""
        styles = PDFReportGenerator(ReportConfig())._get_styles()
        # Generic selectors — not scoped to .data-table — so summary tables inherit them
        assert re.search(r"(^|\})\s*table\s*\{[^}]*border-collapse", styles, re.DOTALL)
        assert re.search(r"th,\s*td\s*\{[^}]*border", styles, re.DOTALL)
        assert re.search(r"(^|\})\s*th\s*\{[^}]*background-color", styles, re.DOTALL)
        # No .summary-content rule may disable table display
        assert ".summary-content table { display: none" not in styles
