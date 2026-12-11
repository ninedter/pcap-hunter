"""Tests for PDF report generation module."""

import hashlib
import re
import time
from base64 import b64decode
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

# Import pdf_generator FIRST — it runs _ensure_dyld_path() at module load
# time which fixes the WeasyPrint native-lib lookup on macOS. Importing
# weasyprint directly here would run before that fix and incorrectly
# report WeasyPrint as unavailable.
from app.reports.pdf_generator import (
    WEASYPRINT_AVAILABLE,
    PDFReport,
    PDFReportGenerator,
    ReportConfig,
    _report_url_fetcher,
)


@pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="WeasyPrint is unavailable")
def test_report_resource_policy_allows_embedded_png_only():
    png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/aU8AAAAASUVORK5CYII="
    resource = _report_url_fetcher(f"data:image/png;base64,{png}")
    try:
        assert resource.read() == b64decode(png)
    finally:
        resource.close()
    for url in ("http://127.0.0.1/private", "file:///tmp/private", "data:text/html;base64,PGgxPkJvb208L2gxPg=="):
        with pytest.raises(ValueError, match="External report resources are disabled"):
            _report_url_fetcher(url)


@pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="WeasyPrint is unavailable")
def test_report_markdown_image_cannot_trigger_network_request():
    requested = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requested.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        generator = PDFReportGenerator(ReportConfig(include_charts=False))
        report = generator.generate(
            report_md=f"![untrusted](http://127.0.0.1:{server.server_port}/probe.png)",
            features={},
        )
        assert report is not None
        assert report.content.startswith(b"%PDF")
        assert requested == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_pdf_narrative_defangs_links_and_indicators():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    html = generator._render_executive_summary(
        'See [advisory](https://example.com/x "title") and [reference][r] from 8.8.8.8.\n\n'
        "[r]: https://other.example/path"
    )
    assert "href=" not in html
    assert "https://" not in html
    assert "example[.]com" in html
    assert "8[.]8[.]8[.]8" in html


def test_dense_narrative_renders_promptly():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    started = time.perf_counter()
    result = generator._render_executive_summary("[" * 20_000 + " <unsafe>")
    assert time.perf_counter() - started < 0.8
    assert "<unsafe>" not in result and "&lt;unsafe&gt;" in result


def test_indicator_rich_narrative_keeps_its_markdown_structure():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    rows = [
        "## Findings",
        "",
        "**Observed** repeated connections from `10.0.5.23`.",
        "",
        "## Indicators of Compromise",
        "",
        "| Host | Address | Evidence |",
        "|---|---|---|",
    ]
    rows.extend(f"| cdn{i}.update-check.example.net | 203.0.113.{i} | `conn_log` **observed** |" for i in range(1, 121))
    rows.extend(["", "## Recommended Actions", "", "Review *outbound* connections."])
    result = generator._render_executive_summary("\n".join(rows))
    assert "<h4>Indicators of Compromise</h4>" in result
    assert "<strong>Observed</strong>" in result and "<em>outbound</em>" in result
    assert "<table>" in result and result.count("<td>") == 360
    assert "203[.]0[.]113[.]120" in result and "cdn120[.]update-check[.]example[.]net" in result
    assert "<code>conn_log</code>" in result and "<pre>" not in result


def test_large_indicator_table_and_finding_paragraphs_keep_markdown():
    addresses = [f"203.0.{i // 250}.{i % 250 + 1}" for i in range(300)]
    paragraphs = []
    for group in range(10):
        observations = " ".join(
            f"Host `10.0.{group}.{i + 1}` contacted {address} at *regular intervals* with a low jitter_score. "
            f"Evidence from `dns_log` links cdn{i + 1}.example.net to this host."
            for i, address in enumerate(addresses[group * 8 : (group + 1) * 8])
        )
        paragraphs.append(f"**Finding {group + 1}.** {observations}")
    table = ["| Indicator | Source | Context |", "|---|---|---|"]
    table.extend(
        f"| {address} | `conn_log` | Observed during the capture, first seen at 2026-12-01T10:00:00Z. "
        "DNS correlation is pending. |"
        for address in addresses
    )
    narrative = "\n\n".join(["## Findings", *paragraphs, "## Indicators of Compromise", "\n".join(table)])
    assert 46_000 <= len(narrative) <= 51_000

    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    rendered = generator._render_executive_summary(narrative)
    assert "<h4>Indicators of Compromise</h4>" in rendered
    assert "<strong>Finding 10.</strong>" in rendered and rendered.count("<em>regular intervals</em>") == 80
    assert rendered.count("<td>") == 900 and rendered.count("<code>conn_log</code>") == 300
    assert "<td>203[.]0[.]1[.]50</td>" in rendered


@pytest.mark.parametrize(
    ("pattern", "copies", "tail"),
    [
        ("a\n-\n", 16_000, ""),
        ("a\n=\n", 16_000, ""),
        ("---\n", 16_000, ""),
        ("# a\n", 16_000, ""),
        ("[", 500, "a " * 32_000),
        ("`", 500, "a " * 32_000),
        ('"', 65_536, ""),
        ("<", 65_536, ""),
        ("&", 65_536, ""),
        (">", 65_536, ""),
    ],
    ids=[
        "setext-dash",
        "setext-equals",
        "rules",
        "atx-headings",
        "open-brackets",
        "backticks",
        "quotes",
        "less-than",
        "ampersands",
        "greater-than",
    ],
)
def test_costly_narrative_renders_promptly_as_wrapped_plain_text(pattern, copies, tail):
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    started = time.perf_counter()
    result = generator._render_executive_summary(pattern * copies + tail)
    assert time.perf_counter() - started < 0.8
    assert "<pre>" in result and "plain text" in result.lower()
    if pattern == "<":
        assert "&lt;&lt;" in result


def test_wide_sparse_markdown_table_is_bounded_before_cell_expansion():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    # Markdown pads each short row to the width of the header before processing any cell.
    rows = ["| Field " * 160 + "|", "|---" * 160 + "|", *(["| value |"] * 160)]
    rendered = generator._render_executive_summary("\n".join(rows))
    assert "plain text" in rendered and "<table>" not in rendered


def test_plain_text_wraps_in_html_and_pdf_styles():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    for source in [generator._get_styles(), generator.render_html_document(report_md="ok", features={})]:
        assert re.search(r"pre\s*\{[^}]*white-space:\s*pre-wrap;[^}]*overflow-wrap:\s*anywhere;", source)


def test_html_document_holds_the_whole_report_in_one_main_landmark():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    html = generator.render_html_document(report_md="ok", features={})
    body = html.split("<body>", 1)[1].rsplit("</body>", 1)[0].strip()
    assert html.count("<main>") == 1
    assert body.startswith("<main>") and body.endswith("</main>")
    assert '<div class="cover-page">' in body
    # The PDF keeps its own markup.
    assert "<main>" not in generator._build_html("ok", {}, None, None, None, None, None)


def test_report_narrative_caps_text_before_rendering(monkeypatch):
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    source = "Normal finding. " * 8192 + "PRIVATE_END"

    def render(text):
        assert len(text) < len(source)
        return "<p>Visible finding.</p>"

    monkeypatch.setattr(generator, "_markdown_to_html", render)
    result = generator._render_executive_summary(source)
    assert "Visible finding." in result and "truncated" in result.lower()
    assert "PRIVATE_END" not in result


def test_pdf_narrative_renders_all_generated_anchors_as_text():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    html = generator._render_executive_summary(
        "<ftp://evil.example/x> [network](//evil.example/x) <https://example.org/x>"
    )
    assert "<a " not in html
    assert "href=" not in html
    assert "evil[.]example" in html


# Keep MODULE_WEASYPRINT as an alias for any legacy test code that uses it.
MODULE_WEASYPRINT = WEASYPRINT_AVAILABLE


def test_report_markdown_escapes_raw_html_and_keeps_markdown_structure():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    source = (
        "## Findings\n\n"
        '<img src=x onerror="alert(1)">\n\n'
        '<a href="javascript:alert(1)">bad</a>\n\n'
        "<style>body { display: none }</style>\n\n"
        '<div id="executive-summary">forged section</div>\n\n'
        "| Indicator | Verdict |\n| --- | --- |\n| example.test | suspicious |\n\n"
        "```text\n<unsafe>\n```"
    )

    html = generator._markdown_to_html(source)

    for tag in ("<img", "<a href=", "<style", '<div id="executive-summary"'):
        assert tag not in html
    assert "&lt;img" in html and "&lt;style&gt;" in html and "&lt;div" in html
    assert "<h2>Findings</h2>" in html
    assert "<table>" in html
    assert "<pre><code" in html


def test_report_markdown_blocks_unsafe_link_targets():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))
    html = generator._markdown_to_html(
        "[bad](javascript:alert%281%29) [obfuscated](JaVaScRiPt&#58;alert%281%29) [safe](https://example.test/report)"
    )

    assert "javascript:" not in html.lower().replace("&#58;", ":")
    assert 'href="https://example.test/report"' in html


def test_report_markdown_rejects_malformed_link_target_without_failing():
    generator = PDFReportGenerator(ReportConfig(include_charts=False))

    html = generator._markdown_to_html("[bad](http://[::1) and a finding")

    assert 'href="#"' in html
    assert "a finding" in html


class TestReportConfig:
    """Test ReportConfig dataclass."""

    def test_default_config(self):
        config = ReportConfig()
        assert config.title == "PCAP Analysis Report"
        assert config.include_charts is True
        assert config.include_raw_data is True
        assert config.include_yara is True
        assert config.include_osint is True
        assert config.language == "en"

    def test_custom_config(self):
        config = ReportConfig(
            title="Custom Report",
            analyst="Test Analyst",
            organization="Test Org",
            classification="TLP:AMBER",
            include_charts=False,
        )
        assert config.title == "Custom Report"
        assert config.analyst == "Test Analyst"
        assert config.organization == "Test Org"
        assert config.classification == "TLP:AMBER"
        assert config.include_charts is False

    def test_to_dict(self):
        config = ReportConfig(title="Test")
        d = config.to_dict()
        assert d["title"] == "Test"
        assert "analyst" in d
        assert "include_charts" in d


class TestPDFReport:
    """Test PDFReport dataclass."""

    def test_pdf_report(self):
        now = datetime.now()
        report = PDFReport(
            content=b"test pdf content",
            filename="report.pdf",
            page_count=5,
            generated_at=now,
        )
        assert report.content == b"test pdf content"
        assert report.filename == "report.pdf"
        assert report.page_count == 5
        assert report.generated_at == now


class TestPDFReportGenerator:
    """Test PDFReportGenerator class."""

    def test_init_default_config(self):
        gen = PDFReportGenerator()
        assert gen.config.title == "PCAP Analysis Report"

    def test_init_custom_config(self):
        config = ReportConfig(title="Custom Title")
        gen = PDFReportGenerator(config)
        assert gen.config.title == "Custom Title"

    def test_is_available(self):
        """Test availability check."""
        gen = PDFReportGenerator()
        assert gen.is_available == MODULE_WEASYPRINT

    def test_build_html_minimal(self):
        """Test HTML building with minimal data."""
        gen = PDFReportGenerator()
        html = gen._build_html(
            report_md="# Test Report\n\nThis is a test.",
            features={},
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
        )
        assert "<html" in html
        assert "Test Report" in html
        assert "</html>" in html

    def test_build_html_with_case_info(self):
        """Test HTML building with case info."""
        gen = PDFReportGenerator()
        case_info = {
            "id": "CASE-001",
            "title": "Test Case",
            "severity": "high",
        }
        html = gen._build_html(
            report_md="# Test",
            features={},
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=case_info,
        )
        assert "CASE-001" in html
        assert "Test Case" in html

    def test_build_html_with_osint(self):
        """Test HTML building with OSINT data."""
        gen = PDFReportGenerator()
        osint = {
            "virustotal": {
                "1.2.3.4": {"detections": 5, "total": 70},
            },
            "greynoise": {
                "1.2.3.4": {"classification": "malicious"},
            },
        }
        html = gen._build_html(
            report_md="# Test",
            features={},
            osint=osint,
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
        )
        assert "OSINT" in html or "osint" in html.lower()

    def test_build_html_with_dns_analysis(self):
        """Test HTML building with DNS analysis."""
        gen = PDFReportGenerator()
        dns_analysis = {
            "total_records": 100,
            "unique_domains": 50,
            "alerts": {"dga_count": 2, "tunneling_count": 0, "fast_flux_count": 1},
            "dga_detections": [{"domain": "xk7m2p9q4.com", "score": 0.8, "is_dga": True}],
        }
        html = gen._build_html(
            report_md="# Test",
            features={},
            osint={},
            yara_results=None,
            dns_analysis=dns_analysis,
            tls_analysis=None,
            case_info=None,
        )
        assert "DNS" in html

    def test_build_html_with_tls_analysis(self):
        """Test HTML building with TLS analysis."""
        gen = PDFReportGenerator()
        tls_analysis = {
            "total_certs": 5,
            "certificates": [
                {
                    "subject": {"CN": "example.com"},
                    "issuer": {"CN": "CA"},
                    "not_before": "2024-01-01",
                    "not_after": "2025-01-01",
                }
            ],
            "alerts": [],
        }
        html = gen._build_html(
            report_md="# Test",
            features={},
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=tls_analysis,
            case_info=None,
        )
        assert "TLS" in html or "Certificate" in html

    def test_build_html_with_yara_results(self):
        """Test HTML building with YARA results."""
        gen = PDFReportGenerator()
        yara_results = {
            "scanned": 10,
            "matched": 2,
            "by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0, "clean": 8},
            "results": [
                {
                    "file_path": "/tmp/test.bin",
                    "matches": [{"rule_name": "PE_Executable", "rule_tags": ["pe"]}],
                    "severity": "high",
                }
            ],
        }
        html = gen._build_html(
            report_md="# Test",
            features={},
            osint={},
            yara_results=yara_results,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
        )
        assert "YARA" in html

    def test_build_html_with_flows(self):
        """Test HTML building with flow data."""
        gen = PDFReportGenerator()
        features = {
            "flows": [
                {
                    "src_ip": "192.168.1.1",
                    "dst_ip": "1.2.3.4",
                    "proto": "TCP",
                    "bytes": 1000,
                }
            ]
        }
        html = gen._build_html(
            report_md="# Test",
            features=features,
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            case_info=None,
        )
        # HTML should contain flow data or network info
        assert html  # Just verify it generates without error

    def test_cover_page_timestamp_is_timezone_aware(self):
        """The cover 'Generated:' stamp must carry a timezone abbreviation."""
        gen = PDFReportGenerator()
        html = gen._render_cover_page(case_info=None)
        assert re.search(r"Generated:</strong> \d{4}-\d{2}-\d{2} \d{2}:\d{2} [A-Z]{2,5}", html)

    def test_appendix_timestamp_is_timezone_aware(self):
        """The appendix 'Generated:' stamp must carry a timezone abbreviation."""
        gen = PDFReportGenerator()
        html = gen._render_appendix({"flows": [], "artifacts": {}})
        assert re.search(r"Generated: \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [A-Z]{2,5}", html)

    def test_generate_without_weasyprint(self):
        """Test generation when weasyprint is not available."""
        gen = PDFReportGenerator()
        if not gen.is_available:
            result = gen.generate(
                report_md="# Test",
                features={},
                osint={},
            )
            # When weasyprint is not available, generate returns None
            assert result is None

    @pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint not installed")
    def test_generate_pdf(self):
        """Test actual PDF generation."""
        gen = PDFReportGenerator()
        result = gen.generate(
            report_md="# Test Report\n\nThis is a test report.",
            features={
                "pcap_hash": "abc123",
                "packet_count": 1000,
            },
            osint={},
        )
        assert result is not None
        assert len(result.content) > 0
        # Check PDF magic bytes
        assert result.content[:4] == b"%PDF"
        assert result.page_count > 0

    @pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint not installed")
    def test_generate_pdf_full(self):
        """Test PDF generation with all data types."""
        config = ReportConfig(
            title="Full Test Report",
            analyst="Test Analyst",
            organization="Test Corp",
        )
        gen = PDFReportGenerator(config)
        result = gen.generate(
            report_md="# Executive Summary\n\nCritical threats detected.",
            features={
                "pcap_hash": "abc123def456",
                "packet_count": 5000,
                "flows": [{"src_ip": "192.168.1.1", "dst_ip": "8.8.8.8", "proto": "UDP"}],
            },
            osint={
                "virustotal": {"8.8.8.8": {"detections": 0, "total": 70}},
            },
            yara_results={
                "scanned": 5,
                "matched": 1,
                "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "clean": 4},
            },
            dns_analysis={
                "total_records": 50,
                "unique_domains": 25,
                "alerts": {"dga_count": 0, "tunneling_count": 0, "fast_flux_count": 0},
            },
            tls_analysis={
                "total_certs": 3,
                "certificates": [],
                "alerts": [],
            },
            case_info={
                "id": "CASE-2024-001",
                "title": "Suspicious Network Activity",
                "severity": "high",
            },
        )
        assert result is not None
        assert len(result.content) > 0

    @pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint not installed")
    def test_render_correlation_with_signal_dataclasses(self):
        """Regression: CorrelationSignal dataclass objects must not crash rendering.

        Previously the correlation section called ``', '.join(c.signals)``
        directly, which raised ``TypeError: sequence item 0: expected str
        instance, CorrelationSignal found`` when the real pipeline passed in
        dataclass instances. Render the names instead.
        """
        from app.analysis.correlation import CorrelationResult, CorrelationSignal

        correlations = [
            CorrelationResult(
                indicator="8.8.8.8",
                indicator_type="ip",
                signals=[
                    CorrelationSignal("vt_detections", -10, 0.5, "virustotal"),
                    CorrelationSignal("beacon_score", 0.9, 0.9, "beacon"),
                    CorrelationSignal("vt_detections", -10, 0.5, "virustotal"),  # duplicate
                ],
                composite_score=0.75,
                verdict="high",
            ),
        ]
        gen = PDFReportGenerator()
        html = gen._render_correlation_section(correlations)
        # Signals should appear as joined names, duplicates removed
        assert "vt_detections, beacon_score" in html
        assert "8.8.8.8" in html
        assert "high" in html

    @pytest.mark.skipif(not WEASYPRINT_AVAILABLE, reason="weasyprint not installed")
    def test_render_correlation_with_dict_signals(self):
        """Dict-shaped correlations with list[dict] signals must also render."""
        correlations = [
            {
                "indicator": "evil.example",
                "verdict": "critical",
                "signals": [{"name": "dga_domain"}, {"name": "dns_tunneling"}],
            },
        ]
        gen = PDFReportGenerator()
        html = gen._render_correlation_section(correlations)
        assert "dga_domain, dns_tunneling" in html
        assert "evil.example" in html


class TestConfigSections:
    """Test config section toggling."""

    def test_no_charts(self):
        """Test HTML without charts."""
        config = ReportConfig(include_charts=False)
        gen = PDFReportGenerator(config)
        html = gen._build_html("# Test", {}, {}, None, None, None, None)
        assert html  # Just ensure no error

    def test_no_raw_data(self):
        """Test HTML without raw data."""
        config = ReportConfig(include_raw_data=False)
        gen = PDFReportGenerator(config)
        html = gen._build_html("# Test", {}, {}, None, None, None, None)
        assert html

    def test_no_yara(self):
        """Test HTML without YARA section."""
        config = ReportConfig(include_yara=False)
        gen = PDFReportGenerator(config)
        yara_results = {"scanned": 5, "matched": 1}
        html = gen._build_html("# Test", {}, {}, yara_results, None, None, None)
        assert html

    def test_no_osint(self):
        """Test HTML without OSINT section."""
        config = ReportConfig(include_osint=False)
        gen = PDFReportGenerator(config)
        osint = {"virustotal": {"1.2.3.4": {}}}
        html = gen._build_html("# Test", {}, osint, None, None, None, None)
        assert html


class TestReportEvidenceAccuracy:
    """Report sections must describe saved evidence as it is, not as a guess (D-9, D-10, D-13, D-16)."""

    def test_ioc_table_labels_each_hash_with_its_algorithm(self):
        # The runner merges every Zeek files.log digest into artifacts["hashes"] (uniq_sorted).
        body = b"MZ sample transfer body"
        md5, sha1, sha256 = (hashlib.new(name, body).hexdigest() for name in ("md5", "sha1", "sha256"))
        features = {
            "artifacts": {"hashes": sorted({md5, sha1, sha256})},
            "zeek_file_hashes": [
                {
                    "fuid": "FhX0aB1",
                    "md5": md5,
                    "sha1": sha1,
                    "sha256": sha256,
                    "tx_hosts": ["203.0.113.9"],
                    "rx_hosts": ["10.0.0.5"],
                }
            ],
        }

        html = PDFReportGenerator()._render_ioc_table(features, None)

        rows = {
            value: label for label, value in re.findall(r"<tr><td>(Hash[^<]*)</td><td class='hash'>([^<]+)</td>", html)
        }
        assert rows == {md5: "Hash (MD5)", sha1: "Hash (SHA-1)", sha256: "Hash (SHA-256)"}

    def test_ioc_table_uses_a_neutral_label_for_unrecognised_digests(self):
        html = PDFReportGenerator()._render_ioc_table({"artifacts": {"hashes": ["z" * 32, "abc123"]}}, None)
        assert html.count("<td>Hash</td>") == 2
        assert "MD5" not in html and "SHA" not in html

    def test_flow_table_ranks_flows_by_packet_count(self):
        flows = [
            {
                "src": f"10.0.0.{index + 1}",
                "dst": "10.1.0.1",
                "sport": 40_000 + index,
                "dport": 80,
                "proto": "TCP",
                "count": 1,
                "bytes": 60,
                "first_ts": 1_700_000_000.0 + index,
                "last_ts": 1_700_000_000.0 + index,
            }
            for index in range(50)
        ]
        flows.append(
            {
                "src": "10.99.99.99",
                "dst": "10.1.0.1",
                "sport": 4444,
                "dport": 80,
                "proto": "TCP",
                "count": 5_000,
                "bytes": 3_000_000,
                "first_ts": 1_700_000_100.0,
                "last_ts": 1_700_000_400.0,
            }
        )

        html = PDFReportGenerator()._render_flow_section({"flows": flows})

        counts = [int(value) for value in re.findall(r"<td>(\d+)</td></tr>", html)]
        assert len(counts) == 50
        assert counts[0] == 5_000
        assert counts == sorted(counts, reverse=True)
        assert "10.99.99.99" in html
        assert "Showing the top 50 of 51 flows by packet count." in html

    def test_flow_table_says_when_every_flow_is_shown(self):
        flows = [
            {"src": "10.0.0.5", "dst": "8.8.8.8", "sport": 5353, "dport": 53, "proto": "UDP", "count": 4},
            {"src": "10.0.0.5", "dst": "1.1.1.1", "sport": 5354, "dport": 443, "proto": "TCP", "count": None},
            {"src": "10.0.0.6", "dst": "1.1.1.1", "sport": 5355, "dport": 443, "proto": "TCP", "count": 40},
        ]
        html = PDFReportGenerator()._render_flow_section({"flows": flows})
        assert "Showing all 3 flows by packet count." in html
        assert html.index("10.0.0.6") < html.index("8.8.8.8")

    def test_dns_stage_error_renders_an_unavailable_notice_instead_of_zero_counts(self):
        from app.pipeline.dns_analysis import analyze_dns

        dns = analyze_dns({})  # Zeek disabled or failed: the stage reports why it has no measurements
        assert dns.get("error")

        html = PDFReportGenerator(ReportConfig(include_charts=False)).render_html_document(
            report_md="", features={"flows": [], "artifacts": {}}, dns_analysis=dns
        )

        section = html.split('<section id="dns">', 1)[1].split("</section>", 1)[0]
        assert "DNS evidence is unavailable" in section
        assert dns["error"] in section
        assert "stat-value" not in section

    def test_incomplete_osint_provider_values_do_not_break_either_report_format(self):
        osint = {
            "ips": {
                "203.0.113.9": {
                    "greynoise": {"classification": "malicious"},
                    "vt": None,
                    "ptr": "scanner.example.",
                },
                "198.51.100.7": {"greynoise": ["unexpected"], "vt": {"data": {"attributes": None}}},
            },
            "domains": {
                "bad.example": {
                    "vt": {
                        "data": {
                            "attributes": {
                                "categories": {
                                    "Forcepoint ThreatSeeker": None,
                                    "Sophos": "malware",
                                    "BitDefender": "phishing",
                                }
                            }
                        }
                    }
                },
                "odd.example": {"vt": {"data": {"attributes": {"categories": ["malware", None]}}}},
                "limited.example": {"vt": {"_error": "rate_limited"}},
            },
        }
        features = {"flows": [], "artifacts": {"ips": ["203.0.113.9", "198.51.100.7"], "domains": ["bad.example"]}}
        gen = PDFReportGenerator(ReportConfig(include_charts=False))

        html = gen.render_html_document(report_md="", features=features, osint=osint)

        section = html.split('<section id="osint">', 1)[1].split("</section>", 1)[0]
        assert "<td>bad.example</td><td>malware, phishing</td>" in section
        assert "<td>odd.example</td><td>malware</td>" in section
        assert "None" not in section
        assert "scanner.example." in section
        assert 'id="iocs"' in html and 'id="appendix"' in html
