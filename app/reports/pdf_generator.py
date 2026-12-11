"""PDF Report Generation for PCAP Hunter."""

from __future__ import annotations

import base64
import html
import math
import numbers
import os
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from collections.abc import Iterable

    import pandas as pd

from app.contracts.findings import Finding
from app.contracts.ja3 import ja3_artifact_contexts
from app.reports.colors import SEVERITY_COLORS, SEVERITY_ORDER, severity_color
from app.utils.logger import get_logger

logger = get_logger(__name__)

_NO_NARRATIVE_TEXT = (
    "No AI narrative has been generated for this analysis. "
    "Deterministic findings and the sections below remain available."
)
_FINDING_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_MAX_FINDING_ROWS = 50
_MAX_FLOW_ROWS = 50


def _dig(value: object, *keys: str) -> object:
    """Follow nested provider keys; ``None`` where a level is missing or is not an object."""
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _category_text(categories: object) -> str:
    """Display up to three provider category labels, skipping unusable values."""
    if isinstance(categories, dict):
        values: list = list(categories.values())
    elif isinstance(categories, list):
        values = categories
    else:
        values = [categories]
    labels = [value.strip() for value in values if isinstance(value, str) and value.strip()]
    return ", ".join(labels[:3])


def _finite_number(value: object) -> float | None:
    """Return a saved measurement as a float, or ``None`` when it is not a finite real number (bools included)."""
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _packet_count(flow: dict) -> int:
    try:
        return int(flow.get("count") or 0)
    except (TypeError, ValueError):
        return 0


def _ensure_dyld_path() -> None:
    """Make Homebrew-installed libs (pango, glib, cairo) discoverable by dyld.

    On macOS, WeasyPrint depends on libraries installed by Homebrew under
    ``/opt/homebrew/lib`` (Apple Silicon) or ``/usr/local/lib`` (Intel).
    macOS dyld doesn't search those directories by default, which breaks
    WeasyPrint's ``cffi.dlopen('libgobject-2.0-0')`` call with an OSError.

    Setting ``DYLD_FALLBACK_LIBRARY_PATH`` before cffi calls ``dlopen``
    fixes this. We do it here so users don't have to export env vars
    manually before running the app.
    """
    if sys.platform != "darwin":
        return
    candidate_dirs = ["/opt/homebrew/lib", "/usr/local/lib"]
    existing = os.environ.get("DYLD_FALLBACK_LIBRARY_PATH", "")
    parts = [p for p in existing.split(":") if p]
    for d in candidate_dirs:
        if os.path.isdir(d) and d not in parts:
            parts.insert(0, d)
    if parts:
        os.environ["DYLD_FALLBACK_LIBRARY_PATH"] = ":".join(parts)


_ensure_dyld_path()


# Try to import weasyprint, but make it optional.
# Catch BOTH ImportError (missing package) and OSError (cffi dlopen failure
# because system libs like libgobject aren't discoverable). Either way we
# fall back to graceful degradation instead of crashing the app.
try:
    from weasyprint import CSS, HTML, URLFetcher
    from weasyprint.urls import URLFetcherResponse

    WEASYPRINT_AVAILABLE = True
    WEASYPRINT_ERROR: str | None = None
except (ImportError, OSError) as _e:
    WEASYPRINT_AVAILABLE = False
    WEASYPRINT_ERROR = str(_e)
    logger.warning("WeasyPrint unavailable — PDF generation disabled: %s", _e)


if WEASYPRINT_AVAILABLE:

    class _ReportURLFetcher(URLFetcher):
        """Decode embedded PNGs directly; never invoke a network/file handler."""

        def fetch(self, url, headers=None):
            prefix = "data:image/png;base64,"
            if not url.startswith(prefix) or len(url) > 10 * 1024 * 1024:
                raise ValueError("External report resources are disabled")
            body = base64.b64decode(url[len(prefix) :], validate=True)
            return URLFetcherResponse(url, body, {"Content-Type": "image/png"})

    _report_url_fetcher = _ReportURLFetcher(allowed_protocols={"data"}, allow_redirects=False)
else:
    _report_url_fetcher = None


try:
    import markdown
    from markdown.extensions import Extension
    from markdown.treeprocessors import Treeprocessor

    MARKDOWN_AVAILABLE = True
except ImportError:
    MARKDOWN_AVAILABLE = False
    logger.warning("markdown not installed. Using basic markdown conversion.")


# Python-Markdown can rescan the rest of an inline text node for each opening
# delimiter, and repeatedly split a block for each heading or rule.
_MAX_MARKDOWN_LINES = 1024
_MAX_TABLE_CELLS = 16_384
_MAX_INLINE_SCAN_CHARS = 1_500_000


class _MarkdownBudgetExceeded(Exception):
    pass


def _check_block_budget(lines: list[str]) -> None:
    if len(lines) > _MAX_MARKDOWN_LINES:
        raise _MarkdownBudgetExceeded
    # Markdown pads sparse table rows to the width of their header. Bound
    # the potentially expanded cells before the block parser allocates them.
    rows = 0
    for line in reversed(lines):
        if not line.strip():
            rows = 0
            continue
        rows += 1
        if (line.count("|") + 1) * rows > _MAX_TABLE_CELLS:
            raise _MarkdownBudgetExceeded


def _check_inline_budget(texts: Iterable[str | None]) -> None:
    remaining = _MAX_INLINE_SCAN_CHARS
    for text in texts:
        if text:
            # An unmatched '[' can scan to the end of this node for a closing
            # bracket. Keep the full charge for links, escapes and HTML entities.
            # Code and emphasis parse faster, even on long runs of delimiters.
            full_cost = text.count("[") + text.count("\\") + text.count("&")
            code_and_emphasis = text.count("`") + text.count("*") + text.count("_")
            remaining -= len(text) * full_cost + len(text) * code_and_emphasis // 4
            if remaining < 0:
                raise _MarkdownBudgetExceeded


if MARKDOWN_AVAILABLE:

    class _ReportInlineBudget(Treeprocessor):
        def run(self, root):
            # The inline parser works on individual paragraphs, list entries
            # and table cells. Charge each node only for scans within that node.
            _check_inline_budget(part for node in root.iter() for part in (node.text, node.tail))

    class _SafeReportLinks(Treeprocessor):
        """Allow navigable links only when Markdown produced a safe target."""

        def run(self, root):
            for link in root.iter("a"):
                target = html.unescape(link.get("href", ""))
                if not target or any(ord(char) <= 32 or ord(char) == 127 for char in target) or target.startswith("//"):
                    link.set("href", "#")
                    continue
                try:
                    parsed = urlsplit(target)
                except ValueError:
                    link.set("href", "#")
                    continue
                if parsed.scheme and parsed.scheme.lower() not in {"http", "https", "mailto"}:
                    link.set("href", "#")

    class _ReportMarkdownExtension(Extension):
        """Bound inline parsing, then validate links produced by the parser."""

        def extendMarkdown(self, md):
            md.treeprocessors.register(_ReportInlineBudget(md), "report_inline_budget", 21)
            md.treeprocessors.register(_SafeReportLinks(md), "safe_report_links", 1)


# Screen-only overrides for the HTML report view. The print rules (A4 pages, cm
# sizes, an absolutely positioned cover footer) stay in effect for printing.
_SCREEN_STYLES = """
@media screen {
    html { background: #eef1f6; }
    body {
        max-width: 960px;
        margin: 24px auto;
        padding: 40px 48px;
        background: #fff;
        border-radius: 8px;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.14);
        font-size: 14px;
    }
    .cover-page { padding-top: 8px; }
    .cover-page .classification { margin-bottom: 20px; }
    .cover-page .cover-logo { width: 96px; height: 96px; margin-bottom: 12px; }
    .cover-page .report-title { font-size: 28px; }
    .cover-page .cover-tagline { margin-bottom: 16px; }
    .cover-page .metadata { margin-top: 24px; }
    .cover-page .classification-footer { position: static; margin-top: 24px; }
    .toc { margin-top: 24px; }
    .page-break { height: 0; margin: 32px 0; border-top: 1px solid #e3e7ee; }
    .chart-block svg.report-chart { max-width: 100%; height: auto; }
    table { max-width: 100%; }
    td, th { overflow-wrap: anywhere; }
}
@media screen and (max-width: 720px) {
    body { margin: 0; padding: 20px; border-radius: 0; box-shadow: none; }
}
"""


@dataclass
class ReportConfig:
    """Configuration for PDF report generation."""

    title: str = "PCAP Analysis Report"
    analyst: str = ""
    organization: str = ""
    classification: str = "TLP:CLEAR"  # TLP marking
    include_charts: bool = True
    include_raw_data: bool = True
    include_yara: bool = True
    include_osint: bool = True
    language: str = "en"

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "analyst": self.analyst,
            "organization": self.organization,
            "classification": self.classification,
            "include_charts": self.include_charts,
            "include_raw_data": self.include_raw_data,
            "include_yara": self.include_yara,
            "include_osint": self.include_osint,
            "language": self.language,
        }


@dataclass
class PDFReport:
    """Generated PDF report."""

    content: bytes
    filename: str
    page_count: int
    generated_at: datetime


class PDFReportGenerator:
    """Generates professional PDF reports from analysis data."""

    # Ordered registry of report sections: (anchor_id, title).
    #
    # This is the single source of truth for section order, titles and
    # numbering. _build_html() renders candidate sections in this order,
    # drops the ones that come back empty, then numbers the survivors 1..N.
    # The TOC and the <h2> headings both derive from that one numbering, so
    # they can never disagree. Anchor ids are stable API — tests and
    # intra-document links rely on them.
    SECTION_REGISTRY: tuple[tuple[str, str], ...] = (
        ("summary", "Executive Summary"),
        ("llm-claims", "Evidence-Cited AI Claims"),
        ("findings", "Detector Findings"),
        ("charts", "Visual Overview"),
        ("correlations", "Threat Correlation Summary"),
        ("iocs", "Indicators of Compromise"),
        ("osint", "OSINT Analysis"),
        ("dns", "DNS Analysis"),
        ("tls", "TLS Certificate Analysis"),
        ("yara", "YARA Scan Results"),
        ("beacons", "C2 Beacon Analysis"),
        ("flows", "Network Flow Analysis"),
        ("appendix", "Appendix"),
    )

    def __init__(self, config: ReportConfig | None = None):
        """Initialize report generator."""
        self.config = config or ReportConfig()
        self._templates_dir = Path(__file__).parent / "templates"

    @classmethod
    def _section_title(cls, sec_id: str) -> str:
        """Look up the registry title for a section anchor id."""
        return dict(cls.SECTION_REGISTRY)[sec_id]

    @staticmethod
    def _h2(sec_id: str) -> str:
        """Placeholder heading emitted by the section renderers.

        Design choice: RENDER FIRST, NUMBER AFTER. A renderer can't know its
        final section number up front because conditional sections may turn
        out empty only at render time (charts without drawable data,
        beacons on a render error). Renderers therefore emit this
        deterministic placeholder; _build_html() swaps it for the final
        "<h2>N. Title</h2>" once the surviving sections are known.
        """
        return f"<h2>@@{sec_id}@@</h2>"

    @property
    def is_available(self) -> bool:
        """Check if PDF generation is available."""
        return WEASYPRINT_AVAILABLE

    @staticmethod
    def _escape(value: str | None) -> str:
        """Escape HTML special characters to prevent XSS."""
        if value is None:
            return "N/A"
        return html.escape(str(value))

    @classmethod
    def _score(cls, value: object) -> str:
        """Show a saved score to two decimals, or escape it when it is not a finite number."""
        number = _finite_number(value)
        return f"{number:.2f}" if number is not None else cls._escape(value)

    def generate(
        self,
        report_md: str,
        features: dict,
        osint: dict | None = None,
        yara_results: dict | None = None,
        dns_analysis: dict | None = None,
        tls_analysis: dict | None = None,
        case_info: dict | None = None,
        beacon_df: pd.DataFrame | None = None,
        correlations: list | None = None,
        geoip_data: list | None = None,
        attack_timeline: list | None = None,
        cited_report: dict | None = None,
        findings: list | None = None,
    ) -> PDFReport | None:
        """
        Generate a complete PDF report.

        Args:
            report_md: LLM-generated markdown report.
            features: Extracted features dictionary.
            osint: OSINT enrichment results.
            yara_results: YARA scan results.
            dns_analysis: DNS analysis results.
            tls_analysis: TLS certificate analysis results.
            case_info: Optional case information.
            beacon_df: Optional beacon scoring DataFrame.
            correlations: Optional list of correlation results.
            findings: Saved detector findings (``Analysis.findings``). ``None`` omits the section.

        Returns:
            PDFReport object or None if generation fails.
        """
        if not self.is_available:
            logger.error("PDF generation not available (weasyprint not installed)")
            return None

        try:
            # Build HTML content
            html_content = self._build_html(
                report_md=report_md,
                features=features,
                osint=osint,
                yara_results=yara_results,
                dns_analysis=dns_analysis,
                tls_analysis=tls_analysis,
                case_info=case_info,
                beacon_df=beacon_df,
                correlations=correlations,
                geoip_data=geoip_data,
                attack_timeline=attack_timeline,
                cited_report=cited_report,
                findings=findings,
            )

            # Generate PDF with accurate page count
            html = HTML(string=html_content, url_fetcher=_report_url_fetcher)
            css = CSS(string=self._get_styles(), url_fetcher=_report_url_fetcher)

            # Render to get accurate page count
            document = html.render(stylesheets=[css])
            pdf_buffer = BytesIO()
            document.write_pdf(pdf_buffer)
            pdf_content = pdf_buffer.getvalue()

            # Generate filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"pcap_analysis_{timestamp}.pdf"

            # Get actual page count from rendered document
            page_count = len(document.pages)

            return PDFReport(
                content=pdf_content,
                filename=filename,
                page_count=page_count,
                generated_at=datetime.now(),
            )

        except Exception as e:
            logger.error("PDF generation failed: %s", e)
            return None

    def render_html_document(
        self,
        report_md: str,
        features: dict,
        osint: dict | None = None,
        yara_results: dict | None = None,
        dns_analysis: dict | None = None,
        tls_analysis: dict | None = None,
        case_info: dict | None = None,
        beacon_df: pd.DataFrame | None = None,
        correlations: list | None = None,
        geoip_data: list | None = None,
        attack_timeline: list | None = None,
        cited_report: dict | None = None,
        findings: list | None = None,
    ) -> str:
        """Render the PDF's report as one standalone HTML page for on-screen reading.

        The page and the PDF share ``_build_html()``, so they carry the same sections.
        The print stylesheet is embedded with screen-only overrides. Rendering needs
        neither WeasyPrint nor network access: charts are inline SVG and the logo is
        a ``data:`` URI. Callers must serve the page with a script-free, sandboxed
        policy because the content is capture-derived.
        """
        document = self._build_html(
            report_md=report_md,
            features=features,
            osint=osint,
            yara_results=yara_results,
            dns_analysis=dns_analysis,
            tls_analysis=tls_analysis,
            case_info=case_info,
            beacon_df=beacon_df,
            correlations=correlations,
            geoip_data=geoip_data,
            attack_timeline=attack_timeline,
            cited_report=cited_report,
            findings=findings,
        )
        head = (
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"<style>\n{self._get_styles()}\n{_SCREEN_STYLES}</style>\n"
        )
        # One main landmark holds the whole report for screen readers (the PDF keeps its markup).
        start = document.index("<body>\n") + len("<body>\n")
        end = document.rindex("\n</body>")
        document = f"{document[:start]}<main>\n{document[start:end]}\n</main>{document[end:]}"
        return document.replace("</head>", f"{head}</head>", 1)

    def _build_html(
        self,
        report_md: str,
        features: dict,
        osint: dict | None,
        yara_results: dict | None,
        dns_analysis: dict | None,
        tls_analysis: dict | None,
        case_info: dict | None,
        beacon_df: pd.DataFrame | None = None,
        correlations: list | None = None,
        geoip_data: list | None = None,
        attack_timeline: list | None = None,
        cited_report: dict | None = None,
        findings: list | None = None,
    ) -> str:
        """Build the complete HTML document."""
        # --- Section assembly: render first, number after (see _h2). ---
        # Candidates are rendered in SECTION_REGISTRY order. A candidate can
        # come back empty even when its inclusion condition held (charts when
        # charts without drawable data, beacons on a render error), so the final
        # 1..N numbering is computed from the fragments that actually
        # survived. The TOC is built from the same survivor list.
        candidates: list[tuple[str, str]] = []

        # Executive Summary (from LLM report)
        candidates.append(("summary", self._render_executive_summary(report_md)))
        if cited_report:
            candidates.append(("llm-claims", self._render_llm_claims_section(cited_report)))

        # Detector findings, as the Findings screen lists them
        if findings is not None:
            candidates.append(("findings", self._render_findings_section(findings)))

        # Visual dashboard (charts embedded as PNG)
        if self.config.include_charts:
            charts_html = self._render_charts_section(
                features=features,
                geoip_data=geoip_data,
                attack_timeline=attack_timeline,
            )
            candidates.append(("charts", charts_html))

        # Threat Correlation Summary
        if correlations:
            candidates.append(("correlations", self._render_correlation_section(correlations)))

        # Key Findings / IOC Summary
        candidates.append(("iocs", self._render_ioc_table(features, osint)))

        # OSINT Results
        if self.config.include_osint and osint:
            candidates.append(("osint", self._render_osint_section(osint)))

        # DNS Analysis
        if dns_analysis and not dns_analysis.get("skipped"):
            candidates.append(("dns", self._render_dns_section(dns_analysis)))

        # TLS Analysis
        if tls_analysis and not tls_analysis.get("skipped"):
            candidates.append(("tls", self._render_tls_section(tls_analysis)))

        # YARA Results - show if available flag is set OR if there are actual results
        if self.config.include_yara and yara_results:
            has_results = yara_results.get("yara_available") or (_finite_number(yara_results.get("scanned")) or 0) > 0
            if has_results:
                candidates.append(("yara", self._render_yara_section(yara_results)))

        # Beacon Analysis
        if beacon_df is not None:
            candidates.append(("beacons", self._render_beacon_section(beacon_df)))

        # Flow Analysis
        if self.config.include_raw_data and features.get("flows"):
            candidates.append(("flows", self._render_flow_section(features)))

        # Appendix
        candidates.append(("appendix", self._render_appendix(features)))

        # Drop empty fragments, then number the survivors 1..N and swap the
        # placeholder headings for the final numbered ones.
        included = [(sec_id, fragment) for sec_id, fragment in candidates if fragment.strip()]
        numbered: list[str] = []
        for number, (sec_id, fragment) in enumerate(included, start=1):
            heading = f"<h2>{number}. {self._section_title(sec_id)}</h2>"
            numbered.append(fragment.replace(self._h2(sec_id), heading, 1))

        sections = [
            self._render_cover_page(case_info),
            self._render_toc([sec_id for sec_id, _ in included]),
            *numbered,
        ]

        # Build full HTML
        body = "\n".join(sections)
        return f"""<!DOCTYPE html>
<html lang="{self._escape(self.config.language)}">
<head>
    <meta charset="UTF-8">
    <title>{self._escape(self.config.title)}</title>
</head>
<body>
{body}
</body>
</html>"""

    def _render_cover_page(self, case_info: dict | None) -> str:
        """Render the cover page."""
        # Use an explicit UTC abbreviation rather than platform-dependent
        # numeric offsets such as ``+07`` returned by macOS ``%Z``.
        date_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

        case_section = ""
        if case_info:
            case_section = f"""
            <p class="case-info">Case: {self._escape(case_info.get("title"))}</p>
            <p class="case-id">ID: {self._escape(case_info.get("id"))}</p>
            """

        # Embed the brand logo if available. We base64-encode so the PDF
        # is fully self-contained (no external file references).
        logo_img = ""
        logo_path = Path(__file__).resolve().parent.parent / "static" / "logo-256.png"
        if logo_path.is_file():
            import base64

            b64 = base64.b64encode(logo_path.read_bytes()).decode("ascii")
            logo_img = f'<img class="cover-logo" src="data:image/png;base64,{b64}" alt="PCAP Hunter" />'

        return f"""
<div class="cover-page">
    <div class="classification">{self._escape(self.config.classification)}</div>
    {logo_img}
    <h1 class="report-title">{self._escape(self.config.title)}</h1>
    <p class="cover-tagline">AI-enhanced threat hunting workbench</p>
    {case_section}
    <div class="metadata">
        <p><strong>Generated:</strong> {date_str}</p>
        <p><strong>Analyst:</strong> {self._escape(self.config.analyst) or "Not specified"}</p>
        <p><strong>Organization:</strong> {self._escape(self.config.organization) or "Not specified"}</p>
    </div>
    <div class="classification-footer">{self._escape(self.config.classification)}</div>
</div>
<div class="page-break"></div>
"""

    def _render_toc(self, included_ids: list[str]) -> str:
        """Render table of contents from the included section ids.

        The ids come from _build_html()'s survivor list (registry order), so
        the <ol> numbering visually matches the body heading numbers — both
        derive from the same single numbering.
        """
        items = [f'<li><a href="#{sec_id}">{self._section_title(sec_id)}</a></li>' for sec_id in included_ids]

        return f"""
<div class="toc">
    <h2>Table of Contents</h2>
    <ol>
        {"".join(items)}
    </ol>
</div>
<div class="page-break"></div>
"""

    def _render_executive_summary(self, report_md: str) -> str:
        """Render executive summary from markdown report."""
        if not (report_md or "").strip():
            return f"""
<section id="summary">
    {self._h2("summary")}
    <div class="summary-content">
        <p>{_NO_NARRATIVE_TEXT}</p>
    </div>
</section>
<div class="page-break"></div>
"""

        # Convert markdown to HTML
        from app.security.egress import render_defanged_report

        html_content = render_defanged_report(report_md, self._markdown_to_html)

        # Demote LLM-content headings below the registry's section level: h2 is
        # reserved for numbered section headings (and the numbering relies on
        # that), so content h1/h2 become h3/h4. Order matters — h2 first.
        html_content = re.sub(r"<(/?)h2(\s|>)", r"<\1h4\2", html_content)
        html_content = re.sub(r"<(/?)h1(\s|>)", r"<\1h3\2", html_content)

        return f"""
<section id="summary">
    {self._h2("summary")}
    <div class="summary-content">
        {html_content}
    </div>
</section>
<div class="page-break"></div>
"""

    def _render_llm_claims_section(self, cited_report: dict) -> str:
        """Render only resolved claims; escape every model and evidence value."""
        from pydantic import ValidationError

        from app.contracts.llm import CitedReport

        try:
            report = CitedReport.model_validate(cited_report)
        except ValidationError:
            logger.warning("Omitting invalid saved cited report from PDF")
            return ""
        rows = []
        for claim in report.claims:
            ids = ", ".join(self._escape(record_id) for record_id in claim.evidence_ids)
            techniques = ", ".join(self._escape(item) for item in claim.techniques)
            rows.append(
                "<tr>"
                f"<td>{self._escape(claim.statement)}</td>"
                f"<td>{self._escape(claim.severity)}</td>"
                f"<td>{self._escape(claim.confidence)}</td>"
                f"<td class='hash'>{ids}</td>"
                f"<td>{techniques}</td>"
                "</tr>"
            )
        if not rows:
            rows.append("<tr><td colspan='5'>No evidence-supported AI claims.</td></tr>")
        return f"""
<section id="llm-claims">
    {self._h2("llm-claims")}
    <p>Outcome: {self._escape(report.outcome)}. Snapshot: {self._escape(report.snapshot_id)}.
    Rejected claims: {report.dropped_claims}.</p>
    <table class="ioc-table">
        <thead><tr><th>Claim</th><th>Severity</th><th>Confidence</th>
        <th>Evidence IDs</th><th>Techniques</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
    </table>
</section>
"""

    def _render_findings_section(self, findings: list) -> str:
        """List active detector findings by severity; count, but do not list, findings marked benign."""
        parsed: list[Finding] = []
        malformed = 0
        for item in findings:
            if isinstance(item, Finding):
                parsed.append(item)
                continue
            try:
                parsed.append(Finding.from_dict(item))  # raises ValueError for a non-dict item
            except (AttributeError, KeyError, TypeError, ValueError):
                malformed += 1

        # Build each row on its own so one malformed finding is counted instead of failing the report.
        ranked: list[tuple[int, float, str]] = []
        benign = 0
        for finding in parsed:
            if finding.suppressed:
                benign += 1
                continue
            try:
                ranked.append(self._finding_row(finding))
            except (AttributeError, TypeError, ValueError):
                malformed += 1
        ranked.sort(key=lambda entry: entry[:2])
        if malformed:
            logger.warning("Omitted %d malformed detector finding(s) from the report", malformed)

        notes: list[str] = []
        if not parsed and not malformed:
            notes.append("No detector findings were recorded for this analysis.")
        elif not ranked:
            notes.append("No active detector findings.")
        elif len(ranked) > _MAX_FINDING_ROWS:
            notes.append(f"Showing the {_MAX_FINDING_ROWS} highest-severity of {len(ranked)} active findings.")
        else:
            notes.append(f"{len(ranked)} active finding{'' if len(ranked) == 1 else 's'}, ordered by severity.")
        if benign:
            notes.append(f"{benign} finding{' marked benign is' if benign == 1 else 's marked benign are'} not listed.")
        if malformed:
            notes.append(f"{malformed} malformed finding{'' if malformed == 1 else 's'} could not be shown.")

        rows = [row for _rank, _confidence, row in ranked[:_MAX_FINDING_ROWS]]
        table = (
            f"""
    <table class="data-table">
        <thead><tr><th>Severity</th><th>Finding</th><th>Summary</th><th>Entities</th><th>ATT&amp;CK</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
    </table>"""
            if rows
            else ""
        )
        return f"""
<section id="findings">
    {self._h2("findings")}
    <p>{" ".join(notes)}</p>{table}
</section>
<div class="page-break"></div>
"""

    def _finding_row(self, finding: Finding) -> tuple[int, float, str]:
        """Return the sort rank, negated confidence and escaped table row for one active finding.

        Raises AttributeError, TypeError or ValueError when the finding is malformed.
        """
        level = finding.severity.lower()
        rank = _FINDING_SEVERITY_RANK.get(level, 4)
        confidence = float(finding.confidence)
        row_class = f" class='severity-{level}'" if level in ("critical", "high", "medium") else ""
        entity_parts = []
        for kind, values in finding.entities.items():
            shown = [str(value) for value in values if value is not None]
            if shown:
                extra = f" (+{len(shown) - 5} more)" if len(shown) > 5 else ""
                entity_parts.append(f"{self._escape(kind)}: {self._escape(', '.join(shown[:5]))}{extra}")
        techniques = ", ".join(self._escape(technique) for technique in finding.mitre_techniques)
        row = (
            f"<tr{row_class}>"
            f"<td>{self._escape(finding.severity)}</td>"
            f"<td>{self._escape(finding.title)}</td>"
            f"<td>{self._escape(finding.summary)}</td>"
            f"<td>{'; '.join(entity_parts)}</td>"
            f"<td>{techniques}</td>"
            "</tr>"
        )
        return rank, -confidence, row

    def _render_charts_section(
        self,
        features: dict,
        geoip_data: list | None = None,
        attack_timeline: list | None = None,
    ) -> str:
        """Render the dashboard-style visual panel as accessible inline SVG."""
        from app.reports.chart_svg import figure_to_svg

        flows = features.get("flows") or []
        chart_blocks: list[str] = []
        omitted = 0

        def add_chart(title, fig, alt, width, height):
            nonlocal omitted
            try:
                svg = figure_to_svg(fig, alt=alt, width=width, height=height)
            except Exception as exc:
                omitted += 1
                logger.warning("SVG rendering failed for %s: %s", title, exc)
                return
            if svg:
                chart_blocks.append(f'<div class="chart-block"><h3>{html.escape(title)}</h3>{svg}</div>')

        # 1) Protocol distribution — pie chart of packets per protocol
        try:
            from app.reports.charts import plot_protocol_distribution

            proto_counts: dict[str, int] = {}
            for f in flows:
                proto = str(f.get("proto") or "UNKNOWN")
                proto_counts[proto] = proto_counts.get(proto, 0) + int(f.get("count") or 0)
            if proto_counts:
                fig = plot_protocol_distribution(proto_counts)
                add_chart("Protocol Distribution", fig, "Protocol distribution", 720, 420)
        except Exception as e:
            logger.warning("Protocol chart failed: %s", e)

        # 2) Top talkers — horizontal bars of top source/destination IPs and ports
        try:
            from app.reports.charts import plot_top_n_charts

            src_counts: dict[str, int] = {}
            dst_counts: dict[str, int] = {}
            dport_counts: dict[str, int] = {}
            for f in flows:
                src = f.get("src")
                dst = f.get("dst")
                dport = f.get("dport")
                pkts = int(f.get("count") or 0)
                if src:
                    src_counts[str(src)] = src_counts.get(str(src), 0) + pkts
                if dst:
                    dst_counts[str(dst)] = dst_counts.get(str(dst), 0) + pkts
                if dport:
                    dport_counts[str(dport)] = dport_counts.get(str(dport), 0) + pkts

            def _top_n(d: dict[str, int], n: int = 10) -> dict[str, int]:
                return dict(sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:n])

            # plot_top_n_charts takes a flat dict[str, int], one chart per dim
            for subtitle, counts in (
                ("Top Source IPs", _top_n(src_counts)),
                ("Top Destination IPs", _top_n(dst_counts)),
                ("Top Destination Ports", _top_n(dport_counts)),
            ):
                if not counts:
                    continue
                # These dicts sum f["count"] per flow — packet totals, not flow counts.
                fig = plot_top_n_charts(counts, subtitle, count_label="Packets")
                add_chart(subtitle, fig, subtitle, 900, 360)
        except Exception as e:
            logger.warning("Top talkers chart failed: %s", e)

        # 3) Flow timeline — flow duration and packet volume over time
        try:
            from app.reports.charts import plot_flow_timeline

            if flows:
                fig = plot_flow_timeline(flows)
                add_chart("Flow Timeline", fig, "Flow timeline", 900, 360)
        except Exception as e:
            logger.warning("Flow timeline chart failed: %s", e)

        # 4) Network graph — IP-to-IP connectivity
        try:
            from app.reports.charts import plot_network_graph

            if flows:
                fig = plot_network_graph(flows)
                add_chart("Network Graph", fig, "Network graph", 900, 520)
        except Exception as e:
            logger.warning("Network graph chart failed: %s", e)

        # 5) World map — geographic distribution of external IPs
        try:
            from app.reports.charts import plot_world_map

            if geoip_data:
                fig = plot_world_map(geoip_data)
                add_chart("Geographic Distribution", fig, "Geographic distribution", 900, 460)
        except Exception as e:
            logger.warning("World map chart failed: %s", e)

        # 6) Attack timeline — ATT&CK-mapped events ordered by severity/time
        try:
            if attack_timeline:
                from app.reports.charts import plot_attack_timeline

                fig = plot_attack_timeline(attack_timeline)
                add_chart("Attack Timeline", fig, "Attack timeline", 900, 420)
        except Exception as e:
            logger.warning("Attack timeline chart failed: %s", e)

        if omitted:
            chart_blocks.append(f'<p class="chart-omitted-note">{omitted} chart(s) could not be rendered.</p>')

        if not chart_blocks:
            return ""

        return f"""
<section id="charts">
    {self._h2("charts")}
    <p class="section-intro">
        The following charts replicate the interactive dashboard in static form.
        They summarise traffic composition, top talkers, time-series patterns,
        and attack-chain observations drawn from the same underlying data.
    </p>
    {"".join(chart_blocks)}
</section>
<div class="page-break"></div>
"""

    def _render_ioc_table(self, features: dict, osint: dict | None) -> str:
        """Render IOC summary table."""
        artifacts = features.get("artifacts", {})

        # Build IOC rows
        rows = []

        # IPs
        for ip in artifacts.get("ips", [])[:20]:
            osint_info = ""
            gn = _dig(osint, "ips", str(ip), "greynoise", "classification")
            if gn:
                osint_info = f"GreyNoise: {self._escape(gn)}"
            rows.append(f"<tr><td>IP Address</td><td>{self._escape(ip)}</td><td>{osint_info}</td></tr>")

        # Domains
        rows.extend(
            f"<tr><td>Domain</td><td>{self._escape(domain)}</td><td></td></tr>"
            for domain in artifacts.get("domains", [])[:20]
        )

        # Hashes: the runner merges carved SHA-256 and every Zeek files.log digest (MD5, SHA-1,
        # SHA-256) into one list, so label each from its own length.
        from app.utils.stix_export import determine_hash_type

        for digest in artifacts.get("hashes", [])[:10]:
            text = str(digest)
            algorithm = determine_hash_type(text) or "UNKNOWN"
            label = "Hash" if algorithm == "UNKNOWN" else f"Hash ({algorithm})"
            rows.append(f"<tr><td>{label}</td><td class='hash'>{self._escape(text)}</td><td></td></tr>")

        # JA3
        for ja3, context in list(ja3_artifact_contexts(artifacts).items())[:10]:
            rows.append(
                f"<tr><td>JA3 Fingerprint</td><td class='hash'>{self._escape(ja3)}</td>"
                f"<td>{self._escape(context)}</td></tr>"
            )

        table_rows = "\n".join(rows) if rows else "<tr><td colspan='3'>No IOCs extracted</td></tr>"

        return f"""
<section id="iocs">
    {self._h2("iocs")}
    <table class="ioc-table">
        <thead>
            <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Context</th>
            </tr>
        </thead>
        <tbody>
            {table_rows}
        </tbody>
    </table>
</section>
<div class="page-break"></div>
"""

    def _render_osint_section(self, osint: dict) -> str:
        """Render OSINT analysis section."""
        # Provider responses are untrusted JSON: any level may be missing, null or another type.
        ips = osint.get("ips")
        ip_rows = []
        for ip, data in list(ips.items() if isinstance(ips, dict) else [])[:15]:
            gn = _dig(data, "greynoise", "classification")
            vt = _dig(data, "vt", "data", "attributes", "reputation")
            ptr = _dig(data, "ptr")
            ip_rows.append(
                f"<tr><td>{self._escape(ip)}</td><td>{self._escape(ptr)}</td>"
                f"<td>{self._escape(gn)}</td><td>{self._escape(vt)}</td></tr>"
            )

        ip_table = "\n".join(ip_rows) if ip_rows else "<tr><td colspan='4'>No IP data</td></tr>"

        domains = osint.get("domains")
        domain_rows = []
        for domain, data in list(domains.items() if isinstance(domains, dict) else [])[:15]:
            cat_str = _category_text(_dig(data, "vt", "data", "attributes", "categories"))
            domain_rows.append(f"<tr><td>{self._escape(domain)}</td><td>{self._escape(cat_str)}</td></tr>")

        domain_table = "\n".join(domain_rows) if domain_rows else "<tr><td colspan='2'>No domain data</td></tr>"

        return f"""
<section id="osint">
    {self._h2("osint")}

    <h3>IP Address Intelligence</h3>
    <table class="data-table">
        <thead>
            <tr>
                <th>IP</th>
                <th>PTR</th>
                <th>GreyNoise</th>
                <th>VT Rep</th>
            </tr>
        </thead>
        <tbody>
            {ip_table}
        </tbody>
    </table>

    <h3>Domain Intelligence</h3>
    <table class="data-table">
        <thead>
            <tr>
                <th>Domain</th>
                <th>Categories</th>
            </tr>
        </thead>
        <tbody>
            {domain_table}
        </tbody>
    </table>
</section>
<div class="page-break"></div>
"""

    def _render_dns_section(self, dns_analysis: dict) -> str:
        """Render DNS analysis section."""
        if dns_analysis.get("error"):
            # The stage produced no measurements (for example, no dns.log). Zero counts would read
            # as measured silence, so state the coverage gap instead.
            reason = self._escape(str(dns_analysis["error"])[:200])
            return f"""
<section id="dns">
    {self._h2("dns")}
    <p>DNS evidence is unavailable for this analysis: {reason}.
    DNS counts are not shown because the DNS stage produced no measurements.</p>
</section>
<div class="page-break"></div>
"""

        stats = f"""
        <div class="stats-grid">
            <div class="stat-box">
                <span class="stat-value">{self._escape(dns_analysis.get("total_records", 0))}</span>
                <span class="stat-label">DNS Records</span>
            </div>
            <div class="stat-box">
                <span class="stat-value">{self._escape(dns_analysis.get("unique_domains", 0))}</span>
                <span class="stat-label">Unique Domains</span>
            </div>
            <div class="stat-box">
                <span class="stat-value">{self._escape(dns_analysis.get("unique_dns_servers", 0))}</span>
                <span class="stat-label">DNS Servers</span>
            </div>
        </div>
        """

        alerts = dns_analysis.get("alerts", {})
        alert_section = ""
        if alerts.get("dga_count") or alerts.get("tunneling_count") or alerts.get("fast_flux_count"):
            alert_items = []
            if alerts.get("dga_count"):
                dga_cnt = self._escape(alerts["dga_count"])
                alert_items.append(f"<li class='alert-high'>DGA Detection: {dga_cnt} suspicious domains</li>")
            if alerts.get("tunneling_count"):
                tunneling_cnt = self._escape(alerts["tunneling_count"])
                alert_items.append(f"<li class='alert-high'>DNS Tunneling: {tunneling_cnt} potential tunneling</li>")
            if alerts.get("fast_flux_count"):
                flux_cnt = self._escape(alerts["fast_flux_count"])
                alert_items.append(f"<li class='alert-medium'>Fast Flux: {flux_cnt} domains</li>")
            alert_section = f"<ul class='alert-list'>{''.join(alert_items)}</ul>"

        # DGA detections table
        dga_rows = []
        dga_rows.extend(
            f"<tr><td>{self._escape(d.get('domain', ''))}</td>"
            f"<td>{self._score(d.get('score', 0))}</td>"
            f"<td>{self._escape(d.get('reason', ''))}</td></tr>"
            for d in dns_analysis.get("dga_detections", [])[:10]
        )
        dga_table = (
            f"""
        <h3>DGA Detection Results</h3>
        <table class="data-table">
            <thead><tr><th>Domain</th><th>Score</th><th>Reason</th></tr></thead>
            <tbody>{"".join(dga_rows)}</tbody>
        </table>
        """
            if dga_rows
            else ""
        )

        return f"""
<section id="dns">
    {self._h2("dns")}
    {stats}
    {alert_section}
    {dga_table}
</section>
<div class="page-break"></div>
"""

    def _render_tls_section(self, tls_analysis: dict) -> str:
        """Render TLS certificate analysis section."""
        stats = f"""
        <div class="stats-grid">
            <div class="stat-box">
                <span class="stat-value">{self._escape(tls_analysis.get("total_certificates", 0))}</span>
                <span class="stat-label">Certificates</span>
            </div>
            <div class="stat-box">
                <span class="stat-value">{self._escape(tls_analysis.get("self_signed", 0))}</span>
                <span class="stat-label">Self-Signed</span>
            </div>
            <div class="stat-box">
                <span class="stat-value">{self._escape(tls_analysis.get("expired", 0))}</span>
                <span class="stat-label">Expired</span>
            </div>
        </div>
        """

        cert_rows = []
        for cert in tls_analysis.get("certificates", [])[:15]:
            risk_class = "risk-high" if (_finite_number(cert.get("risk_score")) or 0) >= 0.5 else ""
            cert_rows.append(
                f"<tr class='{risk_class}'>"
                f"<td>{self._escape(cert.get('subject_cn', 'N/A'))}</td>"
                f"<td>{self._escape(cert.get('issuer_cn', 'N/A'))}</td>"
                f"<td>{self._escape(cert.get('not_after', 'N/A'))}</td>"
                f"<td>{'Yes' if cert.get('is_self_signed') else 'No'}</td>"
                f"<td>{self._score(cert.get('risk_score', 0))}</td>"
                f"</tr>"
            )

        cert_table = (
            f"""
        <h3>Certificate Details</h3>
        <table class="data-table">
            <thead><tr><th>Subject CN</th><th>Issuer CN</th><th>Expires</th>
            <th>Self-Signed</th><th>Risk</th></tr></thead>
            <tbody>{"".join(cert_rows)}</tbody>
        </table>
        """
            if cert_rows
            else ""
        )

        return f"""
<section id="tls">
    {self._h2("tls")}
    {stats}
    {cert_table}
</section>
<div class="page-break"></div>
"""

    def _render_yara_section(self, yara_results: dict) -> str:
        """Render YARA scan results section."""
        stats = f"""
        <div class="stats-grid">
            <div class="stat-box">
                <span class="stat-value">{self._escape(yara_results.get("scanned", 0))}</span>
                <span class="stat-label">Files Scanned</span>
            </div>
            <div class="stat-box {"alert-box" if (_finite_number(yara_results.get("matched")) or 0) > 0 else ""}">
                <span class="stat-value">{self._escape(yara_results.get("matched", 0))}</span>
                <span class="stat-label">Matches Found</span>
            </div>
            <div class="stat-box">
                <span class="stat-value">{self._escape(yara_results.get("rule_count", 0))}</span>
                <span class="stat-label">Rules Loaded</span>
            </div>
        </div>
        """

        by_severity = yara_results.get("by_severity", {})
        severity_section = f"""
        <div class="severity-breakdown">
            <span class="severity critical">Critical: {self._escape(by_severity.get("critical", 0))}</span>
            <span class="severity high">High: {self._escape(by_severity.get("high", 0))}</span>
            <span class="severity medium">Medium: {self._escape(by_severity.get("medium", 0))}</span>
            <span class="severity low">Low: {self._escape(by_severity.get("low", 0))}</span>
            <span class="severity clean">Clean: {self._escape(by_severity.get("clean", 0))}</span>
        </div>
        """

        match_rows = []
        for r in yara_results.get("results", []):
            if r.get("has_matches"):
                for m in r.get("matches", []):
                    sev_class = f"severity-{self._escape(r.get('severity', 'low'))}"
                    file_name = self._escape(Path(r.get("file_path", "")).name)
                    rule_name = self._escape(m.get("rule_name", ""))
                    tags = self._escape(", ".join(m.get("rule_tags", [])))
                    severity = self._escape(r.get("severity", "unknown"))
                    match_rows.append(
                        f"<tr class='{sev_class}'>"
                        f"<td>{file_name}</td>"
                        f"<td>{rule_name}</td>"
                        f"<td>{tags}</td>"
                        f"<td>{severity}</td>"
                        f"</tr>"
                    )

        match_table = (
            f"""
        <h3>Matched Files</h3>
        <table class="data-table">
            <thead><tr><th>File</th><th>Rule</th><th>Tags</th><th>Severity</th></tr></thead>
            <tbody>{"".join(match_rows)}</tbody>
        </table>
        """
            if match_rows
            else "<p>No malicious content detected.</p>"
        )

        return f"""
<section id="yara">
    {self._h2("yara")}
    {stats}
    {severity_section}
    {match_table}
</section>
<div class="page-break"></div>
"""

    def _render_correlation_section(self, correlations: list) -> str:
        """Render threat correlation summary section."""
        # Count by verdict level
        verdicts: dict[str, int] = {}
        for c in correlations:
            verdict = "unknown"
            if hasattr(c, "verdict"):
                verdict = c.verdict
            elif isinstance(c, dict):
                verdict = c.get("verdict", "unknown")
            verdicts[verdict] = verdicts.get(verdict, 0) + 1

        verdict_rows = []
        verdict_order = ["critical", "high", "medium", "low", "info"]
        for v in verdict_order:
            cnt = verdicts.get(v, 0)
            if cnt > 0:
                css_cls = f"severity-{v}" if v in ("critical", "high", "medium") else ""
                verdict_rows.append(f"<tr class='{css_cls}'><td>{self._escape(v.upper())}</td><td>{cnt}</td></tr>")

        # Detail rows (top 20)
        detail_rows = []
        for c in correlations[:20]:
            if hasattr(c, "indicator"):
                # c.signals is a list[CorrelationSignal] dataclass — pull the
                # human-readable signal names (e.g. "vt_detections",
                # "beacon_score") and de-duplicate while preserving order.
                sig_names: list[str] = []
                for s in getattr(c, "signals", []) or []:
                    name = getattr(s, "name", None)
                    if name and name not in sig_names:
                        sig_names.append(str(name))
                detail_rows.append(
                    f"<tr><td>{self._escape(c.indicator)}</td>"
                    f"<td>{self._escape(c.verdict)}</td>"
                    f"<td>{self._escape(', '.join(sig_names))}</td></tr>"
                )
            elif isinstance(c, dict):
                # Dict-shaped correlations — signals may be a list of dicts
                # with a 'name' key, or a list of strings, or a single string.
                raw_sigs = c.get("signals", "")
                if isinstance(raw_sigs, list):
                    names: list[str] = []
                    for item in raw_sigs:
                        if isinstance(item, dict):
                            name = item.get("name") or item.get("type") or ""
                            if name:
                                names.append(str(name))
                        else:
                            names.append(str(item))
                    sig_display = ", ".join(names)
                else:
                    sig_display = str(raw_sigs)
                detail_rows.append(
                    f"<tr><td>{self._escape(str(c.get('indicator', '')))}</td>"
                    f"<td>{self._escape(str(c.get('verdict', '')))}</td>"
                    f"<td>{self._escape(sig_display)}</td></tr>"
                )

        verdict_table = "\n".join(verdict_rows) if verdict_rows else "<tr><td colspan='2'>No correlations</td></tr>"
        detail_table = "\n".join(detail_rows) if detail_rows else ""

        detail_section = ""
        if detail_table:
            detail_section = f"""
        <h3>Correlated Indicators</h3>
        <table class="data-table">
            <thead><tr><th>Indicator</th><th>Verdict</th><th>Signals</th></tr></thead>
            <tbody>{detail_table}</tbody>
        </table>
        """

        return f"""
<section id="correlations">
    {self._h2("correlations")}
    <table class="data-table">
        <thead><tr><th>Verdict</th><th>Count</th></tr></thead>
        <tbody>{verdict_table}</tbody>
    </table>
    {detail_section}
</section>
<div class="page-break"></div>
"""

    def _render_beacon_section(self, beacon_df: pd.DataFrame) -> str:
        """Render C2 beacon analysis section.

        The empty and populated paths share the single section shell at the
        bottom, so the heading is emitted exactly once either way.
        """
        try:
            if beacon_df.empty:
                body = "<p>No beaconing activity detected.</p>"
            else:
                high_beacons = (
                    beacon_df[beacon_df["score"] >= 0.5] if "score" in beacon_df.columns else beacon_df.head(0)
                )
                total = len(beacon_df)
                high_count = len(high_beacons)

                stats = f"""
        <div class="stats-grid">
            <div class="stat-box">
                <span class="stat-value">{total}</span>
                <span class="stat-label">Flows Analyzed</span>
            </div>
            <div class="stat-box {"alert-box" if high_count > 0 else ""}">
                <span class="stat-value">{high_count}</span>
                <span class="stat-label">High-Score Beacons</span>
            </div>
        </div>
        """

                # Top beacon candidates table
                top = beacon_df.head(15)
                rows = []
                for _, row in top.iterrows():
                    score = row.get("score", 0)
                    risk_cls = "risk-high" if (_finite_number(score) or 0) >= 0.5 else ""
                    rows.append(
                        f"<tr class='{risk_cls}'>"
                        f"<td>{self._escape(str(row.get('src', '')))}</td>"
                        f"<td>{self._escape(str(row.get('dst', '')))}</td>"
                        f"<td>{self._escape(str(row.get('dport', '')))}</td>"
                        f"<td>{self._score(score)}</td>"
                        # rank_beaconing emits "pkts" (true packet total); "count" kept for legacy frames
                        f"<td>{self._escape(row.get('pkts', row.get('count', '')))}</td>"
                        f"</tr>"
                    )

                table_html = f"""
        <h3>Top Beacon Candidates</h3>
        <table class="data-table">
            <thead><tr><th>Source</th><th>Destination</th><th>Port</th>
            <th>Score</th><th>Packets</th></tr></thead>
            <tbody>{"".join(rows)}</tbody>
        </table>
        """
                body = f"{stats}\n    {table_html}"

            return f"""
<section id="beacons">
    {self._h2("beacons")}
    {body}
</section>
<div class="page-break"></div>
"""
        except Exception as e:
            logger.warning("Beacon section render failed: %s", e)
            return ""

    def _render_flow_section(self, features: dict) -> str:
        """Render network flow analysis section."""
        # Parser order is encounter order. Rank by packets; the stable sort keeps ties in parser order.
        all_flows = [flow for flow in features.get("flows") or [] if isinstance(flow, dict)]
        flows = sorted(all_flows, key=_packet_count, reverse=True)[:_MAX_FLOW_ROWS]
        if len(all_flows) > len(flows):
            caption = f"Showing the top {len(flows)} of {len(all_flows)} flows by packet count."
        else:
            caption = f"Showing all {len(flows)} flows by packet count."

        flow_rows = []
        flow_rows.extend(
            f"<tr>"
            f"<td>{self._escape(f.get('src', 'N/A'))}</td>"
            f"<td>{self._escape(str(f.get('sport', 'N/A')))}</td>"
            f"<td>{self._escape(f.get('dst', 'N/A'))}</td>"
            f"<td>{self._escape(str(f.get('dport', 'N/A')))}</td>"
            f"<td>{self._escape(f.get('proto', 'N/A'))}</td>"
            f"<td>{self._escape(f.get('count', 0))}</td>"
            f"</tr>"
            for f in flows
        )

        return f"""
<section id="flows">
    {self._h2("flows")}
    <p>{caption}</p>
    <table class="data-table flow-table">
        <thead>
            <tr>
                <th>Source</th>
                <th>SPort</th>
                <th>Destination</th>
                <th>DPort</th>
                <th>Protocol</th>
                <th>Packets</th>
            </tr>
        </thead>
        <tbody>
            {"".join(flow_rows)}
        </tbody>
    </table>
</section>
<div class="page-break"></div>
"""

    def _render_appendix(self, features: dict) -> str:
        """Render appendix with raw data."""
        artifacts = features.get("artifacts", {})

        return f"""
<section id="appendix">
    {self._h2("appendix")}

    <h3>Analysis Statistics</h3>
    <ul>
        <li>Total Flows: {len(features.get("flows", []))}</li>
        <li>Unique IPs: {len(artifacts.get("ips", []))}</li>
        <li>Unique Domains: {len(artifacts.get("domains", []))}</li>
        <li>File Hashes: {len(artifacts.get("hashes", []))}</li>
        <li>JA3 Fingerprints: {len(artifacts.get("ja3", []))}</li>
    </ul>

    <h3>Report Generation</h3>
    <ul>
        <li>Generated: {datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")}</li>
        <li>Classification: {self._escape(self.config.classification)}</li>
        <li>Tool: PCAP Hunter</li>
    </ul>
</section>
"""

    def _markdown_to_html(self, md_text: str) -> str:
        """Render Markdown while treating source HTML as report text."""
        escaped = html.escape(md_text, quote=True)
        try:
            lines = escaped.splitlines()
            _check_block_budget(lines)
            if MARKDOWN_AVAILABLE:
                # Bound long individual lines before block preprocessing. The
                # treeprocessor also checks paragraphs assembled from many lines.
                _check_inline_budget(lines)
                return markdown.markdown(escaped, extensions=["tables", "fenced_code", _ReportMarkdownExtension()])
            _check_inline_budget((escaped,))
            return self._basic_markdown_convert(escaped)
        except (_MarkdownBudgetExceeded, RecursionError):
            return f"<p>Narrative shown as plain text because of formatting complexity.</p><pre>{escaped}</pre>"

    def _basic_markdown_convert(self, md_text: str) -> str:
        """Basic markdown to HTML conversion (fallback)."""
        html = md_text

        # Headers
        html = re.sub(r"^### (.+)$", r"<h3>\1</h3>", html, flags=re.MULTILINE)
        html = re.sub(r"^## (.+)$", r"<h2>\1</h2>", html, flags=re.MULTILINE)
        html = re.sub(r"^# (.+)$", r"<h1>\1</h1>", html, flags=re.MULTILINE)

        # Bold and italic
        html = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", html)
        html = re.sub(r"\*(.+?)\*", r"<em>\1</em>", html)

        # Lists
        html = re.sub(r"^- (.+)$", r"<li>\1</li>", html, flags=re.MULTILINE)

        # Code blocks
        html = re.sub(r"`([^`]+)`", r"<code>\1</code>", html)

        # Paragraphs
        html = re.sub(r"\n\n", r"</p><p>", html)
        html = f"<p>{html}</p>"

        return html

    def _get_styles(self) -> str:
        """Get CSS styles for the PDF."""
        severity_badge_css = "\n".join(
            f".severity.{lvl} {{ background-color: {SEVERITY_COLORS[lvl]['bg']}; "
            f"color: {SEVERITY_COLORS[lvl]['fg']}; }}"
            for lvl in SEVERITY_ORDER
        )
        severity_row_css = "\n".join(
            f".severity-{lvl} {{ background-color: {SEVERITY_COLORS[lvl]['rgba']}; }}" for lvl in SEVERITY_ORDER
        )
        return (
            """
@page {
    size: A4;
    margin: 2cm;
    @top-right {
        content: "PCAP Hunter Report";
        font-size: 9pt;
        color: #666;
    }
    @bottom-center {
        content: "Page " counter(page) " of " counter(pages);
        font-size: 9pt;
        color: #666;
    }
}

body {
    font-family: 'Helvetica', 'Arial', sans-serif;
    font-size: 10pt;
    line-height: 1.5;
    color: #333;
}

pre { white-space: pre-wrap; overflow-wrap: anywhere; }

h1 { font-size: 24pt; color: #1a1a2e; margin-bottom: 0.5em; }
h2 { font-size: 16pt; color: #16213e; margin-top: 1.5em; border-bottom: 2px solid #0f3460; padding-bottom: 0.3em; }
h3 { font-size: 12pt; color: #1a1a2e; margin-top: 1em; }

.cover-page {
    text-align: center;
    padding-top: 3cm;
}

.cover-page .classification {
    font-size: 14pt;
    font-weight: bold;
    color: #d43f58;
    border: 2px solid #e94560;
    display: inline-block;
    padding: 0.3em 1em;
    margin-bottom: 1.2cm;
}

.cover-page .cover-logo {
    display: block;
    margin: 0 auto 0.6cm;
    width: 4.5cm;
    height: 4.5cm;
}

.cover-page .report-title {
    font-size: 32pt;
    margin-bottom: 0.3cm;
}

.cover-page .cover-tagline {
    font-size: 12pt;
    color: #555;
    margin-bottom: 1cm;
    font-style: italic;
}

.cover-page .metadata {
    margin-top: 3cm;
    font-size: 11pt;
}

.cover-page .classification-footer {
    position: absolute;
    bottom: 2cm;
    left: 0;
    right: 0;
    text-align: center;
    font-size: 12pt;
    font-weight: bold;
    color: #d43f58;
}

.page-break {
    page-break-after: always;
}

/* Visual Overview section — dashboard charts embedded as SVG */
.chart-block {
    margin: 1.2em 0;
    page-break-inside: avoid;
}

.chart-block h3 {
    margin-top: 0.5em;
    margin-bottom: 0.3em;
    border-bottom: 1px solid #d0d5dd;
    padding-bottom: 0.2em;
}

.chart-block svg.report-chart {
    display: block;
    width: 100%;
    max-width: 17cm;
    height: auto;
    margin: 0.3em auto;
}

.section-intro {
    color: #555;
    font-size: 9.5pt;
    margin-bottom: 1em;
}

.toc {
    margin-top: 2cm;
}

.toc ol {
    list-style-type: decimal;
    padding-left: 1.5em;
}

.toc li {
    margin-bottom: 0.5em;
}

.toc a {
    color: #0f3460;
    text-decoration: none;
}

table {
    width: 100%;
    border-collapse: collapse;
    margin: 1em 0;
    font-size: 9pt;
}

th, td {
    border: 1px solid #ddd;
    padding: 0.5em;
    text-align: left;
}

th {
    background-color: #0f3460;
    color: white;
    font-weight: bold;
}

tr:nth-child(even) {
    background-color: #f9f9f9;
}

.ioc-table td.hash {
    font-family: 'Courier New', monospace;
    font-size: 8pt;
    word-break: break-all;
}

.stats-grid {
    display: flex;
    justify-content: space-around;
    margin: 1em 0;
}

.stat-box {
    text-align: center;
    padding: 1em;
    border: 1px solid #ddd;
    border-radius: 5px;
    min-width: 100px;
}

.stat-box.alert-box {
    border-color: #e94560;
    background-color: #fff5f5;
}

.stat-value {
    display: block;
    font-size: 24pt;
    font-weight: bold;
    color: #0f3460;
}

.stat-label {
    display: block;
    font-size: 9pt;
    color: #666;
}

.alert-list {
    list-style: none;
    padding: 0;
}

.alert-list li {
    padding: 0.5em 1em;
    margin: 0.3em 0;
    border-radius: 3px;
}

.severity-breakdown {
    margin: 1em 0;
    display: flex;
    gap: 1em;
    flex-wrap: wrap;
}

.severity {
    padding: 0.3em 0.8em;
    border-radius: 3px;
    font-size: 9pt;
}
"""
            + f"""
.alert-high {{
    background-color: {severity_color("high", "rgba")};
    border-left: 4px solid {severity_color("high")};
}}

.alert-medium {{
    background-color: {severity_color("medium", "rgba")};
    border-left: 4px solid {severity_color("medium")};
}}

.risk-high {{
    background-color: {severity_color("high", "rgba")};
}}

{severity_badge_css}

{severity_row_css}
"""
            + """
code {
    font-family: 'Courier New', monospace;
    background-color: #f5f5f5;
    padding: 0.1em 0.3em;
    border-radius: 2px;
}

th code {
    color: #707070;
}

.summary-content {
    background-color: #f9f9f9;
    padding: 1em;
    border-radius: 5px;
}
"""
        )


def generate_pdf_report(
    report_md: str,
    features: dict,
    osint: dict | None = None,
    yara_results: dict | None = None,
    dns_analysis: dict | None = None,
    tls_analysis: dict | None = None,
    config: ReportConfig | None = None,
    beacon_df: pd.DataFrame | None = None,
    correlations: list | None = None,
    geoip_data: list | None = None,
    attack_timeline: list | None = None,
    cited_report: dict | None = None,
    findings: list | None = None,
) -> PDFReport | None:
    """
    Convenience function to generate a PDF report.

    Args:
        report_md: LLM-generated markdown report.
        features: Extracted features dictionary.
        osint: OSINT enrichment results.
        yara_results: YARA scan results.
        dns_analysis: DNS analysis results.
        tls_analysis: TLS certificate analysis results.
        config: Optional report configuration.
        beacon_df: Optional beacon scoring DataFrame.
        correlations: Optional list of correlation results.
        findings: Saved detector findings. ``None`` omits the section.

    Returns:
        PDFReport object or None.
    """
    generator = PDFReportGenerator(config)
    return generator.generate(
        report_md=report_md,
        features=features,
        osint=osint,
        yara_results=yara_results,
        dns_analysis=dns_analysis,
        tls_analysis=tls_analysis,
        beacon_df=beacon_df,
        correlations=correlations,
        geoip_data=geoip_data,
        attack_timeline=attack_timeline,
        cited_report=cited_report,
        findings=findings,
    )
