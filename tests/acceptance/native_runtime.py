"""Offline acceptance against actual packaged parsers, chart browser and PDF renderer."""

import json
import os
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import plotly.graph_objects as go

from app.pipeline.pyshark_pass import parse_pcap_pyshark
from app.pipeline.zeek import load_zeek_any, run_zeek
from app.reports.chart_images import figure_to_data_uri
from app.reports.pdf_generator import PDFReportGenerator, ReportConfig
from app.security.parser_exec import parser_command


def parser_isolation_probe():
    """Exercise the shipped launcher with secrets present in its parent."""
    from app import config as C

    secrets = {
        name: "acceptance-secret"
        for name in ("PCAP_HUNTER_API_KEY", "VT_KEY", "ANTHROPIC_API_KEY", "LC_SERVICE_TOKEN", "LC_FOO_KEY")
    }
    with patch.dict(os.environ, secrets):
        argv, env = parser_command(
            [
                sys.executable,
                "-c",
                "import json,os,resource; print(json.dumps({'env': dict(os.environ), 'limits': "
                "{name: resource.getrlimit(getattr(resource, 'RLIMIT_' + name)) for name in "
                "('CORE', 'NOFILE', 'FSIZE', 'AS') if hasattr(resource, 'RLIMIT_' + name)}}))",
            ]
        )
        child = subprocess.run(argv, env=env, capture_output=True, text=True, check=True, timeout=10)
    observed = json.loads(child.stdout)
    child_env = observed["env"]
    assert not secrets.keys() & child_env.keys()
    assert child_env["HOME"] == env["HOME"] and child_env["HOME"] != str(Path.home())
    for name, requested in (
        ("CORE", 0),
        ("NOFILE", C.PARSER_RLIMIT_NOFILE),
        ("FSIZE", C.PARSER_RLIMIT_FSIZE_BYTES),
        ("AS", C.PARSER_RLIMIT_AS_BYTES),
    ):
        if not hasattr(resource, f"RLIMIT_{name}") or (name == "AS" and sys.platform == "darwin"):
            continue
        hard = resource.getrlimit(getattr(resource, f"RLIMIT_{name}"))[1]
        ceiling = requested if hard == resource.RLIM_INFINITY else min(requested, hard)
        assert observed["limits"][name] == [ceiling, ceiling], name
    return True


def probe():
    parser_isolated = parser_isolation_probe()
    capture_path = "/fixtures/tiny.pcap"
    frames = subprocess.check_output(
        ["tshark", "-r", capture_path, "-T", "fields", "-e", "frame.number"],
        stderr=subprocess.DEVNULL,
        text=True,
    ).splitlines()
    assert len(frames) == 20
    parsed = parse_pcap_pyshark(capture_path, limit_packets=None, phase=None, total_packets=len(frames))
    assert parsed["parse_stats"]["lines_read"] == 20
    assert parsed["parse_stats"]["error"] is None
    with tempfile.TemporaryDirectory() as directory:
        logs = run_zeek(capture_path, directory)
        assert "conn.log" in logs
        connections = len(load_zeek_any(logs["conn.log"]))
        assert connections == 20
    chart = figure_to_data_uri(go.Figure(go.Bar(x=["TCP", "UDP"], y=[20, 4])), width=800, height=400, scale=1)
    world = figure_to_data_uri(
        go.Figure(go.Scattergeo(lat=[25.0], lon=[121.0], text=["Synthetic endpoint"])),
        width=800,
        height=450,
        scale=1,
    )
    assert chart and world and all(value.startswith("data:image/png;base64,") for value in (chart, world))
    report = PDFReportGenerator(ReportConfig(title="Native runtime acceptance", include_charts=False)).generate(
        report_md="# Offline report\n\n![Protocol chart](" + chart + ")\n\n![Map](" + world + ")",
        features={"packet_count": 20},
        osint={},
    )
    assert report and report.content.startswith(b"%PDF") and report.page_count > 0
    assert Path(capture_path).is_file()
    return {
        "tshark_packets": len(frames),
        "tshark_field_parser": True,
        "zeek_connections": connections,
        "offline_bar_and_geographic_png": True,
        "pdf_with_embedded_charts": True,
        "pdf_pages": report.page_count,
        "parser_environment_isolated": parser_isolated,
    }


if __name__ == "__main__":
    print(json.dumps(probe()))
