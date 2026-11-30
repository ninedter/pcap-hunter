"""Zeek notice.log findings: severity mapping and de-duplication."""

from __future__ import annotations

import pandas as pd

from app.pipeline.zeek_notice import analyze_notices, notice_severity


def test_notice_severity_maps_known_names_and_defaults_unknown_to_info():
    assert notice_severity("HTTP::SQL_Injection_Attacker") == "critical"
    assert notice_severity("TeamCymruMalwareHashRegistry::Match") == "critical"
    assert notice_severity("Scan::Port_Scan") == "high"
    assert notice_severity("SSH::Password_Guessing") == "high"
    assert notice_severity("SSL::Invalid_Server_Cert") == "medium"
    assert notice_severity("CaptureLoss::Too_Much_Loss") == "low"
    assert notice_severity("PacketFilter::Dropped_Packets") == "low"
    assert notice_severity("Custom::Never_Heard_Of_This") == "info"
    assert notice_severity("") == "info"


def test_duplicate_notices_collapse_and_only_actionable_rows_are_findings():
    frame = pd.DataFrame(
        [
            {
                "ts": 100.0,
                "uid": "C1",
                "note": "Scan::Port_Scan",
                "msg": "first",
                "src": "203.0.113.8",
                "dst": "198.51.100.9",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "10.0.0.1",
            },
            {
                "ts": 50.0,
                "uid": "C0",
                "note": "Scan::Port_Scan",
                "msg": "earlier duplicate",
                "src": "203.0.113.8",
                "dst": "198.51.100.9",
            },
            {
                "ts": 80.0,
                "uid": "C2",
                "note": "HTTP::SQL_Injection_Attacker",
                "src": "203.0.113.8",
                "dst": "198.51.100.9",
            },
            {
                "ts": 90.0,
                "uid": "C3",
                "note": "CaptureLoss::Too_Much_Loss",
                "msg": "loss",
                "src": "10.0.0.5",
                "dst": "",
            },
            {
                "ts": 91.0,
                "uid": "C4",
                "note": "Custom::Never_Heard_Of_This",
                "id.orig_h": "10.1.1.1",
                "id.resp_h": "10.2.2.2",
            },
        ]
    )

    result = analyze_notices(frame)

    port_scans = [row for row in result["notices"] if row["note"] == "Scan::Port_Scan"]
    assert len(port_scans) == 1
    assert port_scans[0]["count"] == 2
    assert port_scans[0]["ts"] == 50.0
    assert port_scans[0]["uid"] == "C0"
    assert port_scans[0]["severity"] == "high"
    # The notice src/dst wins over the connection id.
    assert port_scans[0]["src"] == "203.0.113.8"

    finding_notes = {row["note"] for row in result["findings"]}
    assert finding_notes == {"Scan::Port_Scan", "HTTP::SQL_Injection_Attacker"}
    assert result["alerts"]["high"] == 1
    assert result["alerts"]["critical"] == 1
    assert result["alerts"]["low"] == 1
    assert result["alerts"]["info"] == 1


def test_connection_id_fills_src_and_dst_when_notice_endpoints_are_absent():
    frame = pd.DataFrame(
        [
            {
                "ts": 1.0,
                "uid": "Cx",
                "note": "SSL::Invalid_Server_Cert",
                "id.orig_h": "10.0.0.8",
                "id.resp_h": "93.184.216.34",
            }
        ]
    )
    finding = analyze_notices(frame)["findings"][0]
    assert finding["src"] == "10.0.0.8"
    assert finding["dst"] == "93.184.216.34"
    assert finding["severity"] == "medium"


def test_missing_log_is_empty():
    result = analyze_notices(None)
    assert result["notices"] == []
    assert result["findings"] == []
    assert analyze_notices(pd.DataFrame())["findings"] == []
