"""Cross-stage integration: real stage output shapes through correlation, narrator, ATT&CK.

Every input below is produced by calling the real stage function
(``analyze_dns``, ``analyze_certificates``, ``rank_beaconing``,
``detect_flow_asymmetry``, ``YARAScanResult.to_dict`` / ``scan_carved``) on small
synthetic data, never by hand-writing a dict that "looks like" stage output.
That is what catches a producer and a consumer disagreeing about a shape - the
TLS ``alerts`` counter dict being iterated as a list of alert objects went
unnoticed for exactly that reason.
"""

from __future__ import annotations

import io
import random
from contextlib import closing
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pandas as pd
import pytest

from app.analysis.correlation import CorrelationResult, CorrelationSignal, correlate_indicators
from app.analysis.flow_analysis import detect_flow_asymmetry
from app.analysis.narrator import AttackNarrator
from app.pipeline import tls_certs as tls_mod
from app.pipeline import yara_scan as yara_mod
from app.pipeline.beacon import rank_beaconing
from app.pipeline.dns_analysis import analyze_dns
from app.pipeline.tls_certs import TSHARK_CERT_FIELDS, analyze_certificates
from app.pipeline.yara_scan import YARAMatch, YARAScanResult, _carve_context, scan_carved_files
from app.threat_intel.attack_mapping import ATTACKMapper

pytestmark = pytest.mark.skipif(not tls_mod.HAS_CRYPTOGRAPHY, reason="cryptography not installed")

T0 = 1568538830.0  # 2019-09-15, an old capture
CAPTURE_TIME = datetime.fromtimestamp(T0, tz=UTC)
CLIENT = "192.168.1.50"
# Globally routable addresses (documentation ranges are not "public" to ipaddress)
C2_IP = "93.184.216.34"
EXFIL_IP = "185.100.87.1"
BENIGN_IP = "151.101.1.69"
TUNNEL_BASE = "updates-cdn.co.uk"
DGA_DOMAIN = "www.xkqjzvbnmwpl.com"


class FakePopen:
    """Minimal Popen stand-in whose stdout is iterable line by line."""

    def __init__(self, lines):
        self.stdout = iter(list(lines))
        self.stderr = io.StringIO("")
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def kill(self):
        self.returncode = -9


def _flow(src, dst, sport, dport, start, count=6, total_bytes=2435) -> dict:
    """Flow in the shape ``parse_pcap_pyshark`` emits.

    Short flows are a handshake-sized burst; bulk flows get bursty, irregular
    packet timing like a real transfer (evenly spaced packets would themselves
    look like a beacon).
    """
    samples = min(count, 300)
    if count <= 10:
        pkt_times = [start + i * 0.04 for i in range(samples)]
    else:
        rng = random.Random(f"{src}-{dst}-{sport}")
        pkt_times, t = [], start
        for _ in range(samples):
            t += rng.expovariate(1 / 0.02)
            pkt_times.append(t)
    return {
        "src": src,
        "dst": dst,
        "sport": str(sport),
        "dport": str(dport),
        "proto": "tcp",
        "count": count,
        "bytes": total_bytes,
        "first_ts": pkt_times[0],
        "last_ts": pkt_times[-1],
        "pkt_times": pkt_times,
        "pkt_lens": [total_bytes // count] * samples,
        "mac_src": "aa:bb:cc:00:00:01",
        "mac_dst": "aa:bb:cc:00:00:02",
    }


def _self_signed_der(common_name: str) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(CAPTURE_TIME - timedelta(days=30))
        .not_valid_after(CAPTURE_TIME + timedelta(days=335))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _tshark_cert_line(der: bytes, server_ip: str, client_ip: str, epoch: float) -> str:
    """One line as tshark emits it with ``-E separator=| -E quote=d -E occurrence=a``."""
    values = {
        "frame.number": "81",
        "ip.src": server_ip,  # the Certificate frame travels server -> client
        "ip.dst": client_ip,
        "tcp.dstport": "49757",
        "tls.handshake.certificate": der.hex(),
        "x509sat.printableString": "c2-panel.net",
        "x509af.utcTime": "2019-08-16 09:13:50 (UTC),2020-08-15 09:13:50 (UTC)",
        "x509af.serialNumber": "04a1b2c3d4e5f6",
        "x509af.algorithm.id": "1.2.840.10045.4.3.2,1.2.840.10045.2.1,1.2.840.10045.4.3.2",
        "frame.time_epoch": f"{epoch:.9f}",
        "tcp.srcport": "443",
    }
    return "|".join(f'"{values[name]}"' if values.get(name) else "" for name in TSHARK_CERT_FIELDS) + "\n"


def _yara_results_from_dataclasses(carve_item: dict) -> dict:
    """YARA stage output assembled from the real result dataclasses."""
    match = YARAMatch(
        rule_name="Suspicious_Dropper",
        rule_tags=["malware"],
        meta={"author": "test"},
        strings=[(0, "$a", b"MZ")],
        file_path=carve_item["path"],
        file_hash=carve_item["sha256"],
    )
    scan = YARAScanResult(file_path=carve_item["path"], file_hash=carve_item["sha256"], file_size=4096, matches=[match])
    entry = scan.to_dict()
    entry.update(_carve_context(carve_item))
    return {
        "scanned": 1,
        "matched": 1,
        "errors": 0,
        "results": [entry],
        "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0, "clean": 0},
        "yara_available": True,
        "rule_count": 1,
    }


@pytest.fixture
def stage_outputs(tmp_path):
    """Run each real stage on synthetic input and return its untouched output."""
    # --- flows: a reconnecting beacon, a large upload, and an ordinary download
    flows = [_flow(CLIENT, C2_IP, 49152 + i, 443, T0 + i * 60.0) for i in range(25)]
    flows += [
        _flow(CLIENT, EXFIL_IP, 50900, 443, T0 + 100, count=9000, total_bytes=14_000_000),
        _flow(EXFIL_IP, CLIENT, 443, 50900, T0 + 100.01, count=900, total_bytes=60_000),
        _flow(CLIENT, BENIGN_IP, 50901, 443, T0 + 200, count=400, total_bytes=40_000),
        _flow(BENIGN_IP, CLIENT, 443, 50901, T0 + 200.01, count=8000, total_bytes=11_000_000),
    ]

    # --- DNS: tunneling under a multi-part suffix, one DGA name, ordinary lookups
    dns_rows = [
        {
            "ts": T0 + 10 + i,
            "query": f"{i:04d}aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVkIGRhdGE{i:04d}.{TUNNEL_BASE}",
            "qtype_name": "TXT",
        }
        for i in range(150)
    ]
    dns_rows += [
        {"ts": T0 + 5, "query": DGA_DOMAIN, "qtype_name": "A"},
        {"ts": T0 + 6, "query": "www.google.com", "qtype_name": "A"},
        {"ts": T0 + 7, "query": "en.wikipedia.org", "qtype_name": "A"},
    ]
    dns_log = pd.DataFrame(
        [
            {
                "id.orig_h": CLIENT,
                "id.resp_h": "192.168.1.1",
                "rcode_name": "NOERROR",
                "answers": "-",
                "TTLs": "-",
                **row,
            }
            for row in dns_rows
        ]
    )
    dns_analysis = analyze_dns({"dns.log": dns_log})

    # --- TLS: a self-signed certificate served by the beacon destination
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    line = _tshark_cert_line(_self_signed_der("c2-panel.net"), C2_IP, CLIENT, T0 + 0.5)
    with (
        patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
        patch.object(tls_mod.subprocess, "Popen", return_value=FakePopen([line])),
    ):
        tls_analysis = analyze_certificates(pcap_path=pcap)

    # --- YARA: carve item exactly as carve_http_payloads emits it (no endpoint IPs)
    carve_item = {
        "time": f"{T0 + 300:.6f}",
        "tcp_stream": "7",
        "content_type": "application/octet-stream",
        "content_length": "4096",
        "sha256": "0123456789" + "a" * 54,
        "path": str(tmp_path / "stream7_0123456789.bin"),
    }

    beacon_df = rank_beaconing(flows, top_n=20)
    return {
        "features": {
            "flows": flows,
            "artifacts": {
                "ips": sorted({CLIENT, C2_IP, EXFIL_IP, BENIGN_IP}),
                "domains": sorted({r["query"] for r in dns_rows}),
                "urls": [],
                "hashes": [],
                "ja3": [],
                "macs": [],
            },
        },
        "dns_analysis": dns_analysis,
        "tls_analysis": tls_analysis,
        "beacon_df": beacon_df,
        "beacon_records": beacon_df.to_dict("records"),
        "yara_results": _yara_results_from_dataclasses(carve_item),
        "carve_item": carve_item,
        "asymmetry": detect_flow_asymmetry(flows),
    }


def _correlate(out: dict, **overrides) -> dict[str, CorrelationResult]:
    kwargs = {
        "features": out["features"],
        "osint": {},
        "beacon_df": out["beacon_df"],
        "dns_analysis": out["dns_analysis"],
        "tls_analysis": out["tls_analysis"],
        "yara_results": out["yara_results"],
        "asymmetry_results": out["asymmetry"],
    }
    kwargs.update(overrides)
    results = correlate_indicators(**kwargs)
    assert all(isinstance(r, CorrelationResult) for r in results)
    assert all(isinstance(s, CorrelationSignal) for r in results for s in r.signals)
    return {r.indicator: r for r in results}


def _signal_names(result: CorrelationResult) -> set[str]:
    return {s.name for s in result.signals}


class TestStageOutputsAreWhatConsumersExpect:
    def test_stage_shapes(self, stage_outputs):
        tls = stage_outputs["tls_analysis"]
        assert isinstance(tls["alerts"], dict), "UI reads TLS alerts as a dict of counters"
        assert tls["alerts"]["self_signed_count"] == 1
        assert [(a["type"], a["dst_ip"]) for a in tls["certificate_alerts"]] == [("self_signed", C2_IP)]
        # Valid at capture time, expired by today's clock
        assert tls["alerts"]["expired_count"] == 0

        dns = stage_outputs["dns_analysis"]
        assert [t["domain"] for t in dns["tunneling_detections"] if t["is_tunneling"]] == [TUNNEL_BASE]
        assert [d["domain"] for d in dns["dga_detections"] if d["is_dga"]] == [DGA_DOMAIN]

        beacons = stage_outputs["beacon_df"]
        assert beacons.iloc[0]["dst"] == C2_IP
        assert beacons.iloc[0]["aggregation"] == "connection"

        assert [(a.src, a.dst) for a in stage_outputs["asymmetry"]] == [(CLIENT, EXFIL_IP)]


class TestCorrelation:
    def test_tls_and_beacon_signals_reach_the_same_ip(self, stage_outputs):
        results = _correlate(stage_outputs)
        c2 = results[C2_IP]
        assert {"beacon_score", "self_signed_cert"} <= _signal_names(c2)
        tls_signal = next(s for s in c2.signals if s.name == "self_signed_cert")
        assert tls_signal.source == "tls"
        # Two independent signals outrank either alone
        beacon_only = _correlate(stage_outputs, tls_analysis={})[C2_IP]
        assert c2.composite_score > beacon_only.composite_score

    def test_expired_signal_absent_for_cert_valid_at_capture_time(self, stage_outputs):
        assert "expired_cert" not in _signal_names(_correlate(stage_outputs)[C2_IP])

    def test_tunneling_reaches_the_base_domain_without_flooding(self, stage_outputs):
        results = _correlate(stage_outputs)
        assert TUNNEL_BASE not in stage_outputs["features"]["artifacts"]["domains"]
        assert "dns_tunneling" in _signal_names(results[TUNNEL_BASE])
        # 150 encoded query names under the base do not become 150 result rows
        assert [name for name in results if name.endswith("." + TUNNEL_BASE)] == []

    def test_tunneling_matches_queried_fqdn_by_suffix_when_otherwise_implicated(self, stage_outputs):
        fqdn = next(d for d in stage_outputs["features"]["artifacts"]["domains"] if d.endswith("." + TUNNEL_BASE))
        osint = {
            "domains": {
                fqdn: {
                    "vt": {
                        "data": {
                            "attributes": {"last_analysis_stats": {"malicious": 12, "harmless": 60, "undetected": 8}}
                        }
                    }
                }
            }
        }
        result = _correlate(stage_outputs, osint=osint)[fqdn]
        assert {"vt_detections", "dns_tunneling"} <= _signal_names(result)

    def test_unrelated_domain_with_shared_ending_does_not_match(self, stage_outputs):
        features = dict(stage_outputs["features"])
        features["artifacts"] = {**features["artifacts"], "domains": [f"evil{TUNNEL_BASE}"]}
        results = _correlate(stage_outputs, features=features)
        assert f"evil{TUNNEL_BASE}" not in results

    def test_dga_signal_matches_real_detection(self, stage_outputs):
        assert "dga_domain" in _signal_names(_correlate(stage_outputs)[DGA_DOMAIN])

    def test_flow_asymmetry_signal_targets_the_upload_destination_only(self, stage_outputs):
        results = _correlate(stage_outputs)
        assert "flow_asymmetry" in _signal_names(results[EXFIL_IP])
        assert BENIGN_IP not in results  # a download source carries no signal at all

    def test_yara_without_endpoints_degrades_loudly(self, stage_outputs, caplog):
        """carve output has no IPs today: no signal, and a warning that says why."""
        assert "src_ip" not in stage_outputs["yara_results"]["results"][0]
        with caplog.at_level("WARNING", logger="app.analysis.correlation"):
            results = _correlate(stage_outputs)
        assert not any("yara_match" in _signal_names(r) for r in results.values())
        assert "1 YARA-matched file(s) carry no src_ip/dst_ip" in caplog.text

    def test_yara_signal_attaches_once_carve_records_endpoints(self, stage_outputs, caplog):
        """Shape the YARA stage emits as soon as carve items carry src_ip/dst_ip."""
        carve_item = {**stage_outputs["carve_item"], "src_ip": C2_IP, "dst_ip": CLIENT}
        yara_results = _yara_results_from_dataclasses(carve_item)
        assert yara_results["results"][0]["src_ip"] == C2_IP
        with caplog.at_level("WARNING", logger="app.analysis.correlation"):
            results = _correlate(stage_outputs, yara_results=yara_results)
        assert "yara_match" in _signal_names(results[C2_IP])
        assert "YARA-matched" not in caplog.text

    def test_old_saved_tls_shape_is_tolerated(self, stage_outputs):
        """Analyses persisted before ``certificate_alerts`` existed are re-read from SQLite."""
        legacy = {k: v for k, v in stage_outputs["tls_analysis"].items() if k != "certificate_alerts"}
        legacy["certificates"] = [
            {k: v for k, v in cert.items() if k not in ("server_ip", "server_port", "server_ips", "client_ip")}
            for cert in legacy["certificates"]
        ]
        results = _correlate(stage_outputs, tls_analysis=legacy)
        assert "self_signed_cert" not in _signal_names(results[C2_IP])
        assert "beacon_score" in _signal_names(results[C2_IP])

    def test_empty_beacon_frame_is_quiet(self, stage_outputs, caplog):
        with caplog.at_level("WARNING", logger="app.analysis.correlation"):
            _correlate(stage_outputs, beacon_df=pd.DataFrame(), yara_results=None)
        assert caplog.text == ""


class TestNarrator:
    def test_timeline_from_real_stage_outputs(self, stage_outputs):
        timeline = AttackNarrator().create_timeline(
            features=stage_outputs["features"],
            dns_analysis=stage_outputs["dns_analysis"],
            yara_results=stage_outputs["yara_results"],
            beacon_results=stage_outputs["beacon_records"],
            tls_analysis=stage_outputs["tls_analysis"],
        )
        by_type = {e.event_type: e for e in timeline}
        assert set(by_type) == {"c2_beacon", "yara_match", "dga_detection", "dns_tunneling", "tls_anomaly"}

        # Every event carries a time observed in the 2019 capture - none is "now"
        for event in timeline:
            assert event.time_observed is True, event.event_type
            assert event.timestamp.tzinfo is not None
            assert CAPTURE_TIME <= event.timestamp <= CAPTURE_TIME + timedelta(hours=1), event.event_type

        assert by_type["tls_anomaly"].description == "Self-signed certificate for c2-panel.net"
        assert by_type["tls_anomaly"].dest_ip == C2_IP
        assert by_type["c2_beacon"].dest_ip == C2_IP
        assert by_type["c2_beacon"].timestamp == CAPTURE_TIME
        assert by_type["dns_tunneling"].iocs == [TUNNEL_BASE]
        assert "stream7_0123456789.bin" in by_type["yara_match"].description

    def test_basic_narrative_from_real_stage_outputs(self, stage_outputs):
        mapping = ATTACKMapper().map_analysis(
            features=stage_outputs["features"],
            dns_analysis=stage_outputs["dns_analysis"],
            tls_analysis=stage_outputs["tls_analysis"],
            yara_results=stage_outputs["yara_results"],
            beacon_results=stage_outputs["beacon_records"],
        )
        narrative = AttackNarrator().generate_narrative(
            features=stage_outputs["features"],
            dns_analysis=stage_outputs["dns_analysis"],
            tls_analysis=stage_outputs["tls_analysis"],
            yara_results=stage_outputs["yara_results"],
            beacon_results=stage_outputs["beacon_records"],
            attack_mapping=mapping,
        )
        assert "c2_beacon" in narrative
        assert "MITRE ATT&CK Coverage" in narrative


def _medium_beacon_capture() -> tuple[list[dict], list[dict]]:
    """Flows and ``rank_beaconing`` rows for a 60 s check-in where every other one is 10 s late.

    The connection-series score lands between the beacon finding threshold (0.5)
    and the detector's high cut (0.75), where the timeline used to say "high".
    """
    flows = [_flow(CLIENT, C2_IP, 49152 + i, 443, T0 + i * 60.0 + (10.0 if i % 2 else 0.0)) for i in range(25)]
    return flows, rank_beaconing(flows, top_n=20).to_dict("records")


class TestTimelineSeverityFollowsFindings:
    """A timeline event for a detector finding shows that finding's severity (walk-a problem 2)."""

    def test_medium_beacon_finding_is_medium_on_the_timeline(self):
        from app.detectors.registry import DetectionContext, run_detectors

        flows, beacons = _medium_beacon_capture()
        features = {"flows": flows}
        assert 0.5 < beacons[0]["score"] < 0.75, beacons[0]
        findings, _ = run_detectors(DetectionContext(features=features, beacons=beacons))
        (finding,) = [f for f in findings if f.detector == "beacon"]
        assert finding.severity == "medium"

        timeline = AttackNarrator().create_timeline(features=features, beacon_results=beacons, findings=findings)

        (event,) = [e for e in timeline if e.event_type == "c2_beacon"]
        assert event.severity == finding.severity == "medium"
        assert event.dest_ip == C2_IP
        # Saved findings come back from storage as dicts in some callers; the link holds.
        saved = [f.to_dict() for f in findings]
        (event,) = AttackNarrator().create_timeline(features=features, beacon_results=beacons, findings=saved)
        assert event.severity == "medium"

    def test_beacon_without_a_finding_keeps_its_score_severity(self):
        from app.detectors.registry import DetectionContext, run_detectors

        flows, beacons = _medium_beacon_capture()
        findings, _ = run_detectors(DetectionContext(features={"flows": flows}, beacons=beacons))
        assert [f.severity for f in findings if f.detector == "beacon"] == ["medium"]
        # The same series on another port has no finding of its own.
        unreported = [beacons[0] | {"dport": "8443"}]

        for given in (None, [], findings):
            (event,) = AttackNarrator().create_timeline(beacon_results=unreported, findings=given)
            assert event.severity == "high"

        # A row a mixed DataFrame filled with NaN cannot be a finding key; it still reaches the timeline.
        (event,) = AttackNarrator().create_timeline(
            beacon_results=[beacons[0] | {"aggregation": float("nan")}], findings=findings
        )
        assert event.severity == "high"

    def test_saved_timeline_matches_saved_finding_through_finalization(self, tmp_path, monkeypatch):
        from app.contracts.analysis import FinalizationInput, Ja3Evidence
        from app.database.models import Case
        from app.database.repository import CaseRepository
        from app.services.analysis import finalize_analysis
        from app.utils.config_manager import ConfigManager
        from app.web.state import build_workbench_state

        flows, beacons = _medium_beacon_capture()
        repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
        case_id = repo.create_case(Case(title="medium beacon"))
        source = FinalizationInput(
            case_id=case_id,
            pcap_path="capture.pcap",
            pcap_hash="b" * 64,
            packet_count=sum(flow["count"] for flow in flows),
            features={"flows": flows, "artifacts": {"ips": [CLIENT, C2_IP], "domains": []}},
            osint={},
            yara_results=None,
            dns_analysis=None,
            tls_analysis=None,
            beacon_records=beacons,
            zeek_tables={},
            zeek_log_paths={},
            ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
            carved_items=[],
            stages_run=["pyshark_pass", "beacon"],
            warnings=[],
            duration_seconds=1.0,
            report="",
            provenance=None,
            rdns_map={},
        )

        saved = repo.get_analysis(finalize_analysis(source, repo=repo).id)

        (finding,) = [f for f in saved.findings if f.detector == "beacon"]
        (event,) = [e for e in saved.attack_timeline if e["event_type"] == "c2_beacon"]
        assert event["severity"] == finding.severity == "medium"

        # The web Attack timeline reads the saved timeline; it must agree with Findings.
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
        manager = ConfigManager(tmp_path / "settings.json")
        monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
        dashboard = build_workbench_state(repo)["dashboard"]
        assert [row["severity_label"] for row in dashboard["attack_timeline"]] == ["medium"]
        assert dashboard["finding_counts"].get("high", 0) == 0


# analyze_dns scores these: a DGA detection under the detector's high cut (0.64) and one above it (0.80).
MEDIUM_DGA_DOMAIN = "xkqjzvbn.net"
HIGH_DGA_DOMAIN = "kjhgfdsazx.info"
MEDIUM_TUNNEL_BASE = "sync-cdn.net"


def _dns_stage(queries: list[tuple[str, str]]) -> dict:
    """``analyze_dns`` output for dns.log rows of ``(query, qtype)``, one second apart."""
    log = pd.DataFrame(
        [
            {
                "ts": T0 + 20 + i,
                "id.orig_h": CLIENT,
                "id.resp_h": "192.168.1.1",
                "rcode_name": "NOERROR",
                "answers": "-",
                "TTLs": "-",
                "query": query,
                "qtype_name": qtype,
            }
            for i, (query, qtype) in enumerate(queries)
        ]
    )
    return analyze_dns({"dns.log": log})


def _medium_tunnel_queries() -> list[tuple[str, str]]:
    """150 long encoded names under one base over A records: tunneling scored 0.7, not 0.9 as over TXT."""
    return [
        (f"{i:04d}aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVkIGRhdGE{i:04d}.{MEDIUM_TUNNEL_BASE}", "A") for i in range(150)
    ]


def _tls_stage(tmp_path) -> dict:
    """``analyze_certificates`` output for one self-signed certificate served by the beacon destination."""
    pcap = tmp_path / "tls.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    line = _tshark_cert_line(_self_signed_der("c2-panel.net"), C2_IP, CLIENT, T0 + 0.5)
    with (
        patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
        patch.object(tls_mod.subprocess, "Popen", return_value=FakePopen([line])),
    ):
        return analyze_certificates(pcap_path=pcap)


def _tls_saved_without_severity(stage: dict) -> dict:
    """The stage's alerts as a saved list-shaped ``alerts`` whose alerts carry no severity.

    ``certificate_alerts_from_analysis`` still reads this shape for analyses saved before
    ``certificate_alerts``; the detector defaults a self-signed alert to high there.
    """
    return {"alerts": [{k: v for k, v in alert.items() if k != "severity"} for alert in stage["certificate_alerts"]]}


def _real_yara_scan(tmp_path) -> dict:
    """``scan_carved_files`` output for one carved file two rules match, one tagged malware."""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "dropper.yar").write_text(
        'rule Suspicious_Dropper : malware { strings: $a = "EVIL_MARKER_PAYLOAD" condition: $a }\n'
        'rule Packed_Loader { strings: $b = "UPX!" condition: $b }\n'
    )
    hit = tmp_path / "stream7_0123456789.bin"
    hit.write_bytes(b"MZ\x90\x00 UPX! EVIL_MARKER_PAYLOAD \x00")
    item = {
        "time": f"{T0 + 300:.6f}",
        "tcp_stream": "7",
        "content_type": "application/octet-stream",
        "content_length": str(hit.stat().st_size),
        "sha256": "unused-by-scanner",
        "path": str(hit),
    }
    return scan_carved_files([item], rules_dirs=[str(rules_dir)])


def _detector_findings(**stages):
    from app.detectors.registry import DetectionContext, run_detectors

    findings, _ = run_detectors(DetectionContext(features={"flows": []}, **stages))
    return findings


class TestEveryTimelineEventFollowsItsFindings:
    """Every timeline event with a matching detector finding shows that finding's severity.

    Each case is one the narrator used to grade on its own rule (review of ede2555,
    finding 3). A summary event takes the most severe of the findings it stands for.
    """

    @pytest.mark.skipif(not yara_mod.YARA_AVAILABLE, reason="yara-python not installed")
    def test_yara_event_takes_its_rule_findings_severity(self, tmp_path):
        yara_results = _real_yara_scan(tmp_path)
        (result,) = yara_results["results"]
        assert result["severity"] == "critical"  # the YARA stage grades the malware tag
        findings = _detector_findings(yara=yara_results)
        yara_findings = [f for f in findings if f.detector == "yara"]
        assert sorted(f.title for f in yara_findings) == ["YARA match: Packed_Loader", "YARA match: Suspicious_Dropper"]
        assert {f.severity for f in yara_findings} == {"high"}

        (event,) = AttackNarrator().create_timeline(yara_results=yara_results, findings=findings)

        assert event.event_type == "yara_match"
        assert event.severity == "high"
        # Without the findings the event keeps the stage's own grade.
        (event,) = AttackNarrator().create_timeline(yara_results=yara_results)
        assert event.severity == "critical"

    def test_dga_event_takes_its_domain_findings_severity(self):
        dns = _dns_stage([(MEDIUM_DGA_DOMAIN, "A"), ("www.google.com", "A")])
        assert [(d["domain"], d["is_dga"], d["score"]) for d in dns["dga_detections"]] == [
            (MEDIUM_DGA_DOMAIN, True, 0.64)
        ]
        findings = _detector_findings(dns=dns)
        assert [(f.detector, f.severity) for f in findings] == [("dns_dga", "medium")]

        (event,) = AttackNarrator().create_timeline(dns_analysis=dns, findings=findings)

        assert (event.event_type, event.severity) == ("dga_detection", "medium")

        # The one DGA event lists every detection; it takes the most severe of their findings.
        dns = _dns_stage([(MEDIUM_DGA_DOMAIN, "A"), (HIGH_DGA_DOMAIN, "A")])
        findings = _detector_findings(dns=dns)
        assert sorted(f.severity for f in findings) == ["high", "medium"]
        (event,) = AttackNarrator().create_timeline(dns_analysis=dns, findings=findings)
        assert set(event.iocs) == {MEDIUM_DGA_DOMAIN, HIGH_DGA_DOMAIN}
        assert event.severity == "high"

    def test_tunneling_event_takes_its_domain_findings_severity(self):
        dns = _dns_stage(_medium_tunnel_queries())
        assert [(t["domain"], t["is_tunneling"], round(t["score"], 2)) for t in dns["tunneling_detections"]] == [
            (MEDIUM_TUNNEL_BASE, True, 0.7)
        ]
        findings = _detector_findings(dns=dns)
        assert [(f.detector, f.severity) for f in findings] == [("dns_tunnel", "medium")]

        (event,) = AttackNarrator().create_timeline(dns_analysis=dns, findings=findings)

        assert (event.event_type, event.severity) == ("dns_tunneling", "medium")

    def test_tls_event_takes_its_certificate_finding_severity(self, tmp_path):
        stage = _tls_stage(tmp_path)
        saved = _tls_saved_without_severity(stage)
        findings = _detector_findings(tls=saved)
        assert [(f.detector, f.severity) for f in findings] == [("tls_cert_alerts", "high")]

        (event,) = AttackNarrator().create_timeline(tls_analysis=saved, findings=findings)

        assert (event.event_type, event.severity) == ("tls_anomaly", "high")
        # Today's stage output grades the alert itself, and both sides read it.
        findings = _detector_findings(tls=stage)
        (event,) = AttackNarrator().create_timeline(tls_analysis=stage, findings=findings)
        assert event.severity == [f.severity for f in findings][0] == "medium"


class _ParentNarrator(AttackNarrator):
    """The narrator as finalization used it before ede2555: no findings reached the timeline."""

    def create_timeline(self, *args, findings=None, **kwargs):
        return super().create_timeline(*args, **kwargs)


# Severity of each event type as the parent's finalization saved it, and as its finding grades it.
PARENT_SEVERITIES = {
    "c2_beacon": "high",
    "yara_match": "critical",
    "dga_detection": "high",
    "dns_tunneling": "high",
    "tls_anomaly": "medium",
}
FINDING_SEVERITIES = {
    "c2_beacon": "medium",
    "yara_match": "high",
    "dga_detection": "medium",
    "dns_tunneling": "medium",
    "tls_anomaly": "high",
}


def _by_type(events) -> dict[str, str]:
    return {event["event_type"]: event["severity"] for event in events}


class TestTimelinesSavedBeforeTheFix:
    """An analysis finalized with the parent's timeline reads back with its findings' severities."""

    @pytest.fixture
    def before_fix_source(self, tmp_path, monkeypatch):
        """The API repository and the ``finalize_analysis`` input of a capture with all five event types."""
        from app.api.deps import get_queue, get_repo, get_settings
        from app.contracts.analysis import FinalizationInput, Ja3Evidence
        from app.database.models import Case

        monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
        monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "cases.db"))
        monkeypatch.setenv("PCAP_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
        monkeypatch.delenv("PCAP_HUNTER_API_REPORTS_DIR", raising=False)
        for getter in (get_settings, get_repo, get_queue):
            getter.cache_clear()
        repo = get_repo()

        flows, beacons = _medium_beacon_capture()
        dns = _dns_stage([(MEDIUM_DGA_DOMAIN, "A"), *_medium_tunnel_queries()])
        carve_item = {
            "time": f"{T0 + 300:.6f}",
            "tcp_stream": "7",
            "content_type": "application/octet-stream",
            "content_length": "4096",
            "sha256": "0123456789" + "a" * 54,
            "path": str(tmp_path / "stream7_0123456789.bin"),
        }
        case_id = repo.create_case(Case(title="saved before the timeline fix"))
        source = FinalizationInput(
            case_id=case_id,
            pcap_path="capture.pcap",
            pcap_hash="b" * 64,
            packet_count=sum(flow["count"] for flow in flows),
            features={"flows": flows, "artifacts": {"ips": [CLIENT, C2_IP], "domains": [MEDIUM_DGA_DOMAIN]}},
            osint={},
            yara_results=_yara_results_from_dataclasses(carve_item),
            dns_analysis=dns,
            tls_analysis=_tls_saved_without_severity(_tls_stage(tmp_path)),
            beacon_records=beacons,
            zeek_tables={},
            zeek_log_paths={},
            ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
            carved_items=[carve_item],
            stages_run=["pyshark_pass", "beacon", "dns", "tls", "yara"],
            warnings=[],
            duration_seconds=1.0,
            report="",
            provenance=None,
            rdns_map={},
        )
        yield repo, source
        for getter in (get_settings, get_repo, get_queue):
            getter.cache_clear()

    @pytest.fixture
    def saved_before_fix(self, before_fix_source, monkeypatch):
        """A case finalized through ``finalize_analysis`` with the parent's timeline, from real stage output."""
        from app.services.analysis import finalize_analysis

        repo, source = before_fix_source
        with monkeypatch.context() as parent:
            parent.setattr("app.services.analysis.AttackNarrator", _ParentNarrator)
            analysis_id = finalize_analysis(source, repo=repo).id
        return repo, source.case_id, analysis_id

    @staticmethod
    def _stored_timeline(repo, analysis_id) -> list[dict]:
        import sqlite3

        from app.contracts.blobs import decode_blob

        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            (blob,) = conn.execute("SELECT attack_timeline_json FROM analyses WHERE id=?", (analysis_id,)).fetchone()
        return decode_blob("attack_timeline", blob)

    def test_every_reader_shows_the_finding_severity(self, saved_before_fix, tmp_path, monkeypatch):
        from fastapi.testclient import TestClient

        from app.analysis.narrator import displayed_attack_timeline
        from app.api.app import create_app
        from app.api.routers.cases import _report_inputs, build_case_report_html
        from app.reports import charts
        from app.utils.config_manager import ConfigManager
        from app.web import app as web_app
        from app.web.state import build_workbench_state

        repo, case_id, analysis_id = saved_before_fix
        assert _by_type(self._stored_timeline(repo, analysis_id)) == PARENT_SEVERITIES

        analysis = repo.get_analysis(analysis_id)
        detectors = {
            "c2_beacon": "beacon",
            "yara_match": "yara",
            "dga_detection": "dns_dga",
            "dns_tunneling": "dns_tunnel",
            "tls_anomaly": "tls_cert_alerts",
        }
        assert {
            kind: {f.severity for f in analysis.findings if f.detector == name} for kind, name in detectors.items()
        } == {kind: {severity} for kind, severity in FINDING_SEVERITIES.items()}
        # The shared reader returns the stored timeline untouched; the paths that show it reconcile it.
        assert analysis.attack_timeline == self._stored_timeline(repo, analysis_id)
        assert _by_type(displayed_attack_timeline(analysis)) == FINDING_SEVERITIES

        # Web Attack timeline
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
        manager = ConfigManager(tmp_path / "settings.json")
        monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
        rows = build_workbench_state(repo)["dashboard"]["attack_timeline"]
        assert {row["event_type"]: row["severity_label"] for row in rows} == FINDING_SEVERITIES

        # Case APIs: the public one and the workbench's case detail
        response = TestClient(create_app()).get(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
        assert response.status_code == 200
        (saved,) = response.json()["analyses"]
        assert _by_type(saved["attack_timeline"]) == FINDING_SEVERITIES
        response = TestClient(web_app.create_app(), base_url="http://localhost").get(f"/api/ui/cases/{case_id}")
        assert response.status_code == 200
        (saved,) = response.json()["analyses"]
        assert _by_type(saved["attack_timeline"]) == FINDING_SEVERITIES

        # PDF/HTML report: the inputs and what the shared chart is drawn from
        assert _by_type(_report_inputs(case_id, analysis)["attack_timeline"]) == FINDING_SEVERITIES
        drawn = []
        plot = charts.plot_attack_timeline
        monkeypatch.setattr(charts, "plot_attack_timeline", lambda events: drawn.append(events) or plot(events))
        assert build_case_report_html(case_id, repo).status_code == 200
        assert [_by_type(events) for events in drawn] == [FINDING_SEVERITIES]

        # Nothing was written back: the stored row keeps what the parent saved.
        assert _by_type(self._stored_timeline(repo, analysis_id)) == PARENT_SEVERITIES

    def test_pdf_cached_before_the_fix_is_rendered_again(self, saved_before_fix, monkeypatch):
        from types import SimpleNamespace

        from fastapi.testclient import TestClient

        from app.api.app import create_app
        from app.reports.pdf_generator import PDFReportGenerator

        repo, case_id, _analysis_id = saved_before_fix
        rendered = []

        def fake_generate(self, report_md="", **kwargs):
            rendered.append(_by_type(kwargs["attack_timeline"]))
            return SimpleNamespace(content=b"%PDF-" + str(len(rendered)).encode())

        monkeypatch.setattr(PDFReportGenerator, "is_available", property(lambda self: True))
        monkeypatch.setattr(PDFReportGenerator, "generate", fake_generate)
        client = TestClient(create_app())
        url, auth = f"/api/v1/cases/{case_id}/report.pdf", {"Authorization": "Bearer MAIN"}

        # The parent rendered the saved timeline as stored and cached that PDF.
        with monkeypatch.context() as parent:
            parent.setattr("app.api.routers.cases.displayed_attack_timeline", lambda analysis: analysis.attack_timeline)
            assert client.get(url, headers=auth).content == b"%PDF-1"
        assert rendered == [PARENT_SEVERITIES]

        assert client.get(url, headers=auth).content == b"%PDF-2"
        assert client.get(url, headers=auth).content == b"%PDF-2"
        assert rendered == [PARENT_SEVERITIES, FINDING_SEVERITIES], "re-rendered once, then cached again"

    def test_restored_legacy_dashboard_charts_the_finding_severity(self, saved_before_fix, monkeypatch):
        import streamlit as st

        from app.ui import attack_timeline as dashboard
        from app.ui.cases_tab import _batch_saved_timeline, _restore_analysis_to_session

        repo, _case_id, analysis_id = saved_before_fix
        # A batch restore combines the displayed events too.
        assert _by_type(_batch_saved_timeline([repo.get_analysis(analysis_id)])) == FINDING_SEVERITIES
        drawn = []
        monkeypatch.setattr(dashboard, "plot_attack_timeline", lambda events: drawn.append(events) or object())
        monkeypatch.setattr(st, "plotly_chart", lambda *args, **kwargs: None)
        st.session_state.clear()
        try:
            _restore_analysis_to_session(repo.get_analysis(analysis_id))
            # The Dashboard tab's call, with the restored beacon rows.
            dashboard.render_dashboard_attack_timeline(st.session_state["beacon_df"].to_dict("records"))
        finally:
            st.session_state.clear()

        assert [_by_type(events) for events in drawn] == [FINDING_SEVERITIES]

    @staticmethod
    def _ja3_backfill_eligible(repo, analysis_id, tmp_path) -> None:
        """Make the saved row one the JA3 backfill accepts: no JA3 coverage marker, and its ssl.log retained."""
        import json
        import sqlite3

        from app.contracts.blobs import decode_blob, encode_blob

        ssl_log = tmp_path / "zeek" / "ssl.log"
        ssl_log.parent.mkdir()
        ssl_log.write_text(
            json.dumps(
                {
                    "uid": "Cbackfill1",
                    "id.orig_h": CLIENT,
                    "id.resp_h": C2_IP,
                    "id.orig_p": 49153,
                    "id.resp_p": 443,
                    "ja3": "51c64c77e60f3980eea90869b68c58a8",
                    "ja3s": "efgh5678efgh5678efgh5678efgh5678",
                    "server_name": "c2.example",
                    "version": "TLSv12",
                    "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                }
            )
            + "\n"
        )
        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            (blob,) = conn.execute("SELECT session_artifacts_json FROM analyses WHERE id=?", (analysis_id,)).fetchone()
            artifacts = decode_blob("session_artifacts", blob)
            for key in ("ja3_coverage", "ja3_records", "ja3_analysis"):
                artifacts.pop(key)
            artifacts["zeek_log_paths"] = {"ssl.log": str(ssl_log)}
            conn.execute(
                "UPDATE analyses SET session_artifacts_json=? WHERE id=?",
                (encode_blob("session_artifacts", artifacts, gzip_bytes=True), analysis_id),
            )

    @staticmethod
    def _stored_blob(repo, analysis_id) -> bytes:
        import sqlite3

        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            return conn.execute("SELECT attack_timeline_json FROM analyses WHERE id=?", (analysis_id,)).fetchone()[0]

    def test_ja3_backfill_keeps_the_stored_timeline_bytes(self, saved_before_fix, tmp_path):
        """Display paths show the findings' severities; the JA3 backfill writes only its own metadata."""
        from app.analysis.narrator import displayed_attack_timeline
        from app.ui.cases_tab import backfill_saved_ja3

        repo, _case_id, analysis_id = saved_before_fix
        self._ja3_backfill_eligible(repo, analysis_id, tmp_path)
        before = self._stored_blob(repo, analysis_id)
        assert _by_type(displayed_attack_timeline(repo.get_analysis(analysis_id))) == FINDING_SEVERITIES

        assert backfill_saved_ja3(repo, analysis_id) is True

        assert self._stored_blob(repo, analysis_id) == before
        assert _by_type(self._stored_timeline(repo, analysis_id)) == PARENT_SEVERITIES
        saved = repo.get_analysis(analysis_id)
        assert saved.session_artifacts["ja3_coverage"] == "complete"
        assert saved.session_artifacts["ja3_records"][0]["ja3"] == "51c64c77e60f3980eea90869b68c58a8"
        assert _by_type(displayed_attack_timeline(saved)) == FINDING_SEVERITIES

    def test_finalization_during_a_ja3_backfill_keeps_its_timeline(self, before_fix_source, saved_before_fix, tmp_path):
        """The reviewer's race: the same analysis is finalized again, by another repository connection,
        while the backfill derives JA3. The committed timeline stays; the backfill does not restore its load."""
        import dataclasses

        import app.pipeline.ja3 as ja3
        from app.database.repository import CaseRepository
        from app.services.analysis import finalize_analysis
        from app.ui.cases_tab import backfill_saved_ja3

        repo, source = before_fix_source
        _repo, _case_id, analysis_id = saved_before_fix
        self._ja3_backfill_eligible(repo, analysis_id, tmp_path)
        derive = ja3.derive_ja3_evidence
        committed = []

        def derive_while_finalizing(paths):
            evidence = derive(paths)
            other = CaseRepository(db_path=repo._db_path)
            committed.append(finalize_analysis(dataclasses.replace(source, analysis_id=analysis_id), repo=other).id)
            assert _by_type(self._stored_timeline(other, analysis_id)) == FINDING_SEVERITIES
            return evidence

        with patch.object(ja3, "derive_ja3_evidence", derive_while_finalizing):
            backfilled = backfill_saved_ja3(repo, analysis_id)

        assert committed == [analysis_id]
        assert _by_type(self._stored_timeline(repo, analysis_id)) == FINDING_SEVERITIES
        # The finalization recorded its own JA3 coverage, so the backfill had nothing left to save.
        assert backfilled is False
        assert repo.get_analysis(analysis_id).session_artifacts["ja3_coverage"] == "not_run"

    def test_an_edit_saved_during_a_ja3_backfill_is_kept(self, saved_before_fix, tmp_path):
        """A timeline saved by another connection while JA3 is derived stays; the backfill adds only JA3."""
        import app.pipeline.ja3 as ja3
        from app.database.repository import CaseRepository
        from app.ui.cases_tab import backfill_saved_ja3

        repo, _case_id, analysis_id = saved_before_fix
        self._ja3_backfill_eligible(repo, analysis_id, tmp_path)
        derive = ja3.derive_ja3_evidence

        def derive_while_editing(paths):
            evidence = derive(paths)
            other = CaseRepository(db_path=repo._db_path)
            edited = other.get_analysis(analysis_id)
            next(e for e in edited.attack_timeline if e["event_type"] == "c2_beacon")["severity"] = "low"
            other.save_analysis(edited)
            return evidence

        with patch.object(ja3, "derive_ja3_evidence", derive_while_editing):
            assert backfill_saved_ja3(repo, analysis_id) is True

        assert _by_type(self._stored_timeline(repo, analysis_id)) == PARENT_SEVERITIES | {"c2_beacon": "low"}
        assert repo.get_analysis(analysis_id).session_artifacts["ja3_coverage"] == "complete"

    def test_successive_explicit_saves_store_each_timeline(self, saved_before_fix):
        """Saving one loaded analysis again and again stores what each save holds."""
        repo, _case_id, analysis_id = saved_before_fix
        analysis = repo.get_analysis(analysis_id)
        beacon = next(e for e in analysis.attack_timeline if e["event_type"] == "c2_beacon")
        for severity in ("low", "medium", "high"):
            beacon["severity"] = severity
            repo.save_analysis(analysis)
            assert _by_type(self._stored_timeline(repo, analysis_id))["c2_beacon"] == severity

    def test_a_timeline_the_caller_changed_is_saved(self, saved_before_fix):
        """What a caller saves is written as it is: an in-place edit, or an empty replacement."""
        repo, _case_id, analysis_id = saved_before_fix
        analysis = repo.get_analysis(analysis_id)
        analysis.attack_timeline[0]["severity"] = "low"
        repo.save_analysis(analysis)
        assert self._stored_timeline(repo, analysis_id)[0]["severity"] == "low"

        analysis = repo.get_analysis(analysis_id)
        analysis.attack_timeline = []
        repo.save_analysis(analysis)
        assert self._stored_timeline(repo, analysis_id) == []

    @pytest.mark.parametrize(
        "saved_time",
        [
            pytest.param("0001-01-01T00:00:00+01:00", id="first-calendar-day"),
            pytest.param("9999-12-31T23:59:59-01:00", id="last-calendar-day"),
        ],
    )
    def test_a_saved_time_outside_the_calendar_in_utc_keeps_its_grade(
        self, saved_before_fix, saved_time, tmp_path, monkeypatch
    ):
        """A valid saved time whose UTC instant falls before year 1 or after 9999 matches nothing.

        That event keeps its stored grade; the analysis still loads, and every other event is reconciled.
        """
        import sqlite3

        from fastapi.testclient import TestClient

        from app.api.app import create_app
        from app.contracts.blobs import encode_blob
        from app.utils.config_manager import ConfigManager
        from app.web.state import build_workbench_state

        repo, case_id, analysis_id = saved_before_fix
        stored = [
            event | {"timestamp": saved_time} if event["event_type"] == "c2_beacon" else event
            for event in self._stored_timeline(repo, analysis_id)
        ]
        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            conn.execute(
                "UPDATE analyses SET attack_timeline_json=? WHERE id=?",
                (encode_blob("attack_timeline", stored, gzip_bytes=True), analysis_id),
            )
        expected = FINDING_SEVERITIES | {"c2_beacon": PARENT_SEVERITIES["c2_beacon"]}

        assert repo.get_analysis(analysis_id).attack_timeline == stored
        response = TestClient(create_app()).get(f"/api/v1/cases/{case_id}", headers={"Authorization": "Bearer MAIN"})
        assert response.status_code == 200
        (saved,) = response.json()["analyses"]
        assert _by_type(saved["attack_timeline"]) == expected
        # The web chart places events by their UTC instant, so it leaves this one out.
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
        manager = ConfigManager(tmp_path / "settings.json")
        monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)
        rows = build_workbench_state(repo)["dashboard"]["attack_timeline"]
        assert {row["event_type"]: row["severity_label"] for row in rows} == {
            kind: severity for kind, severity in expected.items() if kind != "c2_beacon"
        }


def _beacon_source(case_id: str, flows: list[dict], beacons: list[dict]):
    """``finalize_analysis`` input for a capture whose only detections are its ``rank_beaconing`` rows."""
    from app.contracts.analysis import FinalizationInput, Ja3Evidence

    return FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="b" * 64,
        packet_count=sum(flow["count"] for flow in flows),
        features={"flows": flows, "artifacts": {"ips": [CLIENT, C2_IP], "domains": []}},
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=beacons,
        zeek_tables={},
        zeek_log_paths={},
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["pyshark_pass", "beacon"],
        warnings=[],
        duration_seconds=1.0,
        report="",
        provenance=None,
        rdns_map={},
    )


def _check_ins(heartbeats: tuple[int, ...]) -> tuple[list[dict], list[dict]]:
    """Flows, and the ``rank_beaconing`` rows that reach the timeline, of a client checking in with C2_IP:443.

    It checks in every 60 s, every other check-in 4 s late; the connections numbered in
    ``heartbeats`` stay open with a 10 s heartbeat. The connection series scores 0.7498
    (graded medium) and each heartbeat flow 0.7545 (graded high): every score prints as 0.75.
    """
    flows = []
    for i in range(20):
        start = T0 + i * 60.0 + (4.0 if i % 2 else 0.0)
        flow = _flow(CLIENT, C2_IP, 49152 + i, 443, start)
        if i in heartbeats:
            heartbeat = [start + k * 10.0 + (0.6 if k % 2 else 0.0) for k in range(20)]
            flow |= {
                "count": 20,
                "first_ts": heartbeat[0],
                "last_ts": heartbeat[-1],
                "pkt_times": heartbeat,
                "pkt_lens": [121] * 20,
            }
        flows.append(flow)
    return flows, [row for row in rank_beaconing(flows, top_n=20).to_dict("records") if row["score"] >= 0.5]


def _twin_beacon_capture() -> tuple[list[dict], dict, dict]:
    """Flows, and the connection-series and flow rows ``rank_beaconing`` scores either side of the high cut.

    The second connection carries the heartbeat (``_check_ins``). Both rows have the same
    endpoints and port, and both scores print as 0.75, so their timeline events differ only
    in when they were observed (64 s apart). The detector grades the series medium, the flow high.
    """
    flows, rows = _check_ins((1,))
    (series,) = [row for row in rows if row["aggregation"] == "connection"]
    (heartbeat,) = [row for row in rows if row["aggregation"] == "flow"]
    return flows, series, heartbeat


class TestTwinBeaconsAreToldApartByTime:
    """Two beacon events that read alike are matched to their findings by when they were observed."""

    @pytest.fixture
    def twins(self):
        from app.analysis.narrator import parse_observed_time
        from app.detectors.registry import DetectionContext, run_detectors

        flows, series, heartbeat = _twin_beacon_capture()
        assert (series["src"], series["dst"], series["dport"]) == (heartbeat["src"], heartbeat["dst"], "443")
        assert f"{series['score']:.2f}" == f"{heartbeat['score']:.2f}" == "0.75"
        assert series["score"] < 0.75 <= heartbeat["score"]
        assert heartbeat["first_ts"] - series["first_ts"] == 64.0
        findings, _ = run_detectors(DetectionContext(features={"flows": flows}, beacons=[series, heartbeat]))
        assert sorted(f.severity for f in findings if f.detector == "beacon") == ["high", "medium"]
        # The series is medium at its first check-in; the heartbeat flow is high 64 s later.
        expected = {
            parse_observed_time(series["first_ts"]): "medium",
            parse_observed_time(heartbeat["first_ts"]): "high",
        }
        return flows, series, heartbeat, findings, expected

    @staticmethod
    def _grades(timeline) -> dict:
        from app.analysis.narrator import parse_observed_time

        beacons = [event for event in timeline if event["event_type"] == "c2_beacon"]
        assert len({event["description"] for event in beacons}) == 1, "the two events read alike"
        return {parse_observed_time(event["timestamp"]): event["severity"] for event in beacons}

    def test_saved_before_the_fix_each_reads_back_with_its_own_finding(self, twins, tmp_path):
        import sqlite3

        from app.analysis.narrator import displayed_attack_timeline
        from app.contracts.blobs import decode_blob
        from app.database.models import Case
        from app.database.repository import CaseRepository
        from app.services.analysis import finalize_analysis

        flows, series, heartbeat, _findings, expected = twins
        repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
        case_id = repo.create_case(Case(title="twin beacons"))
        with patch("app.services.analysis.AttackNarrator", _ParentNarrator):
            analysis_id = finalize_analysis(_beacon_source(case_id, flows, [series, heartbeat]), repo=repo).id
        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            (blob,) = conn.execute("SELECT attack_timeline_json FROM analyses WHERE id=?", (analysis_id,)).fetchone()
        assert set(self._grades(decode_blob("attack_timeline", blob)).values()) == {"high"}, "the parent's grades"

        assert self._grades(displayed_attack_timeline(repo.get_analysis(analysis_id))) == expected

    def test_a_stage_row_missing_from_storage_does_not_regrade_its_twin(self, twins):
        from app.analysis.narrator import reconcile_timeline_severities

        _flows, series, heartbeat, findings, expected = twins
        saved_findings = [f.to_dict() for f in findings]
        current = [
            e.to_dict() for e in AttackNarrator().create_timeline(beacon_results=[series, heartbeat], findings=findings)
        ]
        parent = [e.to_dict() for e in _ParentNarrator().create_timeline(beacon_results=[series, heartbeat])]
        assert self._grades(current) == expected
        series_time, heartbeat_time = expected

        def reconcile(timeline, rows):
            return self._grades(reconcile_timeline_severities(timeline, saved_findings, beacon_records=rows))

        # With one row left, only the event observed at that row's time can match it.
        assert reconcile(current, [series]) == expected
        assert reconcile(current, [heartbeat]) == expected
        assert reconcile(parent, [series]) == {series_time: "medium", heartbeat_time: "high"}
        assert reconcile(parent, [heartbeat]) == {series_time: "high", heartbeat_time: "high"}

    def test_times_match_as_instants(self, twins):
        from datetime import timezone

        from app.analysis.narrator import parse_observed_time, reconcile_timeline_severities

        _flows, series, heartbeat, findings, expected = twins
        parent = [e.to_dict() for e in _ParentNarrator().create_timeline(beacon_results=[series, heartbeat])]
        taipei = timezone(timedelta(hours=8))
        # The same instants written another way still match.
        rewritten = [
            e | {"timestamp": parse_observed_time(e["timestamp"]).astimezone(taipei).isoformat()} for e in parent
        ]
        reconciled = reconcile_timeline_severities(rewritten, findings, beacon_records=[series, heartbeat])
        assert self._grades(reconciled) == expected
        # An event saved without an observed time is not one of these observed events: it keeps its grade.
        untimed = [parent[0] | {"timestamp": "", "time_observed": False}]
        assert reconcile_timeline_severities(untimed, findings, beacon_records=[series, heartbeat]) == untimed


class TestSameInstantBeaconsAreMatchedOneToOne:
    """Saved events that read alike at one instant are regraded only when their rows account for every one."""

    @pytest.fixture
    def triplet(self):
        """The reviewer's shape: a high flow and the medium series at the first check-in, a high flow 64 s later."""
        from app.detectors.registry import DetectionContext, run_detectors

        flows, rows = _check_ins((0, 1))
        (series,) = [row for row in rows if row["aggregation"] == "connection"]
        first, second = sorted((row for row in rows if row["aggregation"] == "flow"), key=lambda row: row["first_ts"])
        assert series["first_ts"] == first["first_ts"] == T0
        assert second["first_ts"] - first["first_ts"] == 64.0
        assert {f"{row['score']:.2f}" for row in rows} == {"0.75"}
        findings, _ = run_detectors(DetectionContext(features={"flows": flows}, beacons=rows))
        assert sorted(f.severity for f in findings if f.detector == "beacon") == ["high", "medium"]
        return flows, series, first, second, findings

    @staticmethod
    def _grades(timeline, severity="severity") -> list[tuple[float, str]]:
        """(seconds after T0, grade) of each beacon event, in time and then grade order."""
        from app.analysis.narrator import parse_observed_time

        beacons = [event for event in timeline if event["event_type"] == "c2_beacon"]
        assert len({event["description"] for event in beacons}) == 1, "the events read alike"
        return sorted((parse_observed_time(event["timestamp"]).timestamp() - T0, event[severity]) for event in beacons)

    def test_only_rows_that_explain_every_event_at_an_instant_regrade_them(self, triplet):
        from app.analysis.narrator import parse_observed_time, reconcile_timeline_severities

        _flows, series, first, second, findings = triplet
        rows = [series, first, second]
        current = [e.to_dict() for e in AttackNarrator().create_timeline(beacon_results=rows, findings=findings)]
        parent = [e.to_dict() for e in _ParentNarrator().create_timeline(beacon_results=rows)]
        assert self._grades(current) == [(0.0, "high"), (0.0, "medium"), (64.0, "high")]
        assert self._grades(parent) == [(0.0, "high"), (0.0, "high"), (64.0, "high")]

        def reconcile(timeline, kept):
            return self._grades(
                reconcile_timeline_severities(timeline, [f.to_dict() for f in findings], beacon_records=kept)
            )

        for saved in (current, parent):
            # A complete group whose rows disagree: they cannot say which saved event is which.
            assert reconcile(saved, rows) == self._grades(saved)
            # A group missing one of its rows (the first flow, or the series): kept as saved.
            assert reconcile(saved, [series, second]) == self._grades(saved)
            assert reconcile(saved, [first, second]) == self._grades(saved)
        # The 64 s event is alone at its instant, so its own row still regrades it.
        later = [
            event | {"severity": "low"} if parse_observed_time(event["timestamp"]).timestamp() - T0 == 64.0 else event
            for event in parent
        ]
        assert self._grades(later) == [(0.0, "high"), (0.0, "high"), (64.0, "low")]
        assert reconcile(later, [series, second]) == [(0.0, "high"), (0.0, "high"), (64.0, "high")]

    def test_a_stage_row_missing_from_storage_leaves_its_instant_as_saved_on_the_web(
        self, triplet, tmp_path, monkeypatch
    ):
        """End to end: finalized with today's narrator, then the first flow's row is gone from both stored copies."""
        import sqlite3

        from app.contracts.blobs import decode_blob, encode_blob
        from app.database.models import Case
        from app.database.repository import CaseRepository
        from app.services.analysis import finalize_analysis
        from app.utils.config_manager import ConfigManager
        from app.web.state import build_workbench_state

        flows, series, first, second, _findings = triplet
        repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
        case_id = repo.create_case(Case(title="same-instant beacons"))
        analysis_id = finalize_analysis(_beacon_source(case_id, flows, [series, first, second]), repo=repo).id
        saved = [(0.0, "high"), (0.0, "medium"), (64.0, "high")]
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
        monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
        manager = ConfigManager(tmp_path / "settings.json")
        monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)

        def web_grades():
            rows = build_workbench_state(repo, analysis_id=analysis_id)["dashboard"]["attack_timeline"]
            return self._grades(rows, severity="severity_label")

        assert web_grades() == saved
        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            columns = conn.execute(
                "SELECT features_json,session_artifacts_json FROM analyses WHERE id=?", (analysis_id,)
            ).fetchone()
            updates = []
            for kind, blob in zip(("features", "session_artifacts"), columns, strict=True):
                stored = decode_blob(kind, blob)
                kept = [
                    row for row in stored["beacon_records"] if row["first_ts"] != T0 or row["aggregation"] != "flow"
                ]
                assert len(kept) == 2
                updates.append(encode_blob(kind, stored | {"beacon_records": kept}, gzip_bytes=True))
            conn.execute(
                "UPDATE analyses SET features_json=?,session_artifacts_json=? WHERE id=?", (*updates, analysis_id)
            )

        assert web_grades() == saved


def test_saved_events_without_one_clear_finding_keep_their_severity():
    from app.analysis.narrator import reconcile_timeline_severities
    from app.detectors.registry import DetectionContext, run_detectors

    flows, beacons = _medium_beacon_capture()
    reported = beacons[0]
    # The same series under another aggregation: an identical event, but only one has a finding.
    twin = reported | {"aggregation": "host_pair"}
    findings, _ = run_detectors(DetectionContext(features={"flows": flows}, beacons=[reported]))
    assert [f.severity for f in findings if f.detector == "beacon"] == ["medium"]
    saved = [e.to_dict() for e in _ParentNarrator().create_timeline(beacon_results=[reported, twin])]
    assert [e["severity"] for e in saved] == ["high", "high"]

    def reconcile(timeline, rows):
        return reconcile_timeline_severities(timeline, [f.to_dict() for f in findings], beacon_records=rows)

    assert [e["severity"] for e in reconcile(saved, [reported, twin])] == ["high", "high"], "ambiguous"
    assert [e["severity"] for e in reconcile(saved[:1], [reported])] == ["medium"]
    # An event saved in an older wording matches no rebuilt event.
    older = [saved[0] | {"description": f"Beacon to {C2_IP}"}]
    assert reconcile(older, [reported]) == older
    # Nothing to match against: the saved timeline is returned as is.
    assert reconcile(saved, []) == saved
    assert reconcile_timeline_severities(saved, [], beacon_records=[reported]) is saved


def test_live_legacy_dashboard_keeps_the_score_severity_without_findings(monkeypatch):
    import streamlit as st

    from app.ui import attack_timeline as dashboard

    _flows, beacons = _medium_beacon_capture()
    drawn = []
    monkeypatch.setattr(dashboard, "plot_attack_timeline", lambda events: drawn.append(events) or object())
    monkeypatch.setattr(st, "plotly_chart", lambda *args, **kwargs: None)
    st.session_state.clear()
    try:
        st.session_state["attack_timeline"] = None  # the live build failed, or none was made
        dashboard.render_dashboard_attack_timeline(beacons)
    finally:
        st.session_state.clear()

    assert [_by_type(events) for events in drawn] == [{"c2_beacon": "high"}]


def test_legacy_dashboard_draws_the_session_timeline():
    """The Dashboard tab no longer rebuilds its chart from beacon rows that have no findings."""
    import ast
    from pathlib import Path

    tree = ast.parse(Path("app/main.py").read_text())
    calls = [
        node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
    ]
    assert calls.count("render_dashboard_attack_timeline") == 1
    assert "plot_attack_timeline" not in calls
    assert calls.count("create_timeline") == 1  # the live run's own timeline


class _FailingNarrator(AttackNarrator):
    """The timeline stage failing during finalization."""

    def create_timeline(self, *args, **kwargs):
        raise RuntimeError("timeline stage failed")


class _EmptyNarrator(AttackNarrator):
    """A timeline stage that found no events."""

    def create_timeline(self, *args, **kwargs):
        return []


class TestRestoredLegacyDashboardKeepsTheSavedTimeline:
    """A restored analysis's empty or missing timeline is not redrawn from beacon rows without findings."""

    @staticmethod
    def _finalized(tmp_path, narrator, *, title="medium beacon"):
        """The real 0.64 beacon finalized with ``narrator`` building its timeline."""
        from app.database.models import Case
        from app.database.repository import CaseRepository
        from app.services.analysis import finalize_analysis

        flows, beacons = _medium_beacon_capture()
        repo = CaseRepository(db_path=str(tmp_path / f"{title}.db"))
        case_id = repo.create_case(Case(title=title))
        with patch("app.services.analysis.AttackNarrator", narrator):
            analysis_id = finalize_analysis(_beacon_source(case_id, flows, beacons), repo=repo).id
        return repo, analysis_id

    @staticmethod
    def _dashboard_after_restore(monkeypatch, analyses):
        """What the Dashboard tab draws after restoring ``analyses``, its captions, and the session timeline."""
        import streamlit as st

        from app.ui import attack_timeline as dashboard
        from app.ui.cases_tab import restore_analyses_to_session

        drawn, captions = [], []
        monkeypatch.setattr(dashboard, "plot_attack_timeline", lambda events: drawn.append(events) or object())
        monkeypatch.setattr(st, "plotly_chart", lambda *args, **kwargs: None)
        monkeypatch.setattr(st, "caption", lambda text, *args, **kwargs: captions.append(text))
        st.session_state.clear()
        try:
            restore_analyses_to_session(analyses)
            dashboard.render_dashboard_attack_timeline(st.session_state["beacon_df"].to_dict("records"))
            timeline = st.session_state["attack_timeline"]
        finally:
            st.session_state.clear()
        return drawn, captions, timeline

    def test_unavailable_timeline_stays_unavailable(self, tmp_path, monkeypatch):
        from app.services.analysis import WARNING_TIMELINE_UNAVAILABLE

        repo, analysis_id = self._finalized(tmp_path, _FailingNarrator)
        saved = repo.get_analysis(analysis_id)
        assert saved.attack_timeline is None
        assert WARNING_TIMELINE_UNAVAILABLE in saved.session_artifacts["pipeline_warnings"]
        assert [f.severity for f in saved.findings if f.detector == "beacon"] == ["medium"]

        drawn, captions, timeline = self._dashboard_after_restore(monkeypatch, [saved])

        assert drawn == [], "no score-graded beacon is drawn in its place"
        assert timeline is None
        assert any("Attack timeline unavailable" in text for text in captions)

    def test_timeline_missing_from_the_saved_row_stays_unavailable(self, tmp_path, monkeypatch):
        import sqlite3

        repo, analysis_id = self._finalized(tmp_path, AttackNarrator)
        # A row saved before analyses kept their timeline.
        with closing(sqlite3.connect(repo._db_path)) as conn, conn:
            conn.execute("UPDATE analyses SET attack_timeline_json=NULL WHERE id=?", (analysis_id,))

        drawn, captions, timeline = self._dashboard_after_restore(monkeypatch, [repo.get_analysis(analysis_id)])

        assert drawn == []
        assert timeline is None
        assert any("Attack timeline unavailable" in text for text in captions)

    def test_saved_empty_timeline_stays_empty(self, tmp_path, monkeypatch):
        repo, analysis_id = self._finalized(tmp_path, _EmptyNarrator)
        saved = repo.get_analysis(analysis_id)
        assert saved.attack_timeline == []

        drawn, captions, timeline = self._dashboard_after_restore(monkeypatch, [saved])

        assert drawn == []
        assert timeline == []
        assert not any("Attack timeline" in text for text in captions)

    def test_batch_of_unavailable_timelines_stays_unavailable(self, tmp_path, monkeypatch):
        first = self._finalized(tmp_path, _FailingNarrator, title="first")
        second = self._finalized(tmp_path, _FailingNarrator, title="second")
        analyses = [repo.get_analysis(analysis_id) for repo, analysis_id in (first, second)]

        drawn, captions, timeline = self._dashboard_after_restore(monkeypatch, analyses)

        assert drawn == []
        assert timeline is None
        assert any("Attack timeline unavailable" in text for text in captions)


class TestAttackMapping:
    def test_mapping_from_real_stage_outputs(self, stage_outputs):
        mapping = ATTACKMapper().map_analysis(
            features=stage_outputs["features"],
            dns_analysis=stage_outputs["dns_analysis"],
            tls_analysis=stage_outputs["tls_analysis"],
            yara_results=stage_outputs["yara_results"],
            beacon_results=stage_outputs["beacon_records"],
        )
        techniques = {t.technique_id: t for t in mapping.techniques}

        # TLS: reached via certificate_alerts, with the server endpoint in evidence
        tls = techniques["T1573.002"]
        assert any("Self-signed certificate: c2-panel.net" in e and C2_IP in e for e in tls.evidence)

        # Beaconing on port 443 clears the 0.7 mapping threshold
        assert any(C2_IP in e for e in techniques["T1071.001"].evidence)

        # DNS
        assert "T1568.002" in techniques
        assert "T1071.004" in techniques

        # Exfiltration names the upload destination, never the download
        exfil_evidence = " ".join(techniques["T1048"].evidence)
        assert EXFIL_IP in exfil_evidence
        assert BENIGN_IP not in exfil_evidence
        assert f"to {CLIENT}" not in exfil_evidence

        # YARA evidence names the real carved file (results carry file_path, not file_name)
        assert any("stream7_0123456789.bin" in e for e in techniques["T1059"].evidence)

    def test_tls_counters_alone_map_nothing(self):
        mapping = ATTACKMapper().map_analysis(
            tls_analysis={"alerts": {"self_signed_count": 3, "expired_count": 1, "high_risk_count": 0}}
        )
        assert mapping.techniques == []


@pytest.mark.skipif(not yara_mod.YARA_AVAILABLE, reason="yara-python not installed")
class TestRealYaraScanCarriesCarveContext:
    def test_scan_carved_propagates_stream_time_and_endpoints(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "dropper.yar").write_text(
            'rule Suspicious_Dropper : malware { strings: $a = "EVIL_MARKER_PAYLOAD" condition: $a }\n'
        )
        carved_dir = tmp_path / "carved"
        carved_dir.mkdir()
        hit = carved_dir / "stream7_0123456789.bin"
        hit.write_bytes(b"MZ\x90\x00 EVIL_MARKER_PAYLOAD \x00")
        clean = carved_dir / "stream9_ffffffffff.bin"
        clean.write_bytes(b"<html>hello</html>")

        def carve_item(path, stream, **extra):
            return {
                "time": f"{T0 + 300:.6f}",
                "tcp_stream": stream,
                "content_type": "application/octet-stream",
                "content_length": str(path.stat().st_size),
                "sha256": "unused-by-scanner",
                "path": str(path),
                **extra,
            }

        # Today's carve shape (no endpoints), then the shape with endpoints recorded
        today = scan_carved_files([carve_item(hit, "7"), carve_item(clean, "9")], rules_dirs=[str(rules_dir)])
        assert today["matched"] == 1
        entry = next(r for r in today["results"] if r["has_matches"])
        assert entry["tcp_stream"] == "7"
        assert entry["observed_time"] == f"{T0 + 300:.6f}"
        assert "src_ip" not in entry and "dst_ip" not in entry
        # Existing keys are untouched
        assert {"file_path", "file_hash", "file_size", "matches", "scan_time", "error", "severity"} <= set(entry)
        assert entry["severity"] == "critical"

        with_ips = scan_carved_files([carve_item(hit, "7", src_ip=C2_IP, dst_ip=CLIENT)], rules_dirs=[str(rules_dir)])
        entry = with_ips["results"][0]
        assert (entry["src_ip"], entry["dst_ip"]) == (C2_IP, CLIENT)

        features = {"flows": [], "artifacts": {"ips": [C2_IP, CLIENT], "domains": []}}
        results = correlate_indicators(features=features, yara_results=with_ips)
        assert [(r.indicator, [s.name for s in r.signals]) for r in results] == [(C2_IP, ["yara_match"])]

        timeline = AttackNarrator().create_timeline(yara_results=today)
        assert len(timeline) == 1
        assert timeline[0].timestamp == datetime.fromtimestamp(T0 + 300, tz=UTC)
