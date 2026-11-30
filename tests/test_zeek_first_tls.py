"""Zeek-first TLS: deep tshark extraction runs only for a named missing field."""

from __future__ import annotations

import hashlib
import shutil
from datetime import datetime, timezone
from unittest.mock import patch

import pandas as pd
import pytest

from app.pipeline.tls_certs import (
    ZEEK_TLS_REQUIRED_FIELDS,
    analyze_certificates,
    deep_certificate_extraction_reason,
    extract_certificates_tshark,
)


def _covered_tables(fingerprint: str = "ab" * 32) -> dict[str, pd.DataFrame]:
    """ssl.log and x509.log that carry every field the TLS stage scores from."""
    ssl = pd.DataFrame(
        [
            {
                "frame.time_epoch": "1700000000.0",
                "frame.number": 12,
                "chain_length": 1,
                "cert_role": "server",
                "fingerprint_sha256": fingerprint,
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "203.0.113.9",
                "id.resp_p": 443,
                "server_name": "evil.example",
                "uid": "Czeek1",
            }
        ]
    )
    x509 = pd.DataFrame(
        [
            {
                "fingerprint": fingerprint,
                "fingerprint_sha1": "ab" * 20,
                "certificate.subject": "CN=evil.example,O=Evil",
                "certificate.issuer": "CN=evil.example,O=Evil",
                "certificate.serial": "01",
                "certificate.not_valid_before": "1600000000",
                "certificate.not_valid_after": "1800000000",
                "certificate.key_type": "rsa",
                "certificate.key_length": 512,
                "certificate.sig_alg": "sha1WithRSAEncryption",
                "san.dns": ["evil.example"],
            }
        ]
    )
    return {"ssl.log": ssl, "x509.log": x509}


def _stock_ssl() -> pd.DataFrame:
    """A Zeek 9 ssl.log row: connection time and SHA-1 chain, no frame time."""
    return pd.DataFrame(
        [
            {
                "ts": "1700000000.0",
                "uid": "Cstock",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "203.0.113.9",
                "id.resp_p": 443,
                "server_name": "bench.example",
                "cert_chain_fps": "0123456789abcdef" * 4,
            }
        ]
    )


def test_required_fields_are_an_explicit_table():
    assert "frame.time_epoch" in ZEEK_TLS_REQUIRED_FIELDS["ssl.log"]
    assert "fingerprint_sha256" in ZEEK_TLS_REQUIRED_FIELDS["ssl.log"]
    assert "fingerprint" in ZEEK_TLS_REQUIRED_FIELDS["x509.log"]
    assert "certificate.key_length" in ZEEK_TLS_REQUIRED_FIELDS["x509.log"]


def test_stock_zeek_logs_name_the_missing_frame_time():
    tables = {"ssl.log": _stock_ssl(), "x509.log": pd.DataFrame([{"fingerprint": "ab" * 32}])}
    assert deep_certificate_extraction_reason(tables) == "missing-field:ssl.log:frame.time_epoch"


def test_missing_x509_log_is_its_own_reason():
    """A complete ssl.log still names the absent x509.log, not an ssl column."""
    tables = _covered_tables()
    del tables["x509.log"]
    assert deep_certificate_extraction_reason(tables) == "missing-log:x509.log"


def test_absent_tables_need_deep_extraction():
    assert deep_certificate_extraction_reason(None) == "zeek-tables-absent"
    assert deep_certificate_extraction_reason({}) == "missing-log:ssl.log"


def test_sha1_fingerprint_is_not_treated_as_sha256():
    tables = _covered_tables(fingerprint="ab" * 20)
    assert deep_certificate_extraction_reason(tables) == "fingerprint-not-sha256"


def test_covered_zeek_logs_skip_tshark_and_keep_the_alert_record():
    tables = _covered_tables()
    assert deep_certificate_extraction_reason(tables) is None

    def _boom(*_args, **_kwargs):
        raise AssertionError("deep tshark extraction ran despite covered Zeek logs")

    with patch("app.pipeline.tls_certs.extract_certificates_tshark", side_effect=_boom):
        result = analyze_certificates(
            pcap_path="capture.pcap",
            zeek_tables=tables,
            reference_time=datetime.fromtimestamp(1700000000, tz=timezone.utc),
        )

    assert result["alerts"]["self_signed_count"] == 1
    assert result["alerts"]["high_risk_count"] == 1
    assert result["certificate_alerts"][0]["type"] == "self_signed"
    assert result["certificate_alerts"][0]["dst_ip"] == "203.0.113.9"
    assert result["certificate_alerts"][0]["dst_port"] == 443
    assert result["certificate_alerts"][0]["server_name"] == "evil.example"
    assert result["certificate_alerts"][0]["fingerprint_sha256"] == "ab" * 32
    alert = result["certificate_alerts"][0]
    assert alert["source"] == "zeek"
    evidence = alert["evidence"][0]
    assert evidence["source"] == "zeek.ssl"
    assert evidence["uid"] == "Czeek1"
    assert evidence["frames"] == [12]
    assert evidence["t0"] == 1700000000.0
    assert result["timed_out"] is False


def test_stock_logs_still_call_tshark():
    tables = {"ssl.log": _stock_ssl(), "x509.log": pd.DataFrame([{"fingerprint": "cd" * 32, "host_cert": True}])}
    with patch("app.pipeline.tls_certs.extract_certificates_tshark", return_value=[]) as extract:
        analyze_certificates(pcap_path="capture.pcap", zeek_tables=tables)
    extract.assert_called_once()


def test_reused_zeek_certificate_alert_uses_its_own_server_observation():
    tables = _covered_tables()
    ssl = tables["ssl.log"]
    second = ssl.iloc[0].to_dict()
    second.update(
        {
            "frame.time_epoch": "1700000060.0",
            "frame.number": 29,
            "id.resp_h": "203.0.113.10",
            "id.resp_p": 8443,
            "server_name": "other.example",
            "uid": "Czeek2",
        }
    )
    tables["ssl.log"] = pd.concat([ssl, pd.DataFrame([second])], ignore_index=True)
    result = analyze_certificates(zeek_tables=tables)

    assert result["unique_fingerprints"] == 1
    alerts = {alert["dst_ip"]: alert for alert in result["certificate_alerts"] if alert["type"] == "self_signed"}
    assert set(alerts) == {"203.0.113.9", "203.0.113.10"}
    alert = alerts["203.0.113.10"]
    assert alert["dst_port"] == 8443
    assert alert["server_name"] == "other.example"
    assert alert["timestamp"] == datetime.fromtimestamp(1700000060, tz=timezone.utc).isoformat()
    assert alert["evidence"][0]["uid"] == "Czeek2"
    assert alert["evidence"][0]["frames"] == [29]
    assert alert["evidence"][0]["t0"] == 1700000060.0


def test_unmatched_leaf_requires_deep_extraction():
    tables = _covered_tables()
    tables["ssl.log"].loc[0, "fingerprint_sha256"] = "cd" * 32
    assert deep_certificate_extraction_reason(tables) == "leaf-certificate-not-found"


def test_capped_x509_log_requires_deep_extraction():
    from app.pipeline.zeek import ATTR_TRUNCATED

    tables = _covered_tables()
    tables["x509.log"].attrs[ATTR_TRUNCATED] = True
    assert deep_certificate_extraction_reason(tables) == "incomplete-log:x509.log"


def test_invalid_certificate_frame_time_requires_deep_extraction():
    tables = _covered_tables()
    tables["ssl.log"].loc[0, "frame.time_epoch"] = "-"
    assert deep_certificate_extraction_reason(tables) == "invalid-field:ssl.log:frame.time_epoch"


def test_nullable_zeek_key_type_requires_deep_extraction():
    tables = _covered_tables()
    tables["x509.log"]["certificate.key_type"] = pd.Series([pd.NA], dtype="string")
    assert deep_certificate_extraction_reason(tables) == "invalid-field:x509.log:certificate-key"


@pytest.mark.parametrize("subject", ["CN=bad\\", "CN=first+CN=second", "CN=first,CN=second"])
def test_ambiguous_zeek_names_require_deep_extraction(subject):
    tables = _covered_tables()
    tables["x509.log"].loc[0, "certificate.subject"] = subject
    reason = "invalid-field:x509.log:certificate.subject"
    assert deep_certificate_extraction_reason(tables) == reason
    with patch("app.pipeline.tls_certs.extract_certificates_tshark", return_value=[]) as extract:
        analyze_certificates(pcap_path="capture.pcap", zeek_tables=tables)
    extract.assert_called_once()


@pytest.mark.skipif(not (shutil.which("zeek") and shutil.which("tshark")), reason="requires real Zeek and TShark")
def test_real_zeek_multivalued_escaped_names_match_der(tmp_path, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from app.pipeline.zeek import load_zeek_any, run_zeek
    from scripts import make_bench_capture

    def name(common_name):
        return x509.Name(
            [
                x509.RelativeDistinguishedName(
                    [
                        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ACME + Partners"),
                    ]
                )
            ]
        )

    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name("ACME, East"))
        .issuer_name(name("ACME, West"))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2034, 1, 1, tzinfo=timezone.utc))
        .sign(key, hashes.SHA256())
    )
    der = certificate.public_bytes(serialization.Encoding.DER)
    monkeypatch.setattr(make_bench_capture, "CERT_DER", der)
    capture = tmp_path / "escaped.pcap"
    make_bench_capture.write_capture(capture, size_bytes=256 * 1024, seed=20261130)
    logs = run_zeek(str(capture), str(tmp_path / "zeek"))
    tables = {log: load_zeek_any(logs[log]) for log in ("ssl.log", "x509.log")}
    ssl = tables["ssl.log"]
    xe = tables["x509.log"]
    assert r"ACME\, East" in xe["certificate.subject"].iat[0]
    assert r"ACME\, West" in xe["certificate.issuer"].iat[0]
    assert r"ACME \+ Partners" in xe["certificate.subject"].iat[0]

    # Stock Zeek omits the frame and SHA-1 fields. Supply only those and the
    # additional columns required by the enriched log contract.
    extracted = extract_certificates_tshark(capture)
    by_server = {cert.dst_ip: cert for cert in extracted}
    assert len(ssl) == len(extracted) == 12
    ssl["frame.number"] = [by_server[server].frame_number for server in ssl["id.resp_h"]]
    ssl["frame.time_epoch"] = [by_server[server].observed_at.timestamp() for server in ssl["id.resp_h"]]
    ssl["fingerprint_sha256"] = hashlib.sha256(der).hexdigest()
    ssl["cert_role"] = "server"
    ssl["chain_length"] = 1
    xe["fingerprint_sha1"] = hashlib.sha1(der).hexdigest()
    if "san.dns" not in xe.columns:
        xe["san.dns"] = "-"
    xe["certificate.key_type"] = "ec"

    expected = analyze_certificates(pcap_path=capture, zeek_tables=tables, extracted=extracted)
    assert expected["alerts"]["self_signed_count"] == 0
    assert deep_certificate_extraction_reason(tables) is None
    with patch("app.pipeline.tls_certs.extract_certificates_tshark", side_effect=AssertionError("unexpected read")):
        actual = analyze_certificates(pcap_path=capture, zeek_tables=tables)
    for field in ("subject_cn", "issuer_cn", "subject_o", "issuer_o"):
        assert actual["certificates"][0][field] == expected["certificates"][0][field]
    assert actual["alerts"] == expected["alerts"]
    assert actual["certificate_alerts"] == expected["certificate_alerts"]


@pytest.mark.parametrize(
    "drop", ["frame.time_epoch", "fingerprint_sha256", "frame.number", "cert_role", "chain_length"]
)
def test_each_missing_ssl_column_is_named(drop: str):
    tables = _covered_tables()
    tables["ssl.log"] = tables["ssl.log"].drop(columns=[drop])
    assert deep_certificate_extraction_reason(tables) == f"missing-field:ssl.log:{drop}"
