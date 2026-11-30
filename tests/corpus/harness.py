"""Measure current detector behavior against independently labelled fixtures."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd
import yaml

from app import config as C
from app.analysis.correlation import correlate_indicators
from app.analysis.flow_analysis import detect_flow_asymmetry, http_rows_for_asymmetry
from app.detectors.profiles import load_detection_profile
from app.pipeline.beacon import rank_beaconing
from app.pipeline.dns_analysis import analyze_dns
from app.pipeline.http_analysis import analyze_http
from app.pipeline.ja3 import derive_ja3_evidence, populate_ja3_artifacts
from app.pipeline.runner import ZEEK_ANALYZED_LOGS
from app.pipeline.tls_certs import analyze_certificates, certificate_alerts_from_analysis
from app.pipeline.zeek import extract_ja3_from_zeek_tables, load_zeek_any, merge_zeek_dns
from app.pipeline.zeek_files import extract_file_hashes, preferred_hash
from app.pipeline.zeek_notice import analyze_notices
from app.threat_intel.attack_mapping import ATTACKMapper

CORPUS_ROOT = Path(__file__).resolve().parent
DETECTORS = (
    "beacon",
    "dga",
    "dns_tunnel",
    "fast_flux",
    "tls_cert_alerts",
    "ja3_malware",
    "exfil",
    "zeek_notice",
    "zeek_file_hash",
    "http_ip_host",
    "http_suspicious_ua",
    "http_periodic_post",
    "http_basic_auth",
)
_FIELD_ORDER = {
    "beacon": ("src", "dst", "port"),
    "dga": ("domain",),
    "dns_tunnel": ("domain",),
    "fast_flux": ("domain",),
    "tls_cert_alerts": ("dst_ip", "type"),
    "ja3_malware": ("src", "dst", "ja3"),
    "exfil": ("src", "dst"),
    "zeek_notice": ("note", "src", "dst"),
    "zeek_file_hash": ("hash",),
    "http_ip_host": ("src", "dst", "host"),
    "http_suspicious_ua": ("src", "dst", "user_agent"),
    "http_periodic_post": ("src", "dst", "host", "uri"),
    "http_basic_auth": ("src", "dst", "host"),
}
_LOWER_FIELDS = {"domain", "ja3", "host", "user_agent", "hash", "username"}


@dataclass(frozen=True)
class CaseResult:
    """Expected and observed finding identities for one case."""

    case_id: str
    kind: str
    expected: dict[str, frozenset[tuple[str, ...]]]
    observed: dict[str, frozenset[tuple[str, ...]]]
    correlations: int
    attack_techniques: int
    ja3_corroboration: frozenset[tuple[str, str]] = frozenset()

    def confusion(self, detector: str) -> tuple[int, int, int]:
        """Return TP, FP, FN at the detector's finding-identity level."""
        truth, found = self.expected[detector], self.observed[detector]
        return len(truth & found), len(found - truth), len(truth - found)


def case_dirs(root: Path = CORPUS_ROOT) -> list[Path]:
    """Find labelled cases in deterministic order."""
    return sorted((*root.glob("benign/*/labels.yaml"), *root.glob("malicious/*/labels.yaml")))


def _identity(detector: str, item: Any) -> tuple[str, ...]:
    fields = _FIELD_ORDER[detector]
    if len(fields) == 1 and isinstance(item, str):
        return (item.lower(),)
    if not isinstance(item, dict) or set(item) != set(fields):
        raise ValueError(f"{detector} label must contain exactly {fields}: {item!r}")
    return tuple(str(item[field]).lower() if field in _LOWER_FIELDS else str(item[field]) for field in fields)


def _expected(labels: dict[str, Any]) -> dict[str, frozenset[tuple[str, ...]]]:
    if labels.get("schema") != 1 or set(labels.get("expected", {})) != set(DETECTORS):
        raise ValueError("corpus labels must use schema 1 and name every detector")
    result = {}
    for detector in DETECTORS:
        items = labels["expected"][detector]
        if not isinstance(items, list):
            raise ValueError(f"{detector} expected observations must be a list")
        identities = [_identity(detector, item) for item in items]
        if len(identities) != len(set(identities)):
            raise ValueError(f"duplicate {detector} labels")
        result[detector] = frozenset(identities)
    return result


def _read_features(path: Path) -> dict[str, Any]:
    features = json.loads(path.read_text(encoding="utf-8"))
    if set(features) != {"flows", "artifacts", "parse_stats"}:
        raise ValueError(f"{path}: not a parse_pcap_pyshark result")
    if set(features["artifacts"]) != {"ips", "domains", "urls", "hashes", "ja3", "macs"}:
        raise ValueError(f"{path}: incomplete artifact set")
    for flow in features["flows"]:
        required = {
            "src",
            "dst",
            "sport",
            "dport",
            "proto",
            "count",
            "bytes",
            "first_ts",
            "last_ts",
            "pkt_times",
            "pkt_lens",
            "mac_src",
            "mac_dst",
        }
        if set(flow) != required or len(flow["pkt_times"]) != len(flow["pkt_lens"]):
            raise ValueError(f"{path}: malformed flow feature")
        samples = flow["pkt_times"]
        if (
            not samples
            or flow["count"] < len(samples)
            or (flow["count"] > len(samples) and len(samples) != C.MAX_FLOW_SAMPLES)
            or flow["bytes"] < sum(flow["pkt_lens"])
            or flow["first_ts"] != samples[0]
            or flow["last_ts"] < samples[-1]
            or samples != sorted(samples)
        ):
            raise ValueError(f"{path}: impossible flow totals")
    return features


def evaluate_case(labels_path: Path) -> CaseResult:
    """Run the same detector entry points used by the pipeline and API job path.

    Args:
        labels_path: ``labels.yaml`` for a case.

    Returns:
        CaseResult with normalized finding identities, plus downstream shape counts.
    """
    case_dir = labels_path.parent
    kind = case_dir.parent.name
    if kind not in {"benign", "malicious"}:
        raise ValueError(f"unexpected corpus class: {kind}")
    labels = yaml.safe_load(labels_path.read_text(encoding="utf-8"))
    expected = _expected(labels)
    features = _read_features(case_dir / "flow_features.json")

    log_paths = {path.name: str(path) for path in case_dir.glob("*.log")}
    zeek_tables = {
        name: load_zeek_any(
            path, max_rows=C.ZEEK_ANALYSIS_MAX_ROWS if name in ZEEK_ANALYZED_LOGS else C.ZEEK_DISPLAY_ROWS
        )
        for name, path in log_paths.items()
    }
    for name, table in zeek_tables.items():
        if table.attrs.get("zeek_bad_lines") or table.attrs.get("zeek_truncated"):
            raise ValueError(f"{case_dir / name}: malformed or capped synthetic fixture")

    # Keep the runner's data paths: Zeek DNS is merged into feature artifacts,
    # DNS/TLS consume Zeek DataFrames, beacon/flow analysis consume sampled flows.
    merge_zeek_dns(zeek_tables, features)
    profile = load_detection_profile(path=case_dir.parent.parent / "detection-profile.yaml")
    dns_analysis = analyze_dns(zeek_tables, profile=profile)
    tls_analysis = analyze_certificates(pcap_path=None, zeek_tables=zeek_tables)
    beacon_df = rank_beaconing(features["flows"], top_n=20, profile=profile)
    asymmetry = detect_flow_asymmetry(
        features["flows"], http_rows=http_rows_for_asymmetry(features, zeek_tables), profile=profile
    )
    _, ja3_analysis = extract_ja3_from_zeek_tables(log_paths)
    notice_analysis = analyze_notices(zeek_tables.get("notice.log"))
    file_analysis = extract_file_hashes(zeek_tables.get("files.log"))
    http_analysis = analyze_http(zeek_tables.get("http.log"), profile=profile)

    observed = {
        "beacon": frozenset(
            (str(row.src), str(row.dst), str(row.dport)) for row in beacon_df.itertuples(index=False) if row.score > 0.5
        ),
        "dga": frozenset(
            (str(row["domain"]).lower(),) for row in dns_analysis.get("dga_detections", []) if row["is_dga"]
        ),
        "dns_tunnel": frozenset(
            (str(row["domain"]).lower(),) for row in dns_analysis.get("tunneling_detections", []) if row["is_tunneling"]
        ),
        "fast_flux": frozenset(
            (str(row["domain"]).lower(),) for row in dns_analysis.get("fast_flux_detections", []) if row["is_fast_flux"]
        ),
        "tls_cert_alerts": frozenset(
            (str(row["dst_ip"]), str(row["type"])) for row in certificate_alerts_from_analysis(tls_analysis)
        ),
        "ja3_malware": frozenset(
            (str(row["src"]), str(row["dst"]), str(row["ja3"]).lower()) for row in ja3_analysis.get("malware_ja3", [])
        ),
        "exfil": frozenset((row.src, row.dst) for row in asymmetry if row.is_suspicious),
        "zeek_notice": frozenset(
            (str(row["note"]), str(row["src"]), str(row["dst"])) for row in notice_analysis.get("findings", [])
        ),
        "zeek_file_hash": frozenset(
            (preferred_hash(row).lower(),) for row in file_analysis.get("files", []) if preferred_hash(row)
        ),
        "http_ip_host": frozenset(
            (str(row["src"]), str(row["dst"]), str(row["host"]).lower()) for row in http_analysis["ip_literal_hosts"]
        ),
        "http_suspicious_ua": frozenset(
            (str(row["src"]), str(row["dst"]), str(row["user_agent"]).lower())
            for row in http_analysis["suspicious_user_agents"]
        ),
        "http_periodic_post": frozenset(
            (str(row["src"]), str(row["dst"]), str(row["host"]).lower(), str(row["uri"]))
            for row in http_analysis["periodic_posts"]
        ),
        "http_basic_auth": frozenset(
            (str(row["src"]), str(row["dst"]), str(row["host"]).lower()) for row in http_analysis["basic_auth"]
        ),
    }

    # These are not scored as independent detectors, but passing the real stage
    # outputs through them catches producer/consumer shape drift in this corpus.
    correlations = correlate_indicators(
        features=features,
        beacon_df=beacon_df,
        dns_analysis=dns_analysis,
        tls_analysis=tls_analysis,
        asymmetry_results=asymmetry,
        http_analysis=http_analysis,
        notice_analysis=notice_analysis,
    )
    populate_ja3_artifacts(features, derive_ja3_evidence(log_paths).records)
    attack = ATTACKMapper().map_analysis(
        features=features,
        dns_analysis=dns_analysis,
        tls_analysis=tls_analysis,
        beacon_results=beacon_df.to_dict("records") if isinstance(beacon_df, pd.DataFrame) else [],
    )
    return CaseResult(
        case_id=f"{kind}/{case_dir.name}",
        kind=kind,
        expected=expected,
        observed=observed,
        correlations=len(correlations),
        attack_techniques=len(attack.techniques),
        ja3_corroboration=frozenset(
            (match.technique_id, evidence.removeprefix("Ambiguous Windows socket JA3 corroborated by JA3S as "))
            for match in attack.techniques
            for evidence in match.evidence
            if evidence.startswith("Ambiguous Windows socket JA3 corroborated by JA3S as ")
        ),
    )


def evaluate_corpus(root: Path = CORPUS_ROOT) -> list[CaseResult]:
    """Evaluate every corpus case; reject an empty corpus."""
    labels = case_dirs(root)
    if not labels:
        raise ValueError(f"no corpus cases under {root}")
    return [evaluate_case(path) for path in labels]


def metrics(cases: list[CaseResult]) -> dict[str, dict[str, float | int]]:
    """Aggregate finding-level TP/FP/FN, precision, recall, and benign FP."""
    result: dict[str, dict[str, float | int]] = {}
    for detector in DETECTORS:
        counts = [case.confusion(detector) for case in cases]
        tp = sum(row[0] for row in counts)
        fp = sum(row[1] for row in counts)
        fn = sum(row[2] for row in counts)
        benign_fp = sum(case.confusion(detector)[1] for case in cases if case.kind == "benign")
        result[detector] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(tp / (tp + fp), 6) if tp + fp else 1.0,
            "recall": round(tp / (tp + fn), 6) if tp + fn else 1.0,
            "benign_fp": benign_fp,
        }
    return result


def fixture_digest(root: Path = CORPUS_ROOT) -> str:
    """Hash the corpus profile and all labels, logs, and feature JSON files."""
    digest = hashlib.sha256()
    for path in sorted(
        path
        for path in root.rglob("*")
        if path.name in {"detection-profile.yaml", "labels.yaml", "flow_features.json"} or path.suffix == ".log"
    ):
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def baseline_payload(cases: list[CaseResult], root: Path = CORPUS_ROOT) -> dict[str, Any]:
    """Build the reviewed ratchet snapshot; caller chooses whether to write it."""
    return {
        "schema": 1,
        "fixture_sha256": fixture_digest(root),
        "cases": [case.case_id for case in cases],
        "metrics": metrics(cases),
        "case_counts": {
            case.case_id: {detector: dict(zip(("tp", "fp", "fn"), case.confusion(detector))) for detector in DETECTORS}
            for case in cases
        },
        "observed_true_positives": {
            case.case_id: {
                detector: [list(identity) for identity in sorted(case.expected[detector] & case.observed[detector])]
                for detector in DETECTORS
            }
            for case in cases
        },
    }
