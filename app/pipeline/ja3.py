"""JA3/JA3S TLS fingerprint lookup and analysis."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import pandas as pd

if TYPE_CHECKING:
    from app.contracts.analysis import Ja3Evidence

logger = logging.getLogger(__name__)
WARNING_JA3_UNAVAILABLE = "ja3_unavailable"

# Known JA3 fingerprints database
# Format: {ja3_hash: {client, malware, notes, severity}}
# Sources: abuse.ch, Salesforce JA3, MISP threat intel
KNOWN_JA3_FINGERPRINTS = {
    # ==================== MALWARE ====================
    # Windows 10 Schannel/socket ClientHello, not a malware family by itself.
    # Salesforce JA3/JA3S (John Althouse): 72a589da… is this stack connecting to
    # an IP, and a0e9f5d6… is the same stack connecting to a domain. Cobalt
    # Strike Beacon, Metasploit Meterpreter, and ordinary Windows applications
    # (including update-style clients) all use it. JA3 alone must not become an
    # ATT&CK technique. The distinguishing Server Hellos are JA3S
    # b742b407517bac9536a77a7b0fee28e9 (Cobalt Strike) and
    # 70999de61602be74d4b25185843bd18e (Metasploit). Not Emotet
    # (4d7a28d6f2263ed61de88ca66eb011e3) or Trickbot (6734f37431670b3ab4292b8f60f29984).
    # https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/
    "72a589da586844d7f0818ce684948eea": {
        "client": "shared by Cobalt Strike and Metasploit",
        "malware": False,
        "ambiguous": True,
        "severity": "low",
        "notes": (
            "Windows 10 socket ClientHello to an IP address; shared by Cobalt Strike "
            "Beacon, Metasploit Meterpreter, and legitimate Windows apps (Salesforce JA3/JA3S). "
            "Suspicious only together with the matching C2 JA3S."
        ),
    },
    "a0e9f5d64349fb13191bc781f81f42e1": {
        "client": "shared by Cobalt Strike and Metasploit",
        "malware": False,
        "ambiguous": True,
        "severity": "low",
        "notes": (
            "Windows 10 socket ClientHello to a domain name; the Windows-update-style "
            "form of the same stack (Salesforce JA3/JA3S). Suspicious only together "
            "with the matching C2 JA3S."
        ),
    },
    # This hash is the Cobalt Strike JA3S (server), not a client fingerprint.
    "b742b407517bac9536a77a7b0fee28e9": {
        "client": "Cobalt Strike server",
        "malware": False,
        "severity": "low",
        "notes": (
            "Salesforce JA3/JA3S: Cobalt Strike Server Hello answering the Windows 10 "
            "socket. Not a client JA3, so it does not by itself map to a technique."
        ),
    },
    # Banking Trojans
    "6734f37431670b3ab4292b8f60f29984": {
        "client": "Trickbot",
        "malware": True,
        "severity": "critical",
        "notes": "Trickbot banking trojan",
    },
    # Windows Schannel ClientHello shared with legitimate clients. Wden, curl
    # with --ssl-no-revoke, and Invoke-WebRequest all produce it
    # (https://www.lkoskela.fi/blog/2023-09-02-wden-windows-503/). NETRESEC
    # saw the same hash on ordinary Windows applications and on IcedID, and
    # says it cannot uniquely identify the malware
    # (https://www.netresec.com/?page=Blog&month=2021-04&post=Analysing-a-malware-PCAP-with-IcedID-and-Cobalt-Strike-traff).
    # Not Salesforce's Emotet hash (4d7a28d6f2263ed61de88ca66eb011e3). No JA3S
    # in those sources separates the legitimate clients from the malware, so
    # the hash alone must not become a technique.
    "3b5074b1b5d032e5620f69f9f700ff0e": {
        "client": "shared by legitimate Windows clients",
        "malware": False,
        "ambiguous": True,
        "severity": "low",
        "notes": (
            "Windows Schannel ClientHello also produced by Wden, curl, and "
            "Invoke-WebRequest (L. Koskela; NETRESEC). Not a unique malware "
            "fingerprint. Map a technique only when a corroborating JA3S is known."
        ),
    },
    "51c64c77e60f3980eea90869b68c58a8": {
        "client": "Dridex",
        "malware": True,
        "severity": "critical",
        "notes": "Dridex banking trojan",
    },
    "6e2df492db471b09851cb63d4c4ce4e9": {
        "client": "QakBot",
        "malware": True,
        "severity": "critical",
        "notes": "QakBot/Qbot banking trojan",
    },
    "c12f54a3f91dc7bafd92cb59fe009a35": {
        "client": "IcedID",
        "malware": True,
        "severity": "critical",
        "notes": "IcedID/BokBot banking trojan",
    },
    # Remote Access Trojans (RAT)
    # Salesforce JA3/JA3S: standard Tor client, paired with JA3S
    # a95ca7eab4d47d051a5cd4fb7b6005dc. Not AsyncRAT.
    "e7d705a3286e19ea42f587b344ee6865": {
        "client": "Tor",
        "malware": False,
        "severity": "low",
        "notes": "Standard Tor client (Salesforce JA3/JA3S). Not AsyncRAT.",
    },
    "05af1f5ca1b87cc9cc9b25185115607d": {
        "client": "Remcos RAT",
        "malware": True,
        "severity": "critical",
        "notes": "Remcos remote access trojan",
    },
    "1138de370e523e824bbca3fe12f16ad7": {
        "client": "njRAT",
        "malware": True,
        "severity": "critical",
        "notes": "njRAT remote access trojan",
    },
    # Loaders/Stealers
    "f436b9416f37d134cadd04886327d3e8": {
        "client": "BumbleBee",
        "malware": True,
        "severity": "critical",
        "notes": "BumbleBee malware loader",
    },
    "4d7a28d6f2f2eb39a2a2fdde3be43d84": {
        "client": "RedLine Stealer",
        "malware": True,
        "severity": "high",
        "notes": "RedLine credential stealer",
    },
    "399eb72e76e8391a5d9b2e5d0dc4a90f": {
        "client": "Raccoon Stealer",
        "malware": True,
        "severity": "high",
        "notes": "Raccoon infostealer",
    },
    # Other C2 Frameworks
    "3b5074b1b5d032e5620f69f9f700ff0f": {
        "client": "Metasploit",
        "malware": True,
        "severity": "critical",
        "notes": "Metasploit Framework default",
    },
    "d3c7faee3e5a1c1ff6c19a8abf790a82": {
        "client": "Sliver C2",
        "malware": True,
        "severity": "critical",
        "notes": "Sliver C2 framework",
    },
    # ==================== SUSPICIOUS ====================
    "b32309a26951912be7dba376398abc3b": {
        "client": "Python urllib3",
        "malware": False,
        "severity": "medium",
        "notes": "Python urllib3 - commonly used by scripts",
    },
    "cd08e31494f9531f560d64c695473da9": {
        "client": "Go HTTP client",
        "malware": False,
        "severity": "medium",
        "notes": "Golang net/http - used by many tools",
    },
    # ==================== LEGITIMATE ====================
    # Browsers (keys are MD5 hashes of JA3 strings)
    "9a35e493f961ac377f948690b5334a9c": {
        "client": "Chrome",
        "malware": False,
        "severity": "low",
        "notes": "Google Chrome browser",
    },
    "1cdbbb23088506bec06997ea951cc411": {
        "client": "Firefox",
        "malware": False,
        "severity": "low",
        "notes": "Mozilla Firefox browser",
    },
    # Command-line tools
    "3e13e220d8f6f63c59e0c9e42890b47b": {
        "client": "wget",
        "malware": False,
        "severity": "low",
        "notes": "GNU wget",
    },
    "2d9ffe0ff4c2c98abb66d41a4259a8f8": {
        "client": "curl",
        "malware": False,
        "severity": "low",
        "notes": "curl command-line tool",
    },
    "d2e0b5b9d4d3e3cb8c77c9e0e6e79f3e": {
        "client": "Python requests",
        "malware": False,
        "severity": "low",
        "notes": "Python requests library",
    },
}


def calculate_ja3(
    version: str,
    ciphers: list[str],
    extensions: list[str],
    curves: list[str],
    point_formats: list[str],
) -> str:
    """
    Calculate JA3 fingerprint hash.

    JA3 format: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    Each field is joined by hyphens (-) within, and fields are separated by commas (,).

    Args:
        version: TLS version number (e.g., "771" for TLS 1.2)
        ciphers: List of cipher suite numbers
        extensions: List of extension numbers
        curves: List of elliptic curve numbers
        point_formats: List of point format numbers

    Returns:
        MD5 hash of JA3 fingerprint string

    Raises:
        ValueError: If version is empty or invalid
    """
    # Input validation
    if not version:
        raise ValueError("TLS version is required for JA3 calculation")

    try:
        # Ensure all lists contain valid values
        def safe_list(items: list) -> list[str]:
            if not items:
                return []
            return [str(x) for x in items if x is not None and str(x).strip()]

        ja3_string = ",".join(
            [
                str(version),
                "-".join(safe_list(ciphers)) or "",
                "-".join(safe_list(extensions)) or "",
                "-".join(safe_list(curves)) or "",
                "-".join(safe_list(point_formats)) or "",
            ]
        )

        logger.debug("JA3 string: %s", ja3_string)
        return hashlib.md5(ja3_string.encode()).hexdigest()

    except Exception as e:
        logger.error("Error calculating JA3 hash: %s", e)
        raise ValueError(f"Failed to calculate JA3: {e}") from e


def lookup_ja3(ja3_hash: str) -> dict[str, Any] | None:
    """
    Lookup JA3 hash in known fingerprint database.

    Args:
        ja3_hash: MD5 hash of JA3 fingerprint

    Returns:
        Dict with client info or None if unknown
    """
    if not ja3_hash or len(ja3_hash) != 32:
        return None

    ja3_hash = ja3_hash.lower()

    # Check exact match
    if ja3_hash in KNOWN_JA3_FINGERPRINTS:
        result = KNOWN_JA3_FINGERPRINTS[ja3_hash].copy()
        result["ja3"] = ja3_hash
        return result

    return None


# Server Hellos that separate the ambiguous Windows socket from ordinary Windows
# traffic. Source: Salesforce JA3/JA3S, John Althouse.
# https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/
_AMBIGUOUS_JA3S = {
    ("72a589da586844d7f0818ce684948eea", "b742b407517bac9536a77a7b0fee28e9"): "Cobalt Strike",
    ("a0e9f5d64349fb13191bc781f81f42e1", "b742b407517bac9536a77a7b0fee28e9"): "Cobalt Strike",
    ("72a589da586844d7f0818ce684948eea", "70999de61602be74d4b25185843bd18e"): "Metasploit",
    ("a0e9f5d64349fb13191bc781f81f42e1", "70999de61602be74d4b25185843bd18e"): "Metasploit",
}


def corroborated_ja3_family(ja3_hash: str | None, ja3s_hash: str | None) -> str | None:
    """Return the family when an ambiguous Windows JA3 meets its C2 JA3S.

    The JA3 alone is also used by legitimate Windows software. Salesforce's
    Cobalt Strike and Metasploit Server Hellos are the corroborating signal.

    Args:
        ja3_hash: Client fingerprint.
        ja3s_hash: Server fingerprint from the same handshake, when one was observed.

    Returns:
        ``"Cobalt Strike"`` or ``"Metasploit"``, or None when the pair is not that signal.
    """
    if not isinstance(ja3_hash, str) or not isinstance(ja3s_hash, str):
        return None
    return _AMBIGUOUS_JA3S.get((ja3_hash.lower(), ja3s_hash.lower()))


class Ja3ExtractionError(ValueError):
    """An existing Zeek TLS log could not be read or parsed completely."""

    def __init__(self, rows: list[dict]):
        super().__init__("The Zeek TLS log could not be read completely")
        self.frame = pd.DataFrame.from_records(rows)


def extract_ja3_from_zeek(
    ssl_log_path: str | Path, *, strict: bool = False, max_rows: int | None = None
) -> pd.DataFrame:
    """Extract JA3/JA3S rows from JSON or tab-separated Zeek ssl.log.

    Args:
        ssl_log_path: Path to Zeek ssl.log file.
        strict: Raise with any valid rows attached when the log is incomplete.
        max_rows: Maximum retained fingerprints before marking extraction incomplete.

    Returns:
        DataFrame with JA3 data and lookups.
    """
    from app.pipeline.zeek import parse_zeek_timestamp
    from app.services.lineage import clean_uid

    rows: list[dict[str, Any]] = []
    columns = None
    malformed = False
    try:
        with open(ssl_log_path, "rb") as source:
            for raw in source:
                try:
                    line = raw.decode("utf-8").rstrip("\r\n")
                except UnicodeDecodeError:
                    malformed = True
                    continue
                if line.startswith("#fields"):
                    marker, *fields = line.split("\t")
                    if (
                        marker != "#fields"
                        or not fields
                        or len(set(fields)) != len(fields)
                        or any(not field or any(char.isspace() for char in field) for field in fields)
                    ):
                        malformed = True
                        columns = None
                    else:
                        columns = fields
                    continue
                if not line.strip() or line.startswith("#"):
                    continue
                if columns is None:
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        malformed = True
                        continue
                    if not isinstance(record, dict):
                        malformed = True
                        continue
                else:
                    values = line.split("\t")
                    if len(values) != len(columns):
                        malformed = True
                        continue
                    record = dict(zip(columns, values, strict=False))

                ja3, ja3s = record.get("ja3"), record.get("ja3s")
                if any(value is not None and not isinstance(value, str) for value in (ja3, ja3s)):
                    malformed = True
                    continue
                ja3 = "" if ja3 in (None, "-") else ja3
                ja3s = "" if ja3s in (None, "-") else ja3s
                if not ja3 and not ja3s:
                    continue
                if max_rows is not None and len(rows) >= max_rows:
                    malformed = True
                    break
                default = "" if columns is not None else None
                row = {
                    "src": record.get("id.orig_h", default),
                    "dst": record.get("id.resp_h", default),
                    "sport": record.get("id.orig_p", default),
                    "dport": record.get("id.resp_p", default),
                    "server_name": record.get("server_name", ""),
                    "ja3": ja3,
                    "ja3s": ja3s,
                    "version": record.get("version", ""),
                    "cipher": record.get("cipher", ""),
                    "uid": clean_uid(record.get("uid")) or "",
                    "ts": parse_zeek_timestamp(record.get("ts")),
                }
                if ja3:
                    lookup = lookup_ja3(ja3) or {"client": "Unknown"}
                    row.update(
                        ja3_client=lookup.get("client", ""),
                        ja3_malware=lookup.get("malware", False),
                        ja3_notes=lookup.get("notes", ""),
                    )
                rows.append(row)
    except OSError as exc:
        if strict:
            raise Ja3ExtractionError(rows) from exc

    if strict and malformed:
        raise Ja3ExtractionError(rows)
    return pd.DataFrame.from_records(rows)


def analyze_ja3_results(df: pd.DataFrame) -> dict[str, Any]:
    """
    Analyze JA3 extraction results.

    Args:
        df: DataFrame from extract_ja3_from_zeek

    Returns:
        Summary dict with analysis results
    """
    if df.empty:
        return {
            "total_tls_sessions": 0,
            "unique_ja3": 0,
            "malware_detected": False,
            "malware_ja3": [],
            "unknown_ja3": 0,
            "top_clients": {},
        }

    total = len(df)
    unique_ja3 = df["ja3"].nunique() if "ja3" in df.columns else 0

    # Check for malware
    malware_rows = df[df["ja3_malware"].fillna(False)] if "ja3_malware" in df.columns else pd.DataFrame()
    malware_detected = len(malware_rows) > 0
    from app.services.lineage import zeek_observation

    malware_ja3 = []
    if malware_detected:
        for row in malware_rows.to_dict("records"):
            match = {key: row[key] for key in ("ja3", "ja3_client", "src", "dst")}
            ref = zeek_observation("zeek.ssl", uid=row.get("uid"), ts=row.get("ts"), src=row["src"], dst=row["dst"])
            if ref:
                match["evidence"] = [ref]
            malware_ja3.append(match)

    # Unknown JA3
    unknown_count = len(df[df.get("ja3_client", "") == "Unknown"]) if "ja3_client" in df.columns else 0

    # Top clients
    top_clients = {}
    if "ja3_client" in df.columns:
        top_clients = df["ja3_client"].value_counts().head(10).to_dict()

    return {
        "total_tls_sessions": total,
        "unique_ja3": unique_ja3,
        "malware_detected": malware_detected,
        "malware_ja3": malware_ja3,
        "unknown_ja3": unknown_count,
        "top_clients": top_clients,
    }


def derive_ja3_evidence(zeek_log_paths: Mapping[str, str], *, max_rows: int | None = None) -> Ja3Evidence:
    """Materialize complete JA3 rows before a per-run Zeek directory can be pruned.

    Args:
        zeek_log_paths: Paths emitted by the current Zeek run.
        max_rows: Optional analysis cap on retained fingerprints.

    Returns:
        Full JSON-safe rows and summary, with explicit extraction coverage.
    """
    from app.contracts.analysis import Ja3Evidence

    ssl_log = zeek_log_paths.get("ssl.log")
    if not ssl_log:
        return Ja3Evidence(records=[], summary={}, coverage="not_run")
    if not Path(ssl_log).is_file():
        logger.warning("JA3 evidence unavailable: the Zeek TLS log is missing")
        return Ja3Evidence(records=[], summary={}, coverage="unavailable")

    coverage: Literal["complete", "unavailable"] = "complete"
    try:
        frame = extract_ja3_from_zeek(ssl_log, strict=True, max_rows=max_rows)
    except Ja3ExtractionError as exc:
        logger.warning("JA3 evidence unavailable: the Zeek TLS log could not be read completely")
        coverage = "unavailable"
        frame = exc.frame
        if frame.empty:
            return Ja3Evidence(records=[], summary={}, coverage="unavailable")
    try:
        records = json.loads(frame.to_json(orient="records", date_format="iso"))
        summary = analyze_ja3_results(pd.DataFrame.from_records(records))
    except (ValueError, TypeError):
        logger.warning("JA3 evidence unavailable: the Zeek TLS log could not be read completely", exc_info=True)
        return Ja3Evidence(records=[], summary={}, coverage="unavailable")
    # ``nunique`` and ``value_counts`` can return NumPy integer scalars. The
    # result crosses a bounded JSON spool and is then stored as strict JSON.
    summary = {
        "total_tls_sessions": int(summary["total_tls_sessions"]),
        "unique_ja3": int(summary["unique_ja3"]),
        "malware_detected": bool(summary["malware_detected"]),
        "malware_ja3": summary["malware_ja3"],
        "unknown_ja3": int(summary["unknown_ja3"]),
        "top_clients": {str(name): int(count) for name, count in summary["top_clients"].items()},
    }
    return Ja3Evidence(records=records, summary=summary, coverage=coverage)


def populate_ja3_artifacts(features: dict, records: list[dict]) -> None:
    """Keep client hashes compatible with existing readers and retain JA3S alongside."""
    from app.contracts.ja3 import ja3_artifact_servers, with_ja3_artifacts

    artifacts = features.get("artifacts") or {}
    servers_by_client = ja3_artifact_servers(artifacts)
    for row in records:
        client, server = str(row.get("ja3") or "").lower(), str(row.get("ja3s") or "").lower()
        if client:
            servers = servers_by_client.setdefault(client, set())
            if server:
                servers.add(server)
    features["artifacts"] = with_ja3_artifacts(artifacts, servers_by_client)


def extract_ja3_from_multiple_runs(paths_list: list[dict[str, str]]) -> tuple[pd.DataFrame, dict[str, Any]]:
    """
    Extract and combine JA3 data across several per-run Zeek log mappings.

    Batch mode runs Zeek once per PCAP, each into its own per-run directory,
    so every run has its own ssl.log. This extracts JA3 rows from each run's
    ssl.log (when present), concatenates and de-duplicates them, and analyzes
    the combined frame so batch results reflect all files rather than only
    the last ssl.log encountered.

    Args:
        paths_list: One mapping per run of Zeek log name (e.g. "ssl.log")
            to its on-disk path.

    Returns:
        Tuple of (combined JA3 DataFrame, analysis summary dict). Returns an
        empty DataFrame and empty dict when no run produced JA3 data.
    """
    frames: list[pd.DataFrame] = []
    for zeek_logs in paths_list:
        if not zeek_logs or "ssl.log" not in zeek_logs:
            continue
        df = extract_ja3_from_zeek(zeek_logs["ssl.log"])
        if not df.empty:
            frames.append(df)

    if not frames:
        return pd.DataFrame(), {}

    combined = pd.concat(frames, ignore_index=True).drop_duplicates().reset_index(drop=True)
    return combined, analyze_ja3_results(combined)
