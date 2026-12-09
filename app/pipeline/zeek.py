from __future__ import annotations

import json
import logging
import math
import os
import pathlib
import re
import subprocess
import tempfile
from collections.abc import Iterable, Iterator, Mapping
from itertools import islice
from typing import Any

import pandas as pd

from app import config as C
from app.pipeline.progress import PhaseHandle
from app.security.parser_exec import parser_command
from app.utils.common import ensure_dir, find_bin
from app.utils.logger import log_runtime_error

logger = logging.getLogger(__name__)

# The logs every consumer has always been able to rely on; ZEEK_LOG_NAMES in config
# extends this with optional extras (files / notice / weird / x509).
CORE_ZEEK_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log")

# DataFrame.attrs keys set by load_zeek_any() describing how complete the load was.
ATTR_TOTAL_ROWS = "zeek_total_rows"  # data rows present in the log file
ATTR_BAD_LINES = "zeek_bad_lines"  # malformed lines skipped
ATTR_TRUNCATED = "zeek_truncated"  # True when max_rows stopped the load early

# Zeek 9 does not hash transferred files unless this policy is loaded, and an
# alternate site policy can turn Basic password capture back on. Both the JSON
# run and the ASCII retry load the hasher and force capture off.
HASH_ALL_FILES_POLICY = "policy/frameworks/files/hash-all-files.zeek"
JSON_LOGS_POLICY = "policy/tuning/json-logs.zeek"
DISABLE_HTTP_PASSWORD_CAPTURE = "redef HTTP::default_capture_password=F;"


def _zeek_argv(zeek_bin: str, pcap_path: str, *, json_logs: bool) -> list[str]:
    """Build one Zeek invocation.

    Args:
        zeek_bin: Absolute or resolved Zeek binary.
        pcap_path: Capture Zeek will read.
        json_logs: Load the JSON logging policy. The ASCII retry must not.

    Returns:
        argv for ``parser_command``, without the isolation wrapper.
    """
    cmd = [zeek_bin, "-C", "-r", pcap_path, HASH_ALL_FILES_POLICY]
    if json_logs:
        cmd.insert(4, JSON_LOGS_POLICY)
    cmd.extend(["-e", DISABLE_HTTP_PASSWORD_CAPTURE])
    return cmd


def parse_zeek_timestamp(value: Any) -> float | None:
    """Parse a Zeek ``ts`` that may be numeric or a TSV numeric string.

    JSON logs yield numbers. The ASCII loader leaves every field as text,
    including timestamps Zeek wrote as ``1700000000.000000``. Unset ``-``,
    blanks, booleans, and non-finite values are not timestamps.

    Args:
        value: Cell from a loaded Zeek log.

    Returns:
        Finite epoch seconds, or None when the cell is unset or malformed.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        if value in {"", "-", "(empty)"}:
            return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


WARNING_ZEEK_LOG_SCRUB_FAILED = "zeek_log_scrub_failed"
# Zeek records are shallow. Reject untrusted nesting well before the decoder
# or downstream DataFrame serializers reach their recursion limits.
_MAX_ZEEK_JSON_DEPTH = 128


def is_password_field(name: object) -> bool:
    """Identify Zeek's Basic password field, including qualified names."""
    text = str(name).lower()
    return text == "password" or text.endswith(".password")


def _redact_password_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _redact_password_fields(item) for key, item in value.items() if not is_password_field(key)}
    if isinstance(value, list):
        return [_redact_password_fields(item) for item in value]
    return value


def redact_zeek_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Copy a Zeek display table without Basic password fields.

    Args:
        frame: One loaded Zeek log.

    Returns:
        A copy with password columns and nested password keys removed.
    """
    columns = [name for name in frame.columns if is_password_field(name)]
    cleaned = frame.drop(columns=columns)
    for name, values in cleaned.select_dtypes(include="object").items():
        if any(isinstance(value, (dict, list)) for value in values):
            cleaned[name] = values.map(_redact_password_fields)
    return cleaned


def redact_zeek_record(row: dict) -> dict:
    """Drop password keys from one JSON-safe Zeek row."""
    return _redact_password_fields(row)


def redact_zeek_tables(tables: Mapping[str, Any] | None) -> dict[str, Any]:
    """Remove password fields from display tables, DataFrames, or record lists.

    Args:
        tables: Log name to DataFrame or list of row dicts.

    Returns:
        A new mapping with password fields stripped from record lists and tables.
    """
    cleaned: dict[str, Any] = {}
    for name, table in (tables or {}).items():
        if isinstance(table, pd.DataFrame):
            cleaned[name] = redact_zeek_frame(table)
        elif isinstance(table, list):
            cleaned[name] = [redact_zeek_record(row) if isinstance(row, dict) else row for row in table]
        else:
            cleaned[name] = table
    return cleaned


def scrub_password_logs(paths: Mapping[str, str] | None) -> set[str]:
    """Scrub raw logs and return names the caller must exclude from artifacts."""
    failed: set[str] = set()
    for name, path in (paths or {}).items():
        if not path:
            continue
        try:
            scrub_password_log(str(path))
        except Exception as exc:
            # Error text from a parser may itself contain the sensitive value.
            logger.warning("Could not scrub Zeek log %s (%s)", name, type(exc).__name__)
            failed.add(name)
            try:
                pathlib.Path(path).unlink(missing_ok=True)
            except OSError:
                logger.warning("Could not remove excluded Zeek log %s", name)
    return failed


def scrub_password_log(path: str) -> None:
    """Stream a scrubbed Zeek log to disk and replace the original if needed."""
    file_path = pathlib.Path(path)
    temporary = None
    try:
        with file_path.open(encoding="utf-8", newline="") as source:
            first = next((line for line in source if line.strip()), "")
            if not first:
                return
            source.seek(0)
            scrub = _scrub_tsv_passwords if first.startswith(("#separator ", "#fields\t")) else _scrub_json_passwords
            rows = scrub(source)
            for index, (original, cleaned) in enumerate(rows):
                if original == cleaned:
                    continue
                # Clean logs need no copy. Replay only the unchanged prefix of a log
                # that contains a row requiring redaction.
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", newline="", dir=file_path.parent, prefix=".zeek-scrub-", delete=False
                ) as target:
                    temporary = pathlib.Path(target.name)
                    source.seek(0)
                    target.writelines(islice(source, index))
                    if next(source, None) != original:
                        raise ValueError("Zeek log changed while scrubbing")
                    target.write(cleaned)
                    target.writelines(cleaned for _, cleaned in rows)
                break
        if temporary is not None:
            os.replace(temporary, file_path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _validate_json_depth(value: Any, depth: int = 0) -> None:
    if depth > _MAX_ZEEK_JSON_DEPTH:
        raise ValueError("Zeek log JSON exceeds maximum nesting depth")
    if isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            if isinstance(item, (dict, list)):
                _validate_json_depth(item, depth + 1)


def _reject_json_constant(_value: str) -> None:
    raise ValueError("Zeek log contains a non-JSON constant")


def _scrub_json_passwords(lines: Iterable[str]) -> Iterator[tuple[str, str]]:
    contains_password: bool

    def clean_object(fields: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal contains_password
        cleaned = {}
        for key, value in fields:
            if is_password_field(key):
                contains_password = True
            else:
                cleaned[key] = value
        return cleaned

    for line in lines:
        if not line.strip():
            yield line, line
            continue
        contains_password = False
        newline = line[len(line.rstrip("\r\n")) :]
        row = json.loads(line, object_pairs_hook=clean_object, parse_constant=_reject_json_constant)
        if not isinstance(row, dict):
            raise ValueError("Zeek log JSON row is not an object")
        _validate_json_depth(row)
        if contains_password:
            yield line, json.dumps(row, separators=(",", ":")) + newline
        else:
            yield line, line


def _scrub_tsv_passwords(lines: Iterable[str]) -> Iterator[tuple[str, str]]:
    fields: list[str] = []
    indexes: list[int] = []
    for line in lines:
        text = line.rstrip("\r\n")
        if text.startswith("#separator ") and text != r"#separator \x09":
            raise ValueError("Unsupported Zeek field separator")
        if text.startswith("#fields\t"):
            fields = text.split("\t")[1:]
            indexes = [index for index, name in enumerate(fields) if is_password_field(name)]
        elif text.strip() and not text.startswith("#"):
            values = text.split("\t")
            if len(values) != len(fields):
                raise ValueError("Zeek log TSV row does not match its header")
            for index in indexes:
                values[index] = "-"
            yield line, "\t".join(values) + line[len(text) :]
            continue
        yield line, line


def run_zeek(pcap_path: str, out_dir: str, phase: PhaseHandle | None = None) -> dict[str, str]:
    ensure_dir(pathlib.Path(out_dir))
    zeek_bin = find_bin("zeek", env_key="ZEEK_BIN", cfg_key="cfg_zeek_bin")
    if not zeek_bin:
        msg = "Zeek binary not found. Please install Zeek or set ZEEK_BIN env var."
        log_runtime_error(msg)
        raise FileNotFoundError(msg)

    if phase and phase.should_skip():
        phase.done("Zeek skipped.")
        return {}

    # Resolve to absolute path since subprocess runs with cwd=out_dir
    abs_pcap = str(pathlib.Path(pcap_path).resolve())

    cmd_json = _zeek_argv(zeek_bin, abs_pcap, json_logs=True)
    cmd_ascii = _zeek_argv(zeek_bin, abs_pcap, json_logs=False)

    if phase:
        phase.set(5, "Launching Zeek (JSON logs)…")
    try:
        argv, env = parser_command(cmd_json)
        subprocess.run(
            argv,
            env=env,
            cwd=out_dir,
            check=True,
            capture_output=True,
            text=True,
            timeout=C.ZEEK_TIMEOUT_SECONDS,
        )
        if phase:
            phase.set(60, "Zeek (JSON) completed, collecting logs…")
    except subprocess.CalledProcessError as e:
        log_runtime_error(f"Zeek JSON failed: {e.stderr}")
        if phase:
            phase.set(20, "Retrying Zeek with ASCII logs…")
        try:
            argv, env = parser_command(cmd_ascii)
            subprocess.run(
                argv,
                env=env,
                cwd=out_dir,
                check=True,
                capture_output=True,
                text=True,
                timeout=C.ZEEK_TIMEOUT_SECONDS,
            )
            if phase:
                phase.set(60, "Zeek (ASCII) completed, collecting logs…")
        except subprocess.CalledProcessError as e2:
            log_runtime_error(f"Zeek ASCII failed: {e2.stderr}")
            raise e2

    logs = {}
    for name in dict.fromkeys((*CORE_ZEEK_LOGS, *C.ZEEK_LOG_NAMES)):
        p = pathlib.Path(out_dir) / name
        if p.exists():
            logs[name] = str(p)
    if phase:
        phase.done("Zeek processing complete.")
    return logs


def _load_json_lines(path: str, max_rows: int | None = None) -> tuple[list[dict], int, int]:
    """Parse a Zeek JSON-lines log, tolerating individual malformed lines.

    Args:
        path: Log file path.
        max_rows: Stop materialising records after this many (remaining lines are
            still counted so the caller can report what was left out). None = all.

    Returns:
        ``(records, total_rows, bad_lines)`` where ``total_rows`` counts every
        non-comment, non-blank data line, including skipped and uncollected ones.
    """
    records: list[dict] = []
    total = 0
    bad = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            total += 1
            if max_rows is not None and len(records) >= max_rows:
                continue  # over the cap: count only
            try:
                obj = json.loads(s)
            except ValueError:
                bad += 1
                continue
            if not isinstance(obj, dict):
                bad += 1
                continue
            records.append(obj)
    return records, total, bad


def _load_ascii(path: str, max_rows: int | None = None) -> pd.DataFrame:
    """Parse a Zeek TSV (ASCII) log; rows whose column count is wrong are skipped and counted."""
    cols = None
    records: list[dict[str, str]] = []
    total = 0
    bad = 0
    with open(path, encoding="utf-8", errors="ignore") as f:
        for ln in f:
            if not ln.strip():
                continue
            if ln.startswith("#fields"):
                cols = ln.strip().split("\t")[1:]
                continue
            if ln.startswith("#"):
                continue
            total += 1
            if max_rows is not None and len(records) >= max_rows:
                continue  # over the cap: count only
            parts = ln.rstrip("\n").split("\t")
            if cols and len(parts) == len(cols):
                records.append(dict(zip(cols, parts, strict=False)))
            else:
                bad += 1
    df = pd.DataFrame(records)
    _stamp(df, total, bad, max_rows)
    return df


def _stamp(df: pd.DataFrame, total: int, bad: int, max_rows: int | None) -> None:
    """Record load-completeness metadata on ``df.attrs``."""
    df.attrs[ATTR_TOTAL_ROWS] = total
    df.attrs[ATTR_BAD_LINES] = bad
    df.attrs[ATTR_TRUNCATED] = bool(max_rows is not None and total - bad > len(df))


def _looks_like_json_log(path: str) -> bool:
    """Tell JSON-lines logs from Zeek TSV logs.

    TSV logs always open with ``#separator`` / ``#fields`` header lines; JSON logs
    have no header. Deciding on the header (not on whether the first record parses)
    keeps a JSON log with a corrupt first line on the JSON path.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if s:
                    return not s.startswith("#")
    except OSError:
        return False
    return False


def load_zeek_any(path: str, max_rows: int | None = None) -> pd.DataFrame:
    """Load a Zeek log (JSON-lines or TSV) into a DataFrame.

    A malformed line no longer discards the whole log: it is skipped, counted, and
    reported in a warning, and every other record is kept.

    Args:
        path: Log file path.
        max_rows: Optional memory guard — keep at most this many records. None
            (default) loads everything, as before.

    Returns:
        DataFrame of records. ``df.attrs`` carries ``zeek_total_rows``,
        ``zeek_bad_lines`` and ``zeek_truncated`` so callers can report partial
        coverage.
    """
    if max_rows is not None and max_rows <= 0:
        max_rows = None

    if _looks_like_json_log(path):
        records, total, bad = _load_json_lines(path, max_rows)
        df = pd.DataFrame(records)
        _stamp(df, total, bad, max_rows)
    else:
        df = _load_ascii(path, max_rows)
        bad = int(df.attrs.get(ATTR_BAD_LINES, 0))
        total = int(df.attrs.get(ATTR_TOTAL_ROWS, 0))

    name = pathlib.Path(path).name
    if bad:
        logger.warning("Zeek log %s: skipped %d malformed line(s) of %d; kept the rest", name, bad, total)
    if df.attrs.get(ATTR_TRUNCATED):
        logger.warning("Zeek log %s: loaded %d of %d rows (row cap %s)", name, len(df), total, max_rows)
    return df


def valid_dns_artifact(value: str) -> bool:
    """Accept DNS owner names, including service labels, but exclude Zeek placeholders."""
    name = value.removesuffix(".")
    return 0 < len(name) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label) for label in name.split(".")
    )


def merge_zeek_dns(zeek_tables: dict, features: dict) -> dict:
    """Merge DNS queries from Zeek logs into features artifacts."""
    if not isinstance(features, dict):
        features = {"artifacts": {"domains": []}}

    if "dns.log" in zeek_tables:
        df_dns = zeek_tables["dns.log"]
        if not df_dns.empty and "query" in df_dns.columns:
            queries = df_dns["query"].dropna().unique().tolist()

            # Ensure artifacts structure exists
            if "artifacts" not in features:
                features["artifacts"] = {}
            if "domains" not in features["artifacts"]:
                features["artifacts"]["domains"] = []

            from app.utils.common import uniq_sorted

            current = list(features["artifacts"]["domains"])
            domains = (value for value in current + queries if isinstance(value, str))
            features["artifacts"]["domains"] = uniq_sorted(value for value in domains if valid_dns_artifact(value))

    return features


def extract_ja3_from_zeek_tables(zeek_logs: dict[str, str]) -> tuple:
    """
    Extract JA3 data from Zeek ssl.log.

    Args:
        zeek_logs: Dict mapping log name to file path

    Returns:
        Tuple of (DataFrame with JA3 data, analysis summary dict)
    """
    import pandas as pd

    from app.pipeline.ja3 import analyze_ja3_results, extract_ja3_from_zeek

    if "ssl.log" not in zeek_logs:
        return pd.DataFrame(), {}

    ssl_log_path = zeek_logs["ssl.log"]
    df = extract_ja3_from_zeek(ssl_log_path)
    analysis = analyze_ja3_results(df)

    return df, analysis
