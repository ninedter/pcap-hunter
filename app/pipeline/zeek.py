from __future__ import annotations

import json
import logging
import math
import os
import pathlib
import re
import subprocess
import tempfile
from typing import Any, Mapping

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


# A Zeek JSON key is ``"name":``. Qualified names such as ``http.password`` are
# the same secret as ``password``. A value that merely contains the word
# (``/password-reset``) is not a field.
_JSON_KEY = re.compile(r'"((?:\\.|[^"\\])*)"\s*:')


def is_password_field(name: object) -> bool:
    """True for Zeek's password column, including a qualified ``*.password`` name.

    The table redactor and the raw-log scrubber both use this. A second copy of
    the rule is how ``http.password`` survived in the file.
    """
    text = str(name)
    return text == "password" or text.endswith(".password")


def _json_line_has_password_field(text: str) -> bool:
    return any(is_password_field(match.group(1)) for match in _JSON_KEY.finditer(text))


def drop_password_columns(frame: pd.DataFrame) -> pd.DataFrame:
    """Return ``frame`` without Zeek's HTTP Basic password column.

    Args:
        frame: One loaded Zeek log.

    Returns:
        The same frame when it has no password column, otherwise a copy.
    """
    columns = [name for name in frame.columns if is_password_field(name)]
    if not columns:
        return frame
    return frame.drop(columns=columns)


def redact_zeek_record(row: dict) -> dict:
    """Drop password keys from one JSON-safe Zeek row."""
    if not any(is_password_field(key) for key in row):
        return row
    return {key: value for key, value in row.items() if not is_password_field(key)}


def redact_zeek_tables(tables: Mapping[str, Any] | None) -> dict[str, Any]:
    """Drop password columns from display tables, DataFrames, or record lists.

    Args:
        tables: Log name to DataFrame or list of row dicts.

    Returns:
        A new mapping. Nested rows are copied only when a password key is present.
    """
    cleaned: dict[str, Any] = {}
    for name, table in (tables or {}).items():
        if isinstance(table, pd.DataFrame):
            cleaned[name] = drop_password_columns(table)
        elif isinstance(table, list):
            cleaned[name] = [redact_zeek_record(row) if isinstance(row, dict) else row for row in table]
        else:
            cleaned[name] = table
    return cleaned


def scrub_password_logs(paths: Mapping[str, str] | None) -> set[str]:
    """Remove Basic password values from Zeek logs retained on disk.

    Args:
        paths: Log name to filesystem path. Missing files are ignored.

    Returns:
        Log names whose scrub raised ``OSError``. Callers must drop those paths.
        Logging the error and keeping the original path is how an unscrubbed
        file stayed eligible for the saved analysis.
    """
    failed: set[str] = set()
    for name, path in (paths or {}).items():
        if not path:
            continue
        try:
            scrub_password_log(str(path))
        except OSError as exc:
            logger.warning("Could not scrub Zeek log %s: %s", path, exc)
            failed.add(str(name))
    return failed


def scrub_password_log(path: str) -> None:
    """Blank a password column in one Zeek JSON or TSV log, in place.

    JSON objects lose the key. TSV cells become Zeek's unset marker ``-``.
    Files with no password field are left byte-for-byte alone. A password-bearing
    JSON row that does not parse is omitted: keeping the original bytes would
    leave the secret in the file. ``OSError`` propagates so the caller can
    disqualify the path.

    Args:
        path: Log file written by Zeek or supplied by an alternate wrapper.
    """
    file_path = pathlib.Path(path)
    if not file_path.is_file():
        return
    if _looks_like_json_log(path):
        _scrub_json_passwords(file_path)
    else:
        _scrub_tsv_passwords(file_path)


def _rewrite(path: pathlib.Path, text: str) -> None:
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False)
    try:
        handle.write(text)
        handle.close()
        os.replace(handle.name, path)
    except Exception:
        handle.close()
        pathlib.Path(handle.name).unlink(missing_ok=True)
        raise


def _scrub_json_passwords(path: pathlib.Path) -> None:
    original = path.read_text(encoding="utf-8", errors="replace")
    if not any(_json_line_has_password_field(line) for line in original.splitlines()):
        return
    rewritten: list[str] = []
    changed = False
    for line in original.splitlines(keepends=True):
        stripped = line.strip()
        if not stripped or not _json_line_has_password_field(stripped):
            rewritten.append(line)
            continue
        try:
            obj = json.loads(stripped)
        except ValueError:
            # Fail closed. The original line still contains the secret.
            changed = True
            continue
        if not isinstance(obj, dict) or not any(is_password_field(key) for key in obj):
            changed = True
            continue
        cleaned = {key: value for key, value in obj.items() if not is_password_field(key)}
        newline = "\n" if line.endswith("\n") else ""
        rewritten.append(json.dumps(cleaned, separators=(",", ":")) + newline)
        changed = True
    if changed:
        _rewrite(path, "".join(rewritten))


def _scrub_tsv_passwords(path: pathlib.Path) -> None:
    original = path.read_text(encoding="utf-8", errors="replace")
    lines = original.splitlines(keepends=True)
    indexes: list[int] = []
    for line in lines:
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
            indexes = [index for index, name in enumerate(fields) if is_password_field(name)]
            break
    if not indexes:
        return
    rewritten: list[str] = []
    changed = False
    for line in lines:
        if not line.strip() or line.startswith("#"):
            rewritten.append(line)
            continue
        newline = "\n" if line.endswith("\n") else ""
        parts = line.rstrip("\n").split("\t")
        blanked = False
        for index in indexes:
            if len(parts) > index and parts[index] not in {"", "-"}:
                parts[index] = "-"
                blanked = True
        if blanked:
            changed = True
            rewritten.append("\t".join(parts) + newline)
        else:
            rewritten.append(line)
    if changed:
        _rewrite(path, "".join(rewritten))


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
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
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
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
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
    with open(path, "r", encoding="utf-8", errors="replace") as f:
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
    records = []
    total = 0
    bad = 0
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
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
                records.append(dict(zip(cols, parts)))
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
        with open(path, "r", encoding="utf-8", errors="replace") as f:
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
            features["artifacts"]["domains"] = uniq_sorted(current + list(queries))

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
