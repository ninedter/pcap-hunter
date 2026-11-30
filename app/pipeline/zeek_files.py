"""Extract file hashes from Zeek files.log for IOC export.

Carving already hashes HTTP bodies it writes to disk. files.log also carries
md5, sha1, and sha256 computed by Zeek, plus the connection uids and hosts
that transferred the file. Those hashes are exported beside carved hashes.
"""

from __future__ import annotations

import math
from typing import Any

import pandas as pd

_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}


def _blank(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    return isinstance(value, str) and value.strip() in {"", "-", "(empty)"}


def _text(value: Any) -> str:
    if _blank(value):
        return ""
    return str(value).strip()


def _as_list(value: Any) -> list[str]:
    """Normalize a Zeek set (JSON list or comma-joined TSV field) to strings."""
    if _blank(value):
        return []
    if isinstance(value, (list, tuple)):
        items = value
    else:
        text = str(value).strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        items = [part.strip().strip("'\"") for part in text.split(",")]
    return [str(item) for item in items if not _blank(item)]


def _hash_hex(value: Any, length: int) -> str:
    text = _text(value).lower()
    if len(text) != length or any(char not in "0123456789abcdef" for char in text):
        return ""
    return text


def _rows(frame: pd.DataFrame | None) -> list[dict[str, Any]]:
    if frame is None or not isinstance(frame, pd.DataFrame) or frame.empty:
        return []
    return frame.to_dict("records")


def preferred_hash(record: dict[str, Any]) -> str:
    """Return sha256, else sha1, else md5. Empty when the row has no hash."""
    return str(record.get("sha256") or record.get("sha1") or record.get("md5") or "")


def extract_file_hashes(files_log: pd.DataFrame | None) -> dict[str, Any]:
    """Collect files.log rows that carry at least one hash.

    Args:
        files_log: Parsed files.log, or None when Zeek did not write one.

    Returns:
        ``files``: one dict per file with md5/sha1/sha256 (empty string when
        absent), ``conn_uids``, ``tx_hosts``, ``rx_hosts``, and ``hash`` set
        to the preferred algorithm. Rows with no usable hash are dropped.
    """
    files: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for row in _rows(files_log):
        hashes = {name: _hash_hex(row.get(name), length) for name, length in _HASH_LENGTHS.items()}
        if not any(hashes.values()):
            continue
        identity = (hashes["md5"], hashes["sha1"], hashes["sha256"])
        if identity in seen:
            continue
        seen.add(identity)
        record = {
            "fuid": _text(row.get("fuid")),
            "md5": hashes["md5"],
            "sha1": hashes["sha1"],
            "sha256": hashes["sha256"],
            "conn_uids": _as_list(row.get("conn_uids")),
            "tx_hosts": _as_list(row.get("tx_hosts")),
            "rx_hosts": _as_list(row.get("rx_hosts")),
            "mime_type": _text(row.get("mime_type")),
            "filename": _text(row.get("filename")),
            "source": _text(row.get("source")),
        }
        record["hash"] = preferred_hash(record)
        files.append(record)
    return {"files": files, "alerts": {"file_count": len(files)}}
