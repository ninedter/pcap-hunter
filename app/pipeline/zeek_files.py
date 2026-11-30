"""Extract file hashes from Zeek files.log for IOC export.

Carving already hashes HTTP bodies it writes to disk. files.log also carries
md5, sha1, and sha256 computed by Zeek, plus the connection uids and hosts
that transferred the file. Those hashes are exported beside carved hashes.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

import pandas as pd

from app.services.lineage import cap_observation_evidence, zeek_observation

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


def _union(existing: list[str], extra: list[str]) -> None:
    for item in extra:
        if item not in existing:
            existing.append(item)


def _flag(value: Any) -> bool | None:
    """Read a Zeek bool that may be JSON true/false or TSV T/F."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and math.isnan(value):
            return None
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    text = _text(value).lower()
    if text in {"t", "true"}:
        return True
    if text in {"f", "false"}:
        return False
    return None


def _connection_provenance(row: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Connection ids and transfer hosts from either files.log shape.

    Older logs and the corpus use ``conn_uids``, ``tx_hosts``, and ``rx_hosts``.
    Zeek 9.0.1 writes one ``uid`` plus ``id.orig_h`` / ``id.resp_h`` and
    ``is_orig`` (true when the originator sent the file).
    """
    conn_uids = _as_list(row.get("conn_uids"))
    uid = _text(row.get("uid"))
    if uid and uid not in conn_uids:
        conn_uids.append(uid)
    tx_hosts = _as_list(row.get("tx_hosts"))
    rx_hosts = _as_list(row.get("rx_hosts"))
    if tx_hosts or rx_hosts:
        return conn_uids, tx_hosts, rx_hosts
    orig = _text(row.get("id.orig_h")) or _text(row.get("id_orig_h"))
    resp = _text(row.get("id.resp_h")) or _text(row.get("id_resp_h"))
    sent_by_originator = _flag(row.get("is_orig"))
    if sent_by_originator is True:
        return conn_uids, ([orig] if orig else []), ([resp] if resp else [])
    if sent_by_originator is False:
        return conn_uids, ([resp] if resp else []), ([orig] if orig else [])
    return conn_uids, tx_hosts, rx_hosts


def _blank_record(row: dict[str, Any], hashes: dict[str, str]) -> dict[str, Any]:
    fuid = _text(row.get("fuid"))
    conn_uids, tx_hosts, rx_hosts = _connection_provenance(row)
    record = {
        "fuid": fuid,
        "fuids": [fuid] if fuid else [],
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "conn_uids": conn_uids,
        "tx_hosts": tx_hosts,
        "rx_hosts": rx_hosts,
        "mime_type": _text(row.get("mime_type")),
        "filename": _text(row.get("filename")),
        "source": _text(row.get("source")),
    }
    record["hash"] = preferred_hash(record)
    # Multiple senders/receivers in a single log row cannot be paired to a UID.
    src = tx_hosts[0] if len(tx_hosts) == 1 else None
    dst = rx_hosts[0] if len(rx_hosts) == 1 else None
    connection_ids: Iterable[str | None] = conn_uids or [None]
    refs = (
        ref
        for uid in connection_ids
        if (ref := zeek_observation("zeek.files", uid=uid, ts=row.get("ts"), src=src, dst=dst))
    )
    record.update(cap_observation_evidence(refs))
    return record


def _merge_file(record: dict[str, Any], extra: dict[str, Any]) -> None:
    """Union provenance and fill hashes the first sighting did not have."""
    _union(record["fuids"], extra.get("fuids") or [])
    if not record.get("fuid") and record["fuids"]:
        record["fuid"] = record["fuids"][0]
    for name in _HASH_LENGTHS:
        if not record.get(name) and extra.get(name):
            record[name] = extra[name]
    _union(record["conn_uids"], extra.get("conn_uids") or [])
    _union(record["tx_hosts"], extra.get("tx_hosts") or [])
    _union(record["rx_hosts"], extra.get("rx_hosts") or [])
    refs = list(record.get("evidence") or [])
    _union(refs, extra.get("evidence") or [])
    record.update(cap_observation_evidence(refs))
    if extra.get("evidence_sampled"):
        record["evidence_sampled"] = True
    record["hash"] = preferred_hash(record)


def extract_file_hashes(files_log: pd.DataFrame | None) -> dict[str, Any]:
    """Collect files.log rows that carry at least one hash.

    Repeated transfers of the same digest collapse to one record. Connection
    ids, hosts, and file uids from later rows are unioned onto it so IOC
    export keeps every observation.

    Args:
        files_log: Parsed files.log, or None when Zeek did not write one.

    Returns:
        ``files``: one dict per distinct file. ``hash`` is the preferred
        algorithm. ``fuids`` lists every file uid seen for that digest.
    """
    records: list[dict[str, Any]] = []
    parent: list[int] = []
    hash_owner: dict[str, int] = {}

    def _find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    for row in _rows(files_log):
        hashes = {name: _hash_hex(row.get(name), length) for name, length in _HASH_LENGTHS.items()}
        keys = [value for value in hashes.values() if value]
        if not keys:
            continue
        record = _blank_record(row, hashes)
        index = len(records)
        records.append(record)
        parent.append(index)
        for key in keys:
            owner = hash_owner.get(key)
            if owner is None:
                hash_owner[key] = index
            else:
                parent[_find(index)] = _find(owner)
                hash_owner[key] = _find(owner)

    grouped: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    for index, record in enumerate(records):
        root = _find(index)
        current = grouped.get(root)
        if current is None:
            grouped[root] = record
            order.append(root)
            continue
        _merge_file(current, record)
    files = [grouped[index] for index in order]
    return {"files": files, "alerts": {"file_count": len(files)}}
