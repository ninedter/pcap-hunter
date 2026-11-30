"""files.log hash extraction keeps conn uids and hosts and ignores unset hashes."""

from __future__ import annotations

import pandas as pd

from app.pipeline.zeek_files import extract_file_hashes


def test_extracts_present_hashes_and_endpoints_and_skips_unset():
    frame = pd.DataFrame(
        [
            {
                "fuid": "F1",
                "md5": "a" * 32,
                "sha1": "b" * 40,
                "sha256": "c" * 64,
                "conn_uids": ["C1", "C2"],
                "tx_hosts": ["10.0.0.5"],
                "rx_hosts": ["93.184.216.34"],
                "mime_type": "application/octet-stream",
                "filename": "payload.bin",
                "source": "HTTP",
            },
            {
                "fuid": "F2",
                "md5": "-",
                "sha1": "",
                "sha256": "-",
                "conn_uids": "C9",
                "tx_hosts": "10.0.0.5",
                "rx_hosts": "10.0.0.1",
            },
            {
                "fuid": "F3",
                "sha1": "D" * 40,
                "conn_uids": "C3,C4",
                "tx_hosts": "10.0.0.8",
                "rx_hosts": "198.51.100.10",
                "source": "SSL",
            },
        ]
    )

    files = extract_file_hashes(frame)["files"]
    assert [row["fuid"] for row in files] == ["F1", "F3"]
    full = files[0]
    assert full["hash"] == "c" * 64
    assert full["md5"] == "a" * 32
    assert full["conn_uids"] == ["C1", "C2"]
    assert full["tx_hosts"] == ["10.0.0.5"]
    assert full["rx_hosts"] == ["93.184.216.34"]
    sha1_only = files[1]
    assert sha1_only["hash"] == "d" * 40
    assert sha1_only["sha256"] == ""
    assert sha1_only["conn_uids"] == ["C3", "C4"]


def test_repeated_transfer_merges_provenance_for_the_same_digest():
    row = {"fuid": "F1", "sha256": "ab" * 32, "conn_uids": ["C1"], "tx_hosts": ["10.0.0.1"], "rx_hosts": ["10.0.0.2"]}
    again = dict(row, fuid="F2", conn_uids=["C9"], tx_hosts=["10.9.9.9"], rx_hosts=["10.8.8.8"], md5="cd" * 16)
    files = extract_file_hashes(pd.DataFrame([row, again]))["files"]
    assert len(files) == 1
    assert files[0]["fuids"] == ["F1", "F2"]
    assert files[0]["fuid"] == "F1"
    assert files[0]["conn_uids"] == ["C1", "C9"]
    assert files[0]["tx_hosts"] == ["10.0.0.1", "10.9.9.9"]
    assert files[0]["rx_hosts"] == ["10.0.0.2", "10.8.8.8"]
    assert files[0]["md5"] == "cd" * 16
    assert files[0]["hash"] == "ab" * 32


def test_zeek9_json_download_maps_uid_and_is_orig_onto_endpoints():
    """Zeek 9.0.1 files.log has one uid and is_orig, not conn_uids/tx_hosts/rx_hosts."""
    frame = pd.DataFrame(
        [
            {
                "fuid": "FHCYUh2snna0XJu7wj",
                "uid": "Cdownload",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "192.0.2.10",
                "is_orig": False,
                "md5": "3ce0fa526d24250587a28cd7b2279b26",
                "sha1": "5009fa89283534ee78f3a6589cf6bb87b89a289a",
                "sha256": "27206540eb6bc28e60db01df79aec5acac28f820ac6c140fcb95e88d54a1b18c",
                "source": "HTTP",
            }
        ]
    )
    row = extract_file_hashes(frame)["files"][0]
    assert row["conn_uids"] == ["Cdownload"]
    assert row["tx_hosts"] == ["192.0.2.10"]
    assert row["rx_hosts"] == ["10.0.0.5"]
    assert row["sha256"] == "27206540eb6bc28e60db01df79aec5acac28f820ac6c140fcb95e88d54a1b18c"


def test_tsv_is_orig_false_is_a_download_and_true_is_an_upload():
    frame = pd.DataFrame(
        [
            {
                "fuid": "Fdown",
                "uid": "Ctsv",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "192.0.2.10",
                "is_orig": "F",
                "sha256": "ab" * 32,
            },
            {
                "fuid": "Fup",
                "uid": "Cup",
                "id.orig_h": "10.0.0.8",
                "id.resp_h": "198.51.100.10",
                "is_orig": "T",
                "sha1": "cd" * 20,
            },
        ]
    )
    files = {row["fuid"]: row for row in extract_file_hashes(frame)["files"]}
    assert files["Fdown"]["tx_hosts"] == ["192.0.2.10"]
    assert files["Fdown"]["rx_hosts"] == ["10.0.0.5"]
    assert files["Fup"]["tx_hosts"] == ["10.0.0.8"]
    assert files["Fup"]["rx_hosts"] == ["198.51.100.10"]


def test_missing_log_is_empty():
    assert extract_file_hashes(None)["files"] == []
    assert extract_file_hashes(pd.DataFrame())["files"] == []
