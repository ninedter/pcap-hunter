"""Both Zeek invocations hash transferred files, and a live run exports the digest."""

from __future__ import annotations

import pathlib
import subprocess

import pytest

from app.pipeline.zeek import (
    DISABLE_HTTP_PASSWORD_CAPTURE,
    HASH_ALL_FILES_POLICY,
    JSON_LOGS_POLICY,
    _zeek_argv,
)
from app.utils.common import find_bin

E2E_PCAP = "tests/fixtures/e2e_small.pcap"
# Body of the one HTTP response in tests/fixtures/e2e_small.pcap. Zeek 9 emits
# this only when hash-all-files is loaded. The connection uid is salted and
# changes every run; the digest and the endpoints do not.
FILE_SHA256 = "27206540eb6bc28e60db01df79aec5acac28f820ac6c140fcb95e88d54a1b18c"
FILE_SHA1 = "5009fa89283534ee78f3a6589cf6bb87b89a289a"
FILE_MD5 = "3ce0fa526d24250587a28cd7b2279b26"
TX_HOST = "192.0.2.10"
RX_HOST = "10.0.0.5"

_ZEEK = find_bin("zeek", env_key="ZEEK_BIN", cfg_key="cfg_zeek_bin")
skip_no_zeek = pytest.mark.skipif(not _ZEEK, reason="zeek not installed")


def test_both_zeek_invocations_hash_files_and_disable_password_capture():
    json_cmd = _zeek_argv("/usr/bin/zeek", "/tmp/capture.pcap", json_logs=True)
    ascii_cmd = _zeek_argv("/usr/bin/zeek", "/tmp/capture.pcap", json_logs=False)

    for cmd in (json_cmd, ascii_cmd):
        assert HASH_ALL_FILES_POLICY in cmd
        assert cmd[cmd.index("-e") + 1] == DISABLE_HTTP_PASSWORD_CAPTURE
    assert JSON_LOGS_POLICY in json_cmd
    assert JSON_LOGS_POLICY not in ascii_cmd
    assert json_cmd.index(JSON_LOGS_POLICY) < json_cmd.index(HASH_ALL_FILES_POLICY)


def _transferred(records: list[dict]) -> dict:
    matches = [row for row in records if row.get("sha256") == FILE_SHA256]
    assert matches, records
    return matches[0]


@skip_no_zeek
def test_live_zeek_file_hash_reaches_the_runner_and_ioc_export(monkeypatch, tmp_path):
    """A real Zeek 9 run must put the transferred file's hash on the runner and the export."""
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from app.utils.ioc_export import IOCExporter

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    result = run_pipeline(
        E2E_PCAP,
        "hashpolicy",
        PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=True, do_carve=False),
        CallbackProgress(lambda _event: None, total_phases=0),
    )

    assert "zeek_files" in result.stages_run, result.warnings
    row = _transferred(result.zeek_file_hashes)
    assert row["sha1"] == FILE_SHA1
    assert row["md5"] == FILE_MD5
    assert TX_HOST in row["tx_hosts"]
    assert RX_HOST in row["rx_hosts"]
    assert row["conn_uids"]
    assert FILE_SHA256 in result.features["artifacts"]["hashes"]

    exported = {
        item.value: item.context for item in IOCExporter(result.features).extract_iocs() if item.ioc_type == "hash"
    }
    context = exported[FILE_SHA256]
    assert context.startswith("Zeek files.log")
    assert "fuid=" in context
    assert f"tx_hosts={TX_HOST}" in context
    assert f"rx_hosts={RX_HOST}" in context
    assert "conn_uids=" in context


@skip_no_zeek
def test_ascii_zeek_invocation_also_hashes_the_transferred_file(tmp_path):
    """The JSON failure path retries this argv. It has to hash, not only name the policy."""
    from app.pipeline.zeek import load_zeek_any
    from app.security.parser_exec import parser_command

    out = tmp_path / "ascii"
    out.mkdir()
    argv, env = parser_command(_zeek_argv(_ZEEK, str(pathlib.Path(E2E_PCAP).resolve()), json_logs=False))
    subprocess.run(argv, env=env, cwd=out, check=True, capture_output=True, text=True, timeout=120)
    frame = load_zeek_any(str(out / "files.log"))
    row = _transferred(frame.to_dict("records"))
    assert str(row.get("is_orig")).lower() in {"f", "false", "0"}
    assert not (out / "files.log").read_text(encoding="utf-8").startswith("{")
