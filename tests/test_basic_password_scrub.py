"""Basic passwords never survive a saved analysis, including an empty username."""

from __future__ import annotations

import json
import pathlib
import tracemalloc

import pandas as pd
import pytest

from app.pipeline.http_analysis import analyze_http
from app.pipeline.zeek import load_zeek_any, redact_zeek_record, scrub_password_log

SECRET = "zeek-basic-secret"
JSON_SECRET = "json-basic-secret"
TSV_SECRET = "tsv-basic-secret"


def _http_row(**overrides) -> dict:
    row = {
        "ts": 1_700_000_000.0,
        "uid": "C0",
        "id.orig_h": "10.1.0.5",
        "id.resp_h": "93.184.216.34",
        "method": "POST",
        "host": "login.service.test",
        "uri": "/session",
        "user_agent": "curl/8.5.0",
        "status_code": 200,
    }
    row.update(overrides)
    return row


def test_empty_username_is_basic_and_unset_or_absent_usernames_are_not():
    """Zeek writes ``""`` for ``Authorization: Basic :secret`` and ``-`` when the field is unset."""
    present = analyze_http(pd.DataFrame([_http_row(username="", password=SECRET)]))
    finding = present["basic_auth"]
    assert len(finding) == 1
    assert finding[0]["username"] == ""
    assert finding[0]["password_present"] is True
    assert SECRET not in json.dumps(present)

    unset = analyze_http(pd.DataFrame([_http_row(username="-", password="-")]))
    assert unset["basic_auth"] == []

    missing = analyze_http(pd.DataFrame([{key: value for key, value in _http_row().items() if key != "username"}]))
    assert missing["basic_auth"] == []

    # ASCII logs spell a present empty string as (empty). That is a credential.
    # A missing password key is not a captured secret.
    ascii_empty = analyze_http(pd.DataFrame([_http_row(username="(empty)")]))
    assert len(ascii_empty["basic_auth"]) == 1
    assert ascii_empty["basic_auth"][0]["username"] == ""
    assert ascii_empty["basic_auth"][0]["password_present"] is False


def test_runner_scrubs_the_log_the_display_table_and_the_finding(monkeypatch, tmp_path):
    """The raw log is clear of secrets before the runner hands it to the loader."""
    import app.pipeline.runner as R
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(R, "analyze_dns", lambda *args, **kwargs: {})
    monkeypatch.setattr(R, "analyze_certificates", lambda *args, **kwargs: {})
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"")
    row = _http_row(
        username="",
        password=SECRET,
        context={"realm": "example", "fields": [{"http.password": JSON_SECRET, "user": "guest"}]},
    )

    def write_log(_pcap, out_dir, phase=None):
        path = pathlib.Path(out_dir) / "http.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(row) + "\n", encoding="utf-8")
        return {"http.log": str(path)}

    monkeypatch.setattr(R, "run_zeek", write_log)
    loaded = []

    def load_scrubbed(path, **kwargs):
        loaded.append(pathlib.Path(path).read_text(encoding="utf-8"))
        return load_zeek_any(path, **kwargs)

    monkeypatch.setattr(R, "load_zeek_any", load_scrubbed)
    result = run_pipeline(
        str(pcap),
        "password",
        PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=True, do_carve=False),
        CallbackProgress(lambda _event: None, total_phases=0),
    )

    table = result.zeek_tables["http.log"]
    assert "password" not in table.columns
    log_text = pathlib.Path(result.zeek_log_paths["http.log"]).read_text(encoding="utf-8")
    assert SECRET not in log_text
    assert JSON_SECRET not in log_text
    assert "password" not in log_text
    assert loaded == [log_text]
    finding = result.http_analysis["basic_auth"]
    assert len(finding) == 1
    assert finding[0]["username"] == ""
    assert finding[0]["password_present"] is False
    blob = json.dumps(
        {
            "http": result.http_analysis,
            "rows": result.features.get("http_exfil_rows"),
            "table": json.loads(table.to_json(orient="records")),
        }
    )
    assert SECRET not in blob
    assert JSON_SECRET not in blob
    assert table.iloc[0]["context"] == {"realm": "example", "fields": [{"user": "guest"}]}


@pytest.mark.parametrize(
    "payload",
    [
        '{"password":"' + SECRET + '","context":' + '{"child":' * 993 + "null" + "}" * 994,
        '{"password":"' + SECRET + '"',
        "#fields\tuid\tpassword\nC1\t" + SECRET + "\textra",
        '{"password":"' + SECRET + '"}\n{',
    ],
    ids=["deep-json", "malformed-json", "malformed-tsv", "malformed-after-redaction"],
)
def test_unscrubbable_zeek_log_is_deleted_before_loading(monkeypatch, tmp_path, payload):
    from app.pipeline import runner
    from app.pipeline.progress import CallbackProgress

    capture = tmp_path / "capture.pcap"
    capture.touch()
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    logs = {}

    def run_zeek(_capture, out_dir, **_kwargs):
        directory = pathlib.Path(out_dir)
        directory.mkdir(parents=True, exist_ok=True)
        for name in ("http.log", "site-custom.log"):
            path = directory / name
            path.write_text(payload + "\n", encoding="utf-8")
            logs[name] = str(path)
        return {"http.log": logs["http.log"]}

    loaded = []
    monkeypatch.setattr(runner, "run_zeek", run_zeek)
    monkeypatch.setattr(runner, "load_zeek_any", lambda path, **_kwargs: loaded.append(path))
    result = runner.run_pipeline(
        str(capture),
        "failed-scrub",
        runner.PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=True, do_carve=False),
        CallbackProgress(lambda _event: None, total_phases=0),
    )

    assert not result.zeek_log_paths
    assert not result.zeek_tables
    assert not result.http_analysis
    assert "zeek_log_scrub_failed" in result.warnings
    assert result.capture_metrics["perf"]["stages"]["zeek"]["partial"] is True
    assert not loaded
    assert not any(pathlib.Path(path).exists() for path in logs.values())
    assert not list(pathlib.Path(logs["http.log"]).parent.glob(".zeek-scrub-*"))


def _saved(tmp_path, *, zeek_tables, zeek_log_paths, features, warnings=()):
    from app.contracts.analysis import FinalizationInput, Ja3Evidence
    from app.database.models import Case
    from app.database.repository import CaseRepository
    from app.services.analysis import finalize_analysis

    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    case_id = repo.create_case(Case(title="password"))
    source = FinalizationInput(
        case_id=case_id,
        pcap_path="capture.pcap",
        pcap_hash="c" * 64,
        packet_count=1,
        features=features,
        osint={},
        yara_results=None,
        dns_analysis=None,
        tls_analysis=None,
        beacon_records=[],
        zeek_tables=zeek_tables,
        zeek_log_paths=zeek_log_paths,
        ja3=Ja3Evidence(records=[], summary={}, coverage="not_run"),
        carved_items=[],
        stages_run=["zeek"],
        warnings=list(warnings),
        duration_seconds=1.0,
        report="",
        provenance=None,
        rdns_map={},
    )
    analysis = finalize_analysis(source, repo=repo)
    return repo.get_analysis(analysis.id)


def test_saved_analysis_drops_passwords_from_tables_features_and_raw_logs(tmp_path):
    json_log = tmp_path / "http.log"
    tsv_log = tmp_path / "weird.log"
    untouched = tmp_path / "conn.log"
    json_log.write_text(json.dumps(_http_row(username="", password=JSON_SECRET)) + "\n", encoding="utf-8")
    header = "#fields\tts\tuid\tpassword\n"
    tsv_log.write_text(header + f"1.0\tC1\t{TSV_SECRET}\n", encoding="utf-8")
    untouched.write_text("#fields\tts\tuid\n1.0\tC1\n", encoding="utf-8")
    original = untouched.read_bytes()
    features = {
        "flows": [],
        "artifacts": {"ips": [], "domains": []},
        "http_exfil_rows": [_http_row(username="example-user", password=JSON_SECRET)],
    }
    saved = _saved(
        tmp_path,
        zeek_tables={"http.log": [_http_row(username="", password=JSON_SECRET)]},
        zeek_log_paths={"http.log": str(json_log), "weird.log": str(tsv_log), "conn.log": str(untouched)},
        features=features,
    )

    persisted = json.dumps({"features": saved.features, "artifacts": saved.session_artifacts})
    assert JSON_SECRET not in persisted
    assert TSV_SECRET not in persisted
    assert "password" not in saved.session_artifacts["zeek_tables"]["http.log"][0]
    assert "http_exfil_rows" not in saved.features
    assert JSON_SECRET not in json_log.read_text(encoding="utf-8")
    assert TSV_SECRET not in tsv_log.read_text(encoding="utf-8")
    assert "\t-\n" in tsv_log.read_text(encoding="utf-8")
    assert untouched.read_bytes() == original


def test_llm_record_projection_drops_the_password_column():
    from app.api.queue import _json_safe_records

    frame = pd.DataFrame([_http_row(username="", password=SECRET)])
    records = _json_safe_records(frame)
    assert records[0]["username"] == ""
    assert "password" not in records[0]
    assert SECRET not in json.dumps(records)
    assert redact_zeek_record({"uid": "C1", "password": SECRET}) == {"uid": "C1"}


def test_scrub_leaves_a_log_without_a_password_field_unchanged(tmp_path):
    path = tmp_path / "http.log"
    text = "#fields\tts\turi\n1.0\t/password-reset\n"
    path.write_text(text, encoding="utf-8")
    scrub_password_log(str(path))
    assert path.read_text(encoding="utf-8") == text


def test_raw_scrub_uses_bounded_memory_and_cleans_late_rows(tmp_path):
    path = tmp_path / "http.log"
    ordinary = json.dumps(_http_row(uri="/" + "a" * 2048)) + "\n"
    with path.open("w", encoding="utf-8") as stream:
        for _ in range(4096):
            stream.write(ordinary)
        stream.write(json.dumps(_http_row(password=SECRET)) + "\n")
    assert path.stat().st_size > 8_000_000

    tracemalloc.start()
    try:
        scrub_password_log(str(path))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < 2_000_000
    with path.open(encoding="utf-8") as stream:
        assert next(stream) == ordinary
        last = next(line for line in stream if line != ordinary)
        assert json.loads(last) == _http_row()


def test_tsv_timestamps_drive_periodic_posts_and_notice_order(tmp_path):
    """ASCII fallback leaves every cell as text. Finite numeric strings are timestamps."""
    from app.pipeline.zeek_notice import analyze_notices

    http = tmp_path / "http.log"
    fields = [
        "ts",
        "uid",
        "id.orig_h",
        "id.resp_h",
        "method",
        "host",
        "uri",
        "user_agent",
        "username",
        "password",
        "status_code",
    ]
    rows = []
    for index in range(8):
        rows.append(
            [
                f"{1_700_000_000.0 + index * 60:.6f}",
                f"P{index}",
                "10.1.0.5",
                "93.184.216.34",
                "POST",
                "sync.test",
                "/sync",
                "curl/8.5.0",
                "-",
                "-",
                "200",
            ]
        )
    rows.append(["-", "Bad1", "10.1.0.5", "93.184.216.34", "POST", "sync.test", "/sync", "curl/8.5.0", "-", "-", "200"])
    rows.append(
        ["not-a-time", "Bad2", "10.1.0.5", "93.184.216.34", "POST", "sync.test", "/sync", "curl/8.5.0", "-", "-", "200"]
    )
    rows.append(
        [
            "1700000900.000000",
            "Auth",
            "10.1.0.5",
            "151.101.1.69",
            "GET",
            "login.service.test",
            "/session",
            "curl/8.5.0",
            "(empty)",
            "hunter2",
            "200",
        ]
    )
    lines = ["#separator \\x09", "#fields\t" + "\t".join(fields)]
    lines.extend("\t".join(row) for row in rows)
    http.write_text("\n".join(lines) + "\n", encoding="utf-8")

    http_result = analyze_http(load_zeek_any(str(http)))
    assert len(http_result["periodic_posts"]) == 1
    assert http_result["periodic_posts"][0]["count"] == 8
    assert http_result["periodic_posts"][0]["host"] == "sync.test"
    assert len(http_result["basic_auth"]) == 1
    assert http_result["basic_auth"][0]["username"] == ""
    assert http_result["basic_auth"][0]["password_present"] is True
    assert "hunter2" not in json.dumps(http_result)
    assert all(row["username"] != "-" for row in http_result["basic_auth"])

    notice = tmp_path / "notice.log"
    notice_fields = ["ts", "uid", "note", "src", "dst", "msg"]
    notice_rows = [
        ["1700000100.000000", "Nlater", "Scan::Port_Scan", "198.51.100.8", "93.184.216.34", "later"],
        ["1700000000.500000", "Nearly", "Scan::Port_Scan", "198.51.100.8", "93.184.216.34", "earlier"],
        ["-", "Nunset", "Scan::Port_Scan", "198.51.100.8", "93.184.216.34", "unset"],
        ["garbage", "Nbad", "Scan::Port_Scan", "198.51.100.8", "93.184.216.34", "bad"],
    ]
    notice_lines = ["#separator \\x09", "#fields\t" + "\t".join(notice_fields)]
    notice_lines.extend("\t".join(row) for row in notice_rows)
    notice.write_text("\n".join(notice_lines) + "\n", encoding="utf-8")
    findings = analyze_notices(load_zeek_any(str(notice)))["findings"]
    assert len(findings) == 1
    assert findings[0]["ts"] == 1_700_000_000.5
    assert findings[0]["uid"] == "Nearly"
    assert findings[0]["count"] == 4


def test_raw_scrub_drops_qualified_escaped_and_shadowed_secrets(tmp_path):
    log = tmp_path / "http.log"
    log.write_text(
        '{"uid":"kept","uri":"/password-reset"}\n'
        '{"uid":"redacted","http.password":"one","\\u0070assword":"two","http":{"password":"three"}}\n'
        '{"uid":"duplicate","http":{"password":"hidden"},"http":{}}\n',
        encoding="utf-8",
    )
    scrub_password_log(str(log))

    assert log.read_text().splitlines() == [
        '{"uid":"kept","uri":"/password-reset"}',
        '{"uid":"redacted","http":{}}',
        '{"uid":"duplicate","http":{}}',
    ]


def test_raw_tsv_scrub_uses_each_header_and_redacts_qualified_columns(tmp_path):
    log = tmp_path / "http.log"
    log.write_bytes(b"#fields\tuid\thttp.password\r\nC1\tfirst\r\n#fields\tpassword\tuid\r\nsecond\tC2\r\n")
    scrub_password_log(str(log))

    assert log.read_bytes() == (b"#fields\tuid\thttp.password\r\nC1\t-\r\n#fields\tpassword\tuid\r\n-\tC2\r\n")


@pytest.mark.parametrize("error", [PermissionError, RuntimeError])
def test_scrub_failure_excludes_raw_log_and_table_from_saved_case(monkeypatch, tmp_path, error):
    import app.pipeline.zeek as zeek

    log = tmp_path / "http.log"
    log.write_text(json.dumps(_http_row(username="guest", **{"http.password": SECRET})) + "\n")

    def fail_replace(*args):
        raise error("simulated scrub failure")

    monkeypatch.setattr(zeek.os, "replace", fail_replace)
    saved = _saved(
        tmp_path,
        zeek_tables={"http.log": [_http_row(username="guest", **{"http.password": SECRET})]},
        zeek_log_paths={"http.log": str(log)},
        features={"flows": [], "artifacts": {"ips": [], "domains": []}},
    )
    assert saved.session_artifacts["zeek_log_paths"] == {}
    assert saved.session_artifacts["zeek_tables"] == {}
    assert not log.exists()
    assert "zeek_log_scrub_failed" in saved.session_artifacts["pipeline_warnings"]


def test_http_cap_warning_survives_pipeline_and_saved_analysis(monkeypatch, tmp_path):
    from app.pipeline import runner
    from app.pipeline.http_analysis import MAX_HTTP_FINDINGS, WARNING_HTTP_ANALYSIS_TRUNCATED
    from app.pipeline.progress import CallbackProgress

    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path / "data"))
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"")
    log = tmp_path / "http.log"
    log.write_text(
        "".join(
            json.dumps(_http_row(username="guest", host=f"host-{i}.test")) + "\n" for i in range(MAX_HTTP_FINDINGS + 1)
        )
    )
    monkeypatch.setattr(runner, "run_zeek", lambda *_args, **_kwargs: {"http.log": str(log)})

    result = runner.run_pipeline(
        str(capture),
        "cap-warning",
        runner.PipelineOptions(pre_count=False, do_pyshark=False, do_zeek=True, do_carve=False),
        CallbackProgress(lambda _event: None, total_phases=0),
    )
    assert result.features["coverage"]["zeek"]["http.log"]["analysis_truncated"] is False
    assert WARNING_HTTP_ANALYSIS_TRUNCATED in result.warnings
    assert result.http_analysis["alerts"]["basic_auth_count"] == MAX_HTTP_FINDINGS + 1
    assert len(result.http_analysis["basic_auth"]) == MAX_HTTP_FINDINGS

    saved = _saved(
        tmp_path,
        zeek_tables={},
        zeek_log_paths=result.zeek_log_paths,
        features=result.features,
        warnings=result.warnings,
    )
    assert saved.features["http_analysis"]["caps"] == result.http_analysis["caps"]
    assert WARNING_HTTP_ANALYSIS_TRUNCATED in saved.session_artifacts["pipeline_warnings"]
