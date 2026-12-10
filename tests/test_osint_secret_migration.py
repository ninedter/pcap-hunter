"""Legacy OSINT error strings must not expose provider keys after startup."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.api.routers.cases import get_case
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.web import app as web_app

_LEAKED_ERROR = "Shodan request failed: https://api.shodan.io/shodan/host/8.8.8.8?key=SECRET&format=json"


def _seed_legacy_row(repo: CaseRepository) -> None:
    repo.create_case(Case(id="legacy-osint", title="legacy case"))
    repo.save_analysis(
        Analysis(
            id="legacy-analysis",
            case_id="legacy-osint",
            pcap_path="capture.pcap",
            osint={"shodan": {"8.8.8.8": {"_error": _LEAKED_ERROR, "source": "shodan"}}},
        )
    )
    # Recreate a pre-redaction on-disk blob. Current save_analysis already
    # filters new writes, so legacy fixtures must bypass that write path.
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE analyses SET osint_json=? WHERE id='legacy-analysis'",
            (repo._compress_json({"shodan": {"8.8.8.8": {"_error": _LEAKED_ERROR, "source": "shodan"}}}),),
        )


def test_startup_migrates_legacy_osint_error_blob_once(tmp_path):
    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    _seed_legacy_row(repo)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("PRAGMA user_version=0")  # The pre-migration schema had no version marker.

    migrated = CaseRepository(db_path=str(db_path))
    with closing(migrated._get_conn()) as conn, conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        stored = conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0]
    assert version > 0
    assert b"SECRET" not in migrated._decompress_json(stored)["shodan"]["8.8.8.8"]["_error"].encode()
    assert migrated.get_analysis("legacy-analysis").osint["shodan"]["8.8.8.8"]["source"] == "shodan"

    CaseRepository(db_path=str(db_path))
    with closing(migrated._get_conn()) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == version
        assert conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0] == stored


def test_case_api_read_paths_redact_a_late_unsafe_osint_row(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    _seed_legacy_row(repo)
    # This row is written after the startup migration marker. Read-side protection
    # still has to cover API responses from older or external writers.
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE analyses SET osint_json=? WHERE id='legacy-analysis'",
            (repo._compress_json({"shodan": {"8.8.8.8": {"_error": _LEAKED_ERROR}}}),),
        )

    integration_response = get_case("legacy-osint", _scope=None, repo=repo)
    assert b"SECRET" not in integration_response.body
    assert b"key=" in integration_response.body

    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    client = TestClient(web_app.create_app(), base_url="http://localhost")
    workbench_response = client.get("/api/ui/cases/legacy-osint")
    assert workbench_response.status_code == 200
    assert b"SECRET" not in workbench_response.content


def test_unreadable_legacy_osint_rolls_back_migration(tmp_path):
    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    _seed_legacy_row(repo)
    repo.save_analysis(Analysis(id="zz-corrupt", case_id="legacy-osint", pcap_path="capture.pcap", osint={"ok": True}))
    with closing(repo._get_conn()) as conn, conn:
        original = conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0]
        conn.execute("UPDATE analyses SET osint_json=? WHERE id='zz-corrupt'", (b"invalid-json",))
        conn.execute("PRAGMA user_version=0")

    with pytest.raises(ValueError, match="Stored OSINT data is unreadable"):
        CaseRepository(db_path=str(db_path))

    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0] == original


def test_completed_migration_does_not_wait_for_another_writer(tmp_path, monkeypatch):
    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    writer = repo._get_conn()
    writer.execute("BEGIN IMMEDIATE")
    original_get_conn = CaseRepository._get_conn

    def short_timeout_connection(self):
        conn = sqlite3.connect(str(self._db_path), timeout=0.1)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=100")
        return conn

    monkeypatch.setattr(CaseRepository, "_get_conn", short_timeout_connection)
    try:
        CaseRepository(db_path=str(db_path))
    finally:
        writer.rollback()
        writer.close()
        monkeypatch.setattr(CaseRepository, "_get_conn", original_get_conn)


def test_legacy_redaction_commits_bounded_batches_and_resumes(tmp_path):
    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    repo.create_case(Case(id="large-legacy", title="large legacy table"))
    leaked = repo._compress_json({"_error": _LEAKED_ERROR})
    with closing(repo._get_conn()) as conn, conn:
        conn.executemany(
            "INSERT INTO analyses (id, case_id, pcap_path, osint_json) VALUES (?,?,?,?)",
            [(f"legacy-{index:04}", "large-legacy", "capture.pcap", leaked) for index in range(450)],
        )
        conn.execute("UPDATE analyses SET osint_json=? WHERE id='legacy-0400'", (b"invalid-json",))
        conn.execute("PRAGMA user_version=0")

    with pytest.raises(ValueError, match="Stored OSINT data is unreadable"):
        CaseRepository(db_path=str(db_path))

    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert conn.execute("SELECT last_rowid FROM osint_redaction_progress").fetchone()[0] == 400
        first = repo._decompress_json(
            conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-0000'").fetchone()[0]
        )
        assert "SECRET" not in first["_error"]
        conn.execute("UPDATE analyses SET osint_json=? WHERE id='legacy-0400'", (leaked,))

    CaseRepository(db_path=str(db_path))
    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 9
        assert conn.execute("SELECT last_rowid FROM osint_redaction_progress").fetchone()[0] == 450
        rows = conn.execute("SELECT osint_json FROM analyses").fetchall()
    assert len(rows) == 450
    assert all("SECRET" not in repo._decompress_json(row[0])["_error"] for row in rows)


def test_legacy_redaction_allows_writer_while_processing_blob(tmp_path, monkeypatch):
    from app.database import repository

    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    _seed_legacy_row(repo)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("PRAGMA user_version=0")

    original_redact = repository._redact_stored_osint
    wrote = False

    def redact_with_writer(value):
        nonlocal wrote
        if not wrote:
            wrote = True
            with closing(sqlite3.connect(str(db_path), timeout=0.1)) as writer, writer:
                writer.execute("UPDATE cases SET title='concurrent writer' WHERE id='legacy-osint'")
        return original_redact(value)

    monkeypatch.setattr(repository, "_redact_stored_osint", redact_with_writer)
    CaseRepository(db_path=str(db_path))
    assert wrote
    assert repo.get_case("legacy-osint").title == "concurrent writer"


def test_legacy_redaction_retries_blob_changed_during_processing(tmp_path, monkeypatch):
    from app.database import repository

    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    repo.create_case(Case(id="race", title="changed osint"))
    repo.save_analysis(Analysis(id="race-analysis", case_id="race", pcap_path="capture.pcap", osint={"_error": "safe"}))
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("PRAGMA user_version=0")

    original_redact = repository._redact_stored_osint
    replaced = False

    def replace_blob_while_processing(value):
        nonlocal replaced
        if not replaced:
            replaced = True
            with closing(sqlite3.connect(str(db_path), timeout=0.1)) as writer, writer:
                writer.execute(
                    "UPDATE analyses SET osint_json=? WHERE id='race-analysis'",
                    (repo._compress_json({"_error": _LEAKED_ERROR}),),
                )
        return original_redact(value)

    monkeypatch.setattr(repository, "_redact_stored_osint", replace_blob_while_processing)
    CaseRepository(db_path=str(db_path))
    with closing(repo._get_conn()) as conn, conn:
        stored = repo._decompress_json(
            conn.execute("SELECT osint_json FROM analyses WHERE id='race-analysis'").fetchone()[0]
        )
    assert replaced
    assert "SECRET" not in stored["_error"]


@pytest.mark.parametrize("update_existing", [False, True])
def test_save_analysis_redacts_osint_before_storing_it(tmp_path, update_existing):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    repo.create_case(Case(id="save-osint", title="save osint"))
    analysis = Analysis(id="save-osint-analysis", case_id="save-osint", pcap_path="capture.pcap")
    if update_existing:
        repo.save_analysis(analysis)
    repo.save_analysis(replace(analysis, osint={"provider": {"_error": _LEAKED_ERROR}}))

    with closing(repo._get_conn()) as conn, conn:
        blob = conn.execute("SELECT osint_json FROM analyses WHERE id=?", (analysis.id,)).fetchone()[0]
    stored = repo._decompress_json(blob)
    assert "SECRET" not in stored["provider"]["_error"]
    assert "key=" in stored["provider"]["_error"]


def test_migration_cannot_leave_new_osint_behind_its_rowid_cursor(tmp_path, monkeypatch):
    from app.database import repository

    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    repo.create_case(Case(id="interleaved", title="migration interleaving"))
    early = Analysis(id="early-null", case_id="interleaved", pcap_path="capture.pcap")
    repo.save_analysis(early)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "INSERT INTO analyses (id, case_id, pcap_path, osint_json) VALUES (?,?,?,?)",
            (
                "later-legacy",
                "interleaved",
                "capture.pcap",
                repo._compress_json({"marker": "later", "_error": _LEAKED_ERROR}),
            ),
        )
        conn.execute("PRAGMA user_version=0")
        assert (
            conn.execute("SELECT rowid FROM analyses WHERE id='early-null'").fetchone()[0]
            < conn.execute("SELECT rowid FROM analyses WHERE id='later-legacy'").fetchone()[0]
        )

    original_redact = repository._redact_stored_osint
    interleaved = False

    def save_while_later_row_is_processed(value):
        nonlocal interleaved
        if isinstance(value, dict) and value.get("marker") == "later" and not interleaved:
            interleaved = True
            repo.save_analysis(replace(early, osint={"_error": _LEAKED_ERROR}))
        return original_redact(value)

    monkeypatch.setattr(repository, "_redact_stored_osint", save_while_later_row_is_processed)
    CaseRepository(db_path=str(db_path))

    with closing(repo._get_conn()) as conn, conn:
        blob = conn.execute("SELECT osint_json FROM analyses WHERE id='early-null'").fetchone()[0]
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    assert interleaved
    assert version == 9
    assert blob is not None
    assert "SECRET" not in repo._decompress_json(blob)["_error"]
