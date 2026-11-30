"""Legacy OSINT error strings must not expose provider keys after startup."""

from __future__ import annotations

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


def test_startup_migrates_legacy_osint_error_blob_once(tmp_path):
    db_path = tmp_path / "cases.db"
    repo = CaseRepository(db_path=str(db_path))
    _seed_legacy_row(repo)
    with repo._get_conn() as conn:
        conn.execute("PRAGMA user_version=0")  # The pre-migration schema had no version marker.

    migrated = CaseRepository(db_path=str(db_path))
    with migrated._get_conn() as conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        stored = conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0]
    assert version > 0
    assert b"SECRET" not in migrated._decompress_json(stored)["shodan"]["8.8.8.8"]["_error"].encode()
    assert migrated.get_analysis("legacy-analysis").osint["shodan"]["8.8.8.8"]["source"] == "shodan"

    CaseRepository(db_path=str(db_path))
    with migrated._get_conn() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == version
        assert conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0] == stored


def test_case_api_read_paths_redact_a_late_unsafe_osint_row(tmp_path, monkeypatch):
    repo = CaseRepository(db_path=str(tmp_path / "cases.db"))
    _seed_legacy_row(repo)
    # This row is written after the startup migration marker. Read-side protection
    # still has to cover API responses from older or external writers.
    with repo._get_conn() as conn:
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
    with repo._get_conn() as conn:
        original = conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0]
        conn.execute("UPDATE analyses SET osint_json=? WHERE id='zz-corrupt'", (b"invalid-json",))
        conn.execute("PRAGMA user_version=0")

    with pytest.raises(ValueError, match="Stored OSINT data is unreadable"):
        CaseRepository(db_path=str(db_path))

    with repo._get_conn() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert conn.execute("SELECT osint_json FROM analyses WHERE id='legacy-analysis'").fetchone()[0] == original
