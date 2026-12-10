"""Case times in the workbench payload carry their UTC offset, shared with ``web/tests-unit/case-time-zone.test.jsx``.

Case ``created_at``/``updated_at`` and note times are stored as naive ``datetime.now()`` wall-clock time in
the server's zone; analysis ``analyzed_at`` is stored in UTC with its offset. The Docker image runs in UTC,
so a browser in another zone read the naive case time as its own local time and showed the case header
hours away from the analysis row for the same moment. The bootstrap ``cases`` rows must name every
instant in UTC with its offset, whatever zone the server writes and reads in.

``tests/fixtures/case_time_zone.json`` holds the row the real repository and state builder give for one
case; the web test renders it under ``Asia/Taipei``. Set ``UPDATE_CASE_TIME_ZONE=1`` to rewrite it after
an intended backend change.
"""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.contracts.ui import UiCaseSummary
from app.database.models import Analysis, Case
from app.database.repository import CaseRepository
from app.web.state import build_workbench_state

FIXTURE = Path(__file__).parent / "fixtures" / "case_time_zone.json"
# The moments from the docs stack report: the case was updated two seconds before the analysis was saved.
UPDATED = datetime(2026, 12, 10, 19, 21, 52, 123456, tzinfo=UTC)
NOTED = datetime(2026, 12, 10, 19, 22, 30, tzinfo=UTC)
ANALYZED = datetime(2026, 12, 10, 19, 21, 54, 456789, tzinfo=UTC)
ZONES = ("UTC", "Asia/Taipei", "America/New_York")


@pytest.fixture(autouse=True)
def isolated_workbench_settings(tmp_path, monkeypatch):
    from app.utils.config_manager import ConfigManager

    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CONFIG_KEY_FILE", raising=False)
    manager = ConfigManager(tmp_path / "settings.json")
    monkeypatch.setattr("app.web.state.get_config_manager", lambda: manager)


@pytest.fixture
def set_zone():
    """Switch this process's local time zone; the original is restored afterwards."""
    if not hasattr(time, "tzset"):
        pytest.skip("time.tzset is POSIX-only")
    original = os.environ.get("TZ")

    def apply(name: str) -> None:
        os.environ["TZ"] = name
        time.tzset()

    yield apply
    if original is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = original
    time.tzset()


def _local(moment: datetime) -> str:
    """``moment`` as the naive local wall-clock text ``datetime.now().isoformat()`` stores."""
    return moment.astimezone().replace(tzinfo=None).isoformat()


def _case_row(tmp_path: Path, zone: str) -> dict:
    """The bootstrap ``cases`` row for one case, written and read by a server running in ``zone``."""
    repo = CaseRepository(str(tmp_path / f"cases-{zone.replace('/', '-')}.db"))
    repo.create_case(Case(id="case-tz", title="Sample case", tags=["dns"]))
    repo.save_analysis(
        Analysis(id="analysis-tz", case_id="case-tz", pcap_path="/data/sample.pcap", analyzed_at=ANALYZED)
    )
    note_id = repo.add_note("case-tz", "Beacon interval confirmed in Zeek conn.log.")
    # Pin the stored text to what the server writes at these moments: naive local wall-clock time.
    with repo._get_conn() as conn:
        conn.execute(
            "UPDATE cases SET created_at=?, updated_at=? WHERE id=?", (_local(UPDATED), _local(UPDATED), "case-tz")
        )
        conn.execute("UPDATE notes SET created_at=? WHERE id=?", (_local(NOTED), note_id))
        conn.commit()
        stored = conn.execute("SELECT updated_at FROM cases WHERE id='case-tz'").fetchone()[0]
    assert "+" not in stored and not stored.endswith("Z"), "the stored case time stays naive local text"
    row = next(item for item in build_workbench_state(repo)["cases"] if item["id"] == "case-tz")
    UiCaseSummary.model_validate(row)
    return row


def test_case_note_and_analysis_times_are_utc_with_offset_in_every_server_zone(tmp_path, set_zone):
    rows = {}
    for zone in ZONES:
        set_zone(zone)
        rows[zone] = _case_row(tmp_path, zone)

    row = rows["UTC"]
    assert row["created_at"] == row["updated_at"] == "2026-12-10T19:21:52.123456+00:00"
    assert row["notes"][0]["created_at"] == "2026-12-10T19:22:30+00:00"
    assert row["analyses"][0]["analyzed_at"] == "2026-12-10T19:21:54.456789+00:00"
    # A server writing and reading in another zone names the same instants.
    for zone in ZONES[1:]:
        assert rows[zone] == row, zone

    expected = json.loads(FIXTURE.read_text()) if FIXTURE.exists() else None
    if os.environ.get("UPDATE_CASE_TIME_ZONE"):
        FIXTURE.write_text(json.dumps(row, indent=2, ensure_ascii=False) + "\n")
        expected = row
    assert row == expected, "regenerate with UPDATE_CASE_TIME_ZONE=1 after an intended change"


def test_legacy_naive_analysis_time_reads_as_the_server_local_time_it_was_written_in(tmp_path, set_zone):
    set_zone("Asia/Taipei")
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="legacy", title="Legacy analysis"))
    repo.save_analysis(Analysis(id="old", case_id="legacy", analyzed_at=datetime(2026, 10, 1, 9, 30)))
    row = next(item for item in build_workbench_state(repo)["cases"] if item["id"] == "legacy")
    assert row["analyses"][0]["analyzed_at"] == "2026-10-01T01:30:00+00:00"
