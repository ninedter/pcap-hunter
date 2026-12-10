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
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_repo
from app.api.routers.cases import case_payload
from app.contracts.ui import UiCaseDetail, UiCaseSummary
from app.database.models import Analysis, Case, Job
from app.database.repository import CaseRepository
from app.web import app as web_app
from app.web.state import ui_time

FIXTURE = Path(__file__).parent / "fixtures" / "case_time_zone.json"
# The moments from the docs stack report: the case was updated two seconds before the analysis was saved.
UPDATED = datetime(2026, 12, 10, 19, 21, 52, 123456, tzinfo=UTC)
NOTED = datetime(2026, 12, 10, 19, 22, 30, tzinfo=UTC)
ANALYZED = datetime(2026, 12, 10, 19, 21, 54, 456789, tzinfo=UTC)
# POSIX TZ rule strings, which libc reads without a time-zone database: the Linux test image has no
# /usr/share/zoneinfo, so a name like "Asia/Taipei" would silently leave the process on UTC there.
UTC_ZONE = "UTC0"
TAIPEI = "CST-8"  # Asia/Taipei: UTC+8 all year
NEW_YORK = "EST5EDT,M3.2.0,M11.1.0"  # America/New_York: DST from the 2nd Sunday of March to the 1st of November
ZONES = (UTC_ZONE, TAIPEI, NEW_YORK)
# ``time.timezone`` (seconds west of UTC, outside DST) each zone must give once applied.
STANDARD_OFFSET = {UTC_ZONE: 0, TAIPEI: -8 * 3600, NEW_YORK: 5 * 3600}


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
        assert time.timezone == STANDARD_OFFSET[name], f"TZ={name!r} did not take effect: {time.tzname}"

    yield apply
    if original is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = original
    time.tzset()


def _client(monkeypatch, repo: CaseRepository) -> TestClient:
    """The workbench app serving ``repo``."""
    monkeypatch.setattr(web_app, "get_repo", lambda: repo)
    app = web_app.create_app()
    app.dependency_overrides[get_repo] = lambda: repo
    return TestClient(app, base_url="http://localhost")


def _ui_case(client: TestClient, case_id: str) -> tuple[dict, dict]:
    """The case's bootstrap ``cases`` row and its ``/api/ui/cases/{id}`` detail, both read over HTTP."""
    bootstrap = client.get("/api/ui/bootstrap")
    assert bootstrap.status_code == 200
    row = next(item for item in bootstrap.json()["cases"] if item["id"] == case_id)
    UiCaseSummary.model_validate(row)
    detail = client.get(f"/api/ui/cases/{case_id}")
    assert detail.status_code == 200
    UiCaseDetail.model_validate(detail.json())
    return row, detail.json()


def _assert_detail_matches_row(row: dict, detail: dict) -> None:
    """The UI case detail names every time exactly as the bootstrap row does."""
    assert (detail["created_at"], detail["updated_at"]) == (row["created_at"], row["updated_at"])
    assert [(n["created_at"], n["updated_at"]) for n in detail["notes"]] == [
        (n["created_at"], n["updated_at"]) for n in row["notes"]
    ]
    assert [a["analyzed_at"] for a in detail["analyses"]] == [a["analyzed_at"] for a in row["analyses"]]


def _local(moment: datetime) -> str:
    """``moment`` as the naive local wall-clock text ``datetime.now().isoformat()`` stores."""
    return moment.astimezone().replace(tzinfo=None).isoformat()


def _case_row(tmp_path: Path, zone: str, monkeypatch) -> tuple[dict, dict, dict]:
    """One case written and read by a server in ``zone``: bootstrap row, UI detail and v1 detail payload."""
    repo = CaseRepository(str(tmp_path / f"cases-{ZONES.index(zone)}.db"))
    repo.create_case(Case(id="case-tz", title="Sample case", tags=["dns"]))
    repo.save_analysis(
        Analysis(id="analysis-tz", case_id="case-tz", pcap_path="/data/sample.pcap", analyzed_at=ANALYZED)
    )
    note_id = repo.add_note("case-tz", "Beacon interval confirmed in Zeek conn.log.")
    # Pin the stored text to what the server writes at these moments: naive local wall-clock time.
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "UPDATE cases SET created_at=?, updated_at=? WHERE id=?", (_local(UPDATED), _local(UPDATED), "case-tz")
        )
        conn.execute("UPDATE notes SET created_at=? WHERE id=?", (_local(NOTED), note_id))
        conn.commit()
        stored = conn.execute("SELECT updated_at FROM cases WHERE id='case-tz'").fetchone()[0]
    assert "+" not in stored and not stored.endswith("Z"), "the stored case time stays naive local text"
    row, detail = _ui_case(_client(monkeypatch, repo), "case-tz")
    return row, detail, case_payload(repo.get_case("case-tz"))


def test_case_note_and_analysis_times_are_utc_with_offset_in_every_server_zone(tmp_path, set_zone, monkeypatch):
    rows, details = {}, {}
    for zone in ZONES:
        set_zone(zone)
        rows[zone], details[zone], v1 = _case_row(tmp_path, zone, monkeypatch)
        # The Integrations API v1 case detail keeps the stored text (documented contract).
        assert v1["updated_at"] == _local(UPDATED) and v1["notes"][0]["created_at"] == _local(NOTED), zone

    row = rows[UTC_ZONE]
    assert row["created_at"] == row["updated_at"] == "2026-12-10T19:21:52.123456+00:00"
    assert row["notes"][0]["created_at"] == "2026-12-10T19:22:30+00:00"
    assert row["analyses"][0]["analyzed_at"] == "2026-12-10T19:21:54.456789+00:00"
    # A server writing and reading in another zone names the same instants, in both UI routes.
    for zone in ZONES:
        assert rows[zone] == row, zone
        _assert_detail_matches_row(row, details[zone])

    expected = json.loads(FIXTURE.read_text()) if FIXTURE.exists() else None
    if os.environ.get("UPDATE_CASE_TIME_ZONE"):
        FIXTURE.write_text(json.dumps(row, indent=2, ensure_ascii=False) + "\n")
        expected = row
    assert row == expected, "regenerate with UPDATE_CASE_TIME_ZONE=1 after an intended change"


def test_legacy_naive_analysis_time_reads_as_the_server_local_time_it_was_written_in(tmp_path, set_zone, monkeypatch):
    set_zone(TAIPEI)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="legacy", title="Legacy analysis"))
    repo.save_analysis(Analysis(id="old", case_id="legacy", analyzed_at=datetime(2026, 10, 1, 9, 30)))
    row, detail = _ui_case(_client(monkeypatch, repo), "legacy")
    assert row["analyses"][0]["analyzed_at"] == "2026-10-01T01:30:00+00:00"
    _assert_detail_matches_row(row, detail)


@pytest.mark.parametrize(
    "stored",
    [
        "0001-01-01T00:00:00",  # naive: New York's offset would move it before year 1
        "0001-01-01T00:30:00+01:00",  # carries an offset; UTC would also be before year 1
    ],
)
def test_a_time_that_cannot_be_converted_is_sent_unchanged_and_never_fails_the_request(
    tmp_path, set_zone, monkeypatch, stored
):
    set_zone(NEW_YORK)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="edge", title="Boundary row"))
    repo.add_note("edge", "boundary note")
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE cases SET created_at=?, updated_at=? WHERE id='edge'", (stored, stored))
        conn.execute("UPDATE notes SET created_at=? WHERE case_id='edge'", (stored,))
        conn.commit()
    row, detail = _ui_case(_client(monkeypatch, repo), "edge")
    assert row["created_at"] == row["updated_at"] == row["notes"][0]["created_at"] == stored
    _assert_detail_matches_row(row, detail)


def test_an_offset_is_never_rewritten_and_unreadable_text_is_kept():
    assert ui_time("2026-12-11T03:21:54+08:00") == "2026-12-11T03:21:54+08:00"
    assert ui_time(datetime.fromisoformat("2026-12-11T03:21:54+08:00")) == "2026-12-11T03:21:54+08:00"
    assert ui_time("not a time") == "not a time"
    assert ui_time(None) is None


def test_the_repeated_dst_hour_reads_as_its_first_occurrence(set_zone):
    """Documented limit: both 05:30Z and 06:30Z were stored as 01:30 on New York's 2026 fall-back night."""
    set_zone(NEW_YORK)
    first, second = datetime(2026, 11, 1, 5, 30, tzinfo=UTC), datetime(2026, 11, 1, 6, 30, tzinfo=UTC)
    assert _local(first) == _local(second) == "2026-11-01T01:30:00"
    assert ui_time(_local(second)) == "2026-11-01T05:30:00+00:00"
    # An hour either side is unambiguous.
    assert ui_time("2026-11-01T00:30:00") == "2026-11-01T04:30:00+00:00"
    assert ui_time("2026-11-01T02:30:00") == "2026-11-01T07:30:00+00:00"


def test_job_submission_time_reaches_the_ui_in_utc(tmp_path, set_zone, monkeypatch):
    set_zone(TAIPEI)
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case-job", title="capture.pcap"))
    repo.create_job(Job(id="job-1", case_id="case-job", pcap_path="/data/capture.pcap"))
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("UPDATE jobs SET submitted_at='2026-12-11T03:21:50' WHERE id='job-1'")
        conn.commit()
    client = _client(monkeypatch, repo)
    for payload in (client.get("/api/ui/jobs").json(), client.get("/api/ui/bootstrap").json()):
        job = next(item for item in payload["jobs"] if item["id"] == "job-1")
        assert job["submitted_at"] == "2026-12-10T19:21:50+00:00"
