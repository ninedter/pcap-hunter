"""STIX escaping, UTC timestamps, cursor validation and instant-based ``since`` for the IOC feed."""

from __future__ import annotations

import uuid
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.api.routers.iocs import _row_to_stix_pattern, _stix_timestamp, _to_stix_bundle
from app.database.models import IOC, Analysis, Case, IOCType, Severity

FEED = {"Authorization": "Bearer FEED"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "MAIN")
    monkeypatch.setenv("PCAP_HUNTER_FEED_KEY", "FEED")
    monkeypatch.setenv("PCAP_HUNTER_API_DB_PATH", str(tmp_path / "t.db"))
    from app.api.deps import get_queue, get_repo, get_settings

    for getter in (get_settings, get_repo, get_queue):
        getter.cache_clear()
    from app.api.app import create_app

    yield TestClient(create_app())
    for getter in (get_settings, get_repo, get_queue):
        getter.cache_clear()


def _seed(analyzed_at: datetime, value: str, ioc_type: IOCType = IOCType.DOMAIN) -> None:
    from app.api.deps import get_repo

    repo = get_repo()
    if repo.get_case("case0001") is None:
        repo.create_case(Case(id="case0001", title="t", severity=Severity.HIGH))
    repo.save_analysis(
        Analysis(
            case_id="case0001",
            pcap_path="/tmp/x.pcap",
            analyzed_at=analyzed_at,
            iocs=[IOC(ioc_type=ioc_type, value=value, severity=Severity.HIGH)],
        )
    )


def test_stix_pattern_escapes_backslash_before_quote():
    row = {"type": "url", "value": "http://x/a\\b'c"}
    assert _row_to_stix_pattern(row) == "[url:value = 'http://x/a\\\\b\\'c']"


def test_stix_pattern_value_ending_in_backslash_cannot_close_the_literal():
    # Unescaped, the trailing backslash would escape the closing quote and let
    # the rest of an attacker-chosen value extend the pattern.
    pattern = _row_to_stix_pattern({"type": "domain", "value": "evil.example\\"})
    assert pattern == "[domain-name:value = 'evil.example\\\\']"
    inner = pattern[len("[domain-name:value = '") : -len("']")]
    assert inner.count("\\") % 2 == 0


def test_stix_pattern_plain_values_are_unchanged():
    assert _row_to_stix_pattern({"type": "ip", "value": "1.2.3.4"}) == "[ipv4-addr:value = '1.2.3.4']"
    assert _row_to_stix_pattern({"type": "ja3", "value": "x"}) is None


def test_stix_timestamps_are_utc_z_for_aware_and_legacy_naive_rows():
    assert _stix_timestamp("2026-08-01T10:00:00.123456+08:00") == "2026-08-01T02:00:00.123Z"
    assert _stix_timestamp("2026-08-01T02:00:00Z") == "2026-08-01T02:00:00.000Z"
    # Legacy rows were written by naive datetime.now(): local time.
    local = datetime(2026, 8, 1, 10, 0, 0)
    expected = local.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    assert _stix_timestamp(local.isoformat()) == expected
    assert _stix_timestamp(None) == "1970-01-01T00:00:00.000Z"
    assert _stix_timestamp("garbage") == "1970-01-01T00:00:00.000Z"


def test_stix_bundle_timestamps_and_modified_not_before_created():
    bundle = _to_stix_bundle(
        [
            {
                "type": "ip",
                "value": "1.2.3.4",
                # Text order disagrees with time order across the two stored forms.
                "first_seen": "2026-08-01T09:00:00+00:00",
                "last_seen": "2026-08-01T08:00:00+00:00",
            }
        ]
    )
    indicator = bundle["objects"][0]
    for field in ("created", "modified", "valid_from"):
        assert indicator[field].endswith("Z") and len(indicator[field]) == 24
    assert indicator["modified"] >= indicator["created"]


def test_stix_endpoint_emits_normalised_timestamps(client):
    _seed(datetime(2026, 4, 27, 12, 0, tzinfo=timezone(timedelta(hours=8))), "evil.example")

    response = client.get("/api/v1/iocs.stix", headers=FEED)

    assert response.status_code == 200
    indicator = response.json()["objects"][0]
    assert indicator["created"] == indicator["valid_from"] == "2026-04-27T04:00:00.000Z"


@pytest.mark.parametrize("path", ["/api/v1/iocs.json", "/api/v1/iocs.csv", "/api/v1/iocs.stix", "/api/v1/iocs/stix"])
@pytest.mark.parametrize("cursor", ["abc", "-1", "1.5", "0x10", "１２"])
def test_invalid_cursor_is_rejected_with_422(client, path, cursor):
    response = client.get(path, params={"cursor": cursor}, headers=FEED)
    assert response.status_code == 422
    assert response.json()["code"] == "invalid_cursor"


def test_legacy_numeric_cursor_still_pages(client):
    for index in range(3):
        _seed(datetime(2026, 4, 27, 12, index, tzinfo=UTC), f"d{index}.example")

    first = client.get("/api/v1/iocs.json", params={"limit": 2}, headers=FEED).json()
    assert first["next_cursor"].startswith("v2.")
    response = client.get("/api/v1/iocs.json", params={"limit": 2, "cursor": "2"}, headers=FEED)
    assert response.status_code == 200
    second = response.json()
    assert [row["value"] for row in first["iocs"] + second["iocs"]] == ["d2.example", "d1.example", "d0.example"]
    assert second["next_cursor"] is None


@pytest.mark.parametrize("since", ["yesterday", "2026-99-99", "12345"])
def test_unparseable_since_is_rejected_with_422(client, since):
    response = client.get("/api/v1/iocs.json", params={"since": since}, headers=FEED)
    assert response.status_code == 422
    assert response.json()["code"] == "invalid_since"


def test_since_compares_instants_across_naive_and_offset_rows(client):
    cutoff = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)
    # Aware row one hour BEFORE the cutoff, written with a +14:00 offset: as
    # text ("2026-08-02T01:00...") it sorts after the cutoff and used to leak in.
    _seed((cutoff - timedelta(hours=1)).astimezone(timezone(timedelta(hours=14))), "before-aware.example")
    # Aware row one hour AFTER the cutoff, written with a -12:00 offset: as
    # text ("2026-08-01T01:00...") it sorts before the cutoff and used to be dropped.
    _seed((cutoff + timedelta(hours=1)).astimezone(timezone(timedelta(hours=-12))), "after-aware.example")
    # Legacy naive rows hold local time.
    _seed((cutoff - timedelta(hours=1)).astimezone().replace(tzinfo=None), "before-legacy.example")
    _seed((cutoff + timedelta(hours=1)).astimezone().replace(tzinfo=None), "after-legacy.example")

    # No offset keeps its documented meaning: server-local time.
    local_form = cutoff.astimezone().replace(tzinfo=None).isoformat()
    for since in ("2026-08-01T12:00:00Z", "2026-08-01T20:00:00+08:00", local_form):
        rows = client.get("/api/v1/iocs.json", params={"since": since}, headers=FEED).json()["iocs"]
        assert {row["value"] for row in rows} == {"after-aware.example", "after-legacy.example"}, since


def test_query_iocs_rejects_a_bad_since_instead_of_ignoring_it(client):
    from app.api.deps import get_repo
    from app.api.feed import IOCFilter, query_iocs

    with pytest.raises(ValueError):
        query_iocs(get_repo(), IOCFilter(since="not-a-date"))


def test_cursor_keeps_original_page_membership_during_inserts(client):
    at = datetime(2026, 4, 27, tzinfo=UTC)
    _seed(at, "tie.example", IOCType.DOMAIN)
    _seed(at, "tie.example", IOCType.URL)
    _seed(at, "z.example")
    url = "/api/v1/iocs.json"
    first = client.get(url, params={"limit": 1}, headers=FEED).json()
    _seed(at + timedelta(days=1), "new.example")
    _seed(at + timedelta(days=1), "z.example")
    _seed(at - timedelta(days=1), "backdated.example")
    cursor = first["next_cursor"]
    seen = first["iocs"]
    while cursor:
        response = client.get(url, params={"limit": 1, "cursor": cursor}, headers=FEED)
        assert response.status_code == 200
        page = response.json()
        seen += page["iocs"]
        cursor = page["next_cursor"]
    assert [(row["type"], row["value"]) for row in seen] == [
        ("domain", "tie.example"),
        ("url", "tie.example"),
        ("domain", "z.example"),
    ]
    assert seen[-1]["last_seen"] == at.isoformat()
    cursor = first["next_cursor"]
    for params in ({"cursor": cursor + "x"}, {"cursor": cursor, "min_score": 50}):
        assert client.get(url, params=params, headers=FEED).json()["code"] == "invalid_cursor"


def test_sighting_interval_and_cursor_follow_utc_instants(client):
    """09:00+08 is 01:00Z and sorts before 02:00Z, even though its text is greater."""
    early = datetime(2026, 1, 1, 9, 0, tzinfo=timezone(timedelta(hours=8)))
    later = datetime(2026, 1, 1, 2, 0, tzinfo=UTC)
    _seed(early, "mixed.example")
    _seed(later, "mixed.example")
    _seed(early, "early.example")
    _seed(later, "later.example")

    rows = client.get("/api/v1/iocs.json", headers=FEED).json()["iocs"]
    mixed = next(row for row in rows if row["value"] == "mixed.example")
    assert mixed["first_seen"] == early.isoformat()
    assert mixed["last_seen"] == later.isoformat()

    first = client.get("/api/v1/iocs.json", params={"limit": 1, "type": "domain"}, headers=FEED).json()
    # later.example and mixed.example share the later instant; value order is the tie-break.
    assert [row["value"] for row in first["iocs"]] == ["later.example"]
    assert first["next_cursor"].startswith("v2.")
    second = client.get(
        "/api/v1/iocs.json",
        params={"limit": 1, "type": "domain", "cursor": first["next_cursor"]},
        headers=FEED,
    )
    assert second.status_code == 200
    assert second.json()["iocs"][0]["value"] == "mixed.example"
    assert client.get("/api/v1/iocs.json", params={"cursor": "v1.obsolete"}, headers=FEED).status_code == 422


def test_last_modified_uses_the_newest_instant_not_the_greatest_text(client):
    from email.utils import parsedate_to_datetime

    from app.api.routers.iocs import _last_modified

    early = "2026-01-01T09:00:00+08:00"  # 01:00Z, but greater as text
    later = "2026-01-01T02:00:00+00:00"
    assert _last_modified([{"last_seen": early}, {"last_seen": later}]) == later

    _seed(datetime.fromisoformat(early), "text-greater.example")
    _seed(datetime.fromisoformat(later), "instant-greater.example")
    response = client.get("/api/v1/iocs.json", headers=FEED)
    assert parsedate_to_datetime(response.headers["Last-Modified"]) == datetime.fromisoformat(later)


def test_case_tag_commas_survive_json_and_csv(client):
    import csv

    from app.api.deps import get_repo

    repo = get_repo()
    repo.create_case(Case(id="tagged", title="Tagged", tags=["triage, west"]))
    repo.save_analysis(
        Analysis(
            case_id="tagged",
            pcap_path="/tmp/tagged.pcap",
            analyzed_at=datetime(2026, 1, 1, tzinfo=UTC),
            iocs=[IOC(ioc_type=IOCType.DOMAIN, value="tagged.example", severity=Severity.HIGH)],
        )
    )

    row = next(
        item
        for item in client.get("/api/v1/iocs.json", headers=FEED).json()["iocs"]
        if item["value"] == "tagged.example"
    )
    assert row["tags"] == ["triage, west"]
    table = list(csv.reader(client.get("/api/v1/iocs.csv", headers=FEED).text.splitlines()))
    header = table[0]
    tagged = next(record for record in table[1:] if record[header.index("value")] == "tagged.example")
    assert tagged[header.index("tags")] == "triage, west"


def test_stix_patterns_distinguish_ip_version_and_hash_algorithm():
    assert _row_to_stix_pattern({"type": "ip", "value": "2001:db8::1"}) == "[ipv6-addr:value = '2001:db8::1']"
    assert _row_to_stix_pattern({"type": "ip", "value": "not-an-ip"}) is None
    assert _row_to_stix_pattern({"type": "hash", "value": "ab" * 16}) == "[file:hashes.MD5 = '" + "ab" * 16 + "']"
    assert _row_to_stix_pattern({"type": "hash", "value": "ab" * 20}) == "[file:hashes.'SHA-1' = '" + "ab" * 20 + "']"
    assert _row_to_stix_pattern({"type": "hash", "value": "cd" * 32}) == "[file:hashes.'SHA-256' = '" + "cd" * 32 + "']"
    assert _row_to_stix_pattern({"type": "hash", "value": "ef" * 64}) == "[file:hashes.'SHA-512' = '" + "ef" * 64 + "']"
    assert _row_to_stix_pattern({"type": "hash", "value": "zz" * 32}) is None
    assert _row_to_stix_pattern({"type": "hash", "value": "abc"}) is None


def test_ordinary_observation_is_not_a_malicious_stix_indicator(client):
    from app.api.deps import get_repo

    repo = get_repo()
    repo.create_case(Case(id="observed", title="Observed"))
    repo.save_analysis(
        Analysis(
            case_id="observed",
            pcap_path="/tmp/observed.pcap",
            iocs=[IOC(ioc_type=IOCType.IP, value="203.0.113.10")],
        )
    )
    bundle = client.get("/api/v1/iocs.stix", headers=FEED).json()
    indicator = next(obj for obj in bundle["objects"] if "203.0.113.10" in obj["pattern"])
    assert indicator["labels"] == ["anomalous-activity"]
    assert "medium" in indicator["description"]

    high = _to_stix_bundle(
        [
            {
                "type": "domain",
                "value": "bad.example",
                "severity": "high",
                "score": 75,
                "first_seen": "2026-01-01T00:00:00+00:00",
                "last_seen": "2026-01-01T00:00:00+00:00",
            }
        ]
    )["objects"][0]
    assert high["labels"] == ["malicious-activity"]
    low = _to_stix_bundle(
        [
            {
                "type": "domain",
                "value": "quiet.example",
                "severity": "low",
                "score": 25,
                "first_seen": "2026-01-01T00:00:00+00:00",
                "last_seen": "2026-01-01T00:00:00+00:00",
            }
        ]
    )["objects"][0]
    assert low["labels"] == ["benign"]


def test_unchanged_stix_page_matches_its_etag(client):
    empty_a = client.get("/api/v1/iocs.stix", headers=FEED)
    empty_b = client.get("/api/v1/iocs.stix", headers=FEED)
    assert empty_a.status_code == 200
    assert empty_a.content == empty_b.content
    assert empty_a.headers["ETag"] == empty_b.headers["ETag"]
    not_modified = client.get(
        "/api/v1/iocs.stix",
        headers={**FEED, "If-None-Match": empty_a.headers["ETag"]},
    )
    assert not_modified.status_code == 304
    assert not_modified.content == b""

    _seed(datetime(2026, 4, 27, tzinfo=UTC), "stable.example")
    first = client.get("/api/v1/iocs.stix", headers=FEED)
    second = client.get("/api/v1/iocs.stix", headers=FEED)
    assert first.content == second.content
    cached = client.get(
        "/api/v1/iocs.stix",
        headers={**FEED, "If-None-Match": first.headers["ETag"]},
    )
    assert cached.status_code == 304
    assert _to_stix_bundle([])["id"] == _to_stix_bundle([])["id"]


def _eb347fe_indicator(value: str, pattern: str, stored_at: str) -> dict:
    """The indicator eb347fe published for one stored row: same id, sighting-time ``modified``, always malicious."""
    created = _stix_timestamp(stored_at)
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, value)}",
        "created": created,
        "modified": created,
        "pattern_type": "stix",
        "pattern": pattern,
        "valid_from": created,
        "labels": ["malicious-activity"],
    }


def _ingest(store: dict, objects: list[dict]) -> None:
    """A STIX consumer that keeps one version per id and only replaces it with a later ``modified``."""
    for obj in objects:
        current = store.get(obj["id"])
        if current is None or obj["modified"] > current["modified"]:
            store[obj["id"]] = obj


def test_corrected_indicators_supersede_previously_imported_versions(client):
    from app.api.deps import get_repo

    repo = get_repo()
    repo.create_case(Case(id="versions", title="Versions"))
    seen = datetime(2026, 4, 27, 12, 0, tzinfo=UTC)
    ipv6, md5 = "2001:db8::1", "ab" * 16
    analysis = Analysis(
        case_id="versions",
        pcap_path="/tmp/versions.pcap",
        analyzed_at=seen,
        iocs=[
            IOC(ioc_type=IOCType.IP, value=ipv6, context="Extracted from PCAP"),
            IOC(ioc_type=IOCType.HASH, value=md5, context="Carved file"),
        ],
    )
    repo.save_analysis(analysis)
    ipv6_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, ipv6)}"
    md5_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, md5)}"
    imported: dict = {}
    _ingest(
        imported,
        [
            _eb347fe_indicator(ipv6, f"[ipv4-addr:value = '{ipv6}']", seen.isoformat()),
            _eb347fe_indicator(md5, f"[file:hashes.'SHA-256' = '{md5}']", seen.isoformat()),
        ],
    )

    first = client.get("/api/v1/iocs.stix", headers=FEED)
    _ingest(imported, first.json()["objects"])
    assert imported[ipv6_id]["pattern"] == f"[ipv6-addr:value = '{ipv6}']"
    assert imported[ipv6_id]["labels"] == ["anomalous-activity"]
    assert imported[md5_id]["pattern"] == f"[file:hashes.MD5 = '{md5}']"
    assert imported[md5_id]["labels"] == ["anomalous-activity"]

    # Unchanged polls repeat the same versions, bytes and validator.
    again = client.get("/api/v1/iocs/stix", headers=FEED)
    assert again.content == first.content
    assert client.get("/api/v1/iocs.stix", headers={**FEED, "If-None-Match": first.headers["ETag"]}).status_code == 304

    def versions() -> dict:
        return {obj["id"]: obj for obj in client.get("/api/v1/iocs.stix", headers=FEED).json()["objects"]}

    # A stronger verdict with the same sighting times is a later version.
    published = versions()
    analysis.iocs[0].severity = Severity.HIGH
    repo.save_analysis(analysis)
    raised = versions()
    assert raised[ipv6_id]["created"] == published[ipv6_id]["created"]
    assert raised[ipv6_id]["modified"] > published[ipv6_id]["modified"]
    assert raised[md5_id] == published[md5_id]
    _ingest(imported, list(raised.values()))
    assert imported[ipv6_id]["labels"] == ["malicious-activity"]

    # Returning to the earlier assessment (A, B, A) is later again, not a replay of A's version.
    analysis.iocs[0].severity = Severity.MEDIUM
    repo.save_analysis(analysis)
    lowered = versions()
    assert lowered[ipv6_id]["modified"] > raised[ipv6_id]["modified"]
    _ingest(imported, list(lowered.values()))
    assert imported[ipv6_id]["labels"] == ["anomalous-activity"]
    assert versions() == lowered


def test_same_value_under_two_types_keeps_stable_stix_versions(client):
    at = datetime(2026, 4, 27, tzinfo=UTC)
    _seed(at, "tie.example", IOCType.DOMAIN)
    _seed(at, "tie.example", IOCType.URL)
    first = client.get("/api/v1/iocs.stix", headers=FEED)
    second = client.get("/api/v1/iocs.stix", headers=FEED)
    assert first.content == second.content
    assert len(first.json()["objects"]) == 2


def test_persisted_ioc_severity_sets_the_feed_score_and_stix_label(client):
    """Once finalization stores a verdict on the IOC row, every feed format carries the worst sighting."""
    from app.api.deps import get_repo

    repo = get_repo()
    repo.create_case(Case(id="verdicts", title="Verdicts"))
    for at, iocs in (
        (
            datetime(2026, 5, 1, tzinfo=UTC),
            [
                IOC(ioc_type=IOCType.IP, value="203.0.113.66", context="Extracted from PCAP"),
                IOC(ioc_type=IOCType.DOMAIN, value="c2.example", severity=Severity.CRITICAL, context="osint"),
                IOC(ioc_type=IOCType.DOMAIN, value="quiet.example", severity=Severity.LOW, context="allowlisted"),
            ],
        ),
        (
            datetime(2026, 5, 2, tzinfo=UTC),
            [IOC(ioc_type=IOCType.IP, value="203.0.113.66", severity=Severity.HIGH, context="osint_reputation")],
        ),
    ):
        repo.save_analysis(Analysis(case_id="verdicts", pcap_path="/tmp/verdicts.pcap", analyzed_at=at, iocs=iocs))

    rows = {row["value"]: row for row in client.get("/api/v1/iocs.json", headers=FEED).json()["iocs"]}
    assert (rows["203.0.113.66"]["severity"], rows["203.0.113.66"]["score"]) == ("high", 75)
    assert (rows["c2.example"]["severity"], rows["c2.example"]["score"]) == ("critical", 100)
    assert (rows["quiet.example"]["severity"], rows["quiet.example"]["score"]) == ("low", 25)
    indicators = {obj["pattern"]: obj for obj in client.get("/api/v1/iocs.stix", headers=FEED).json()["objects"]}
    ip = indicators["[ipv4-addr:value = '203.0.113.66']"]
    assert ip["labels"] == ["malicious-activity"]
    assert ip["description"] == "PCAP Hunter severity high, score 75."
    assert indicators["[domain-name:value = 'c2.example']"]["labels"] == ["malicious-activity"]
    assert indicators["[domain-name:value = 'quiet.example']"]["labels"] == ["benign"]
    strong = client.get("/api/v1/iocs.stix", params={"min_score": 75}, headers=FEED).json()["objects"]
    assert {obj["pattern"] for obj in strong} == {
        "[ipv4-addr:value = '203.0.113.66']",
        "[domain-name:value = 'c2.example']",
    }


def test_stix_publication_replans_under_the_write_lock(client, monkeypatch):
    """A poll whose first ledger read predates another poll's write still publishes the stored version."""
    from app.api import feed

    _seed(datetime(2026, 4, 27, tzinfo=UTC), "raced.example")
    first = client.get("/api/v1/iocs.stix", headers=FEED)
    read_ledger = feed._stored_stix_versions
    reads = []

    def stale_then_current(conn, ids):
        reads.append(ids)
        return {} if len(reads) == 1 else read_ledger(conn, ids)

    monkeypatch.setattr(feed, "_stored_stix_versions", stale_then_current)
    second = client.get("/api/v1/iocs.stix", headers=FEED)
    assert len(reads) == 2
    assert second.content == first.content


def _stix_objects(client) -> list[dict]:
    return client.get("/api/v1/iocs.stix", headers=FEED).json()["objects"]


def test_stix_created_stays_fixed_when_an_earlier_sighting_arrives(client):
    """STIX 2.1 keeps ``created`` across versions; an earlier first sighting is a new version, not a new birth."""
    _seed(datetime(2026, 4, 27, tzinfo=UTC), "moved.example")
    (published,) = _stix_objects(client)
    assert published["created"] == published["valid_from"] == "2026-04-27T00:00:00.000Z"

    _seed(datetime(2026, 4, 20, tzinfo=UTC), "moved.example")  # a later import of an older capture
    (republished,) = _stix_objects(client)

    assert republished["id"] == published["id"]
    assert republished["created"] == published["created"]
    assert republished["valid_from"] == "2026-04-20T00:00:00.000Z"
    assert republished["modified"] > published["modified"] >= published["created"]
    imported: dict = {}
    _ingest(imported, [published, republished])
    assert imported[published["id"]] == republished
    assert _stix_objects(client) == [republished]


def test_ledger_rows_from_before_the_created_column_keep_their_version(client):
    """Rows published before ``created_ms`` existed keep their content version and pin the created they served."""
    from app.api.deps import get_repo

    _seed(datetime(2026, 4, 27, tzinfo=UTC), "ledger.example")
    before = client.get("/api/v1/iocs.stix", headers=FEED)
    with closing(get_repo()._get_conn()) as conn, conn:
        conn.execute("ALTER TABLE ioc_stix_versions DROP COLUMN created_ms")
    get_repo.cache_clear()  # the next repository open migrates the older ledger shape

    after = client.get("/api/v1/iocs.stix", headers=FEED)

    assert after.content == before.content
    with closing(get_repo()._get_conn()) as conn, conn:
        (created_ms,) = conn.execute("SELECT created_ms FROM ioc_stix_versions").fetchone()
    assert created_ms == int(datetime(2026, 4, 27, tzinfo=UTC).timestamp() * 1000)
