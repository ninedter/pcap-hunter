"""Exercise the shared export queue, private result and parser attempt lifecycle."""

import hashlib
import io
import json
import shutil
import time
import zipfile
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.database import export_store
from app.database.models import Analysis, Case, JobStatus
from app.database.repository import CaseRepository
from app.services import capture_job, export_download, export_job
from app.services.job_worker import _worker_run
from app.services.jobs import claim_job
from app.services.lineage import LineageError, LineageQuery
from tests.test_process_info import _capture


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("PCAP_HUNTER_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", "test-image")
    staging = tmp_path / "staging"
    staging.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_JOB_STAGING", str(staging))
    repo = CaseRepository(str(tmp_path / "cases.db"))
    repo.create_case(Case(id="case1", title="Export"))
    path = tmp_path / "endpoint.pcapng"
    payload, packet = _capture()
    path.write_bytes(payload)
    analysis = Analysis(id="a1", case_id="case1", pcap_path=str(path), pcap_hash=hashlib.sha256(payload).hexdigest())
    repo.save_analysis(analysis)
    return repo, analysis, packet, staging


def submit(repo, analysis, principal="key-1", depth=10):
    return export_download._submit(repo, analysis, LineageQuery(frames=[1, 2]), principal, depth)


def finish(repo, ticket, payload):
    lease = claim_job(repo, ticket.job_id, expected_owner=None)
    leased = CaseRepository(str(repo._db_path), job_lease=lease)
    assert export_store.publish_export(leased, ticket.job_id, payload, export_job.ZIP_LIMIT)


def test_ticket_checks_owner_case_analysis_and_single_use(case):
    repo, analysis, _, _ = case
    ticket = submit(repo, analysis)
    finish(repo, ticket, b"one")
    assert repo.get_job(ticket.job_id).result_json is None
    for wrong_ticket, wrong_analysis, wrong_key in (
        (replace(ticket, secret="foreign"), analysis, "key-1"),
        (ticket, replace(analysis, case_id="other"), "key-1"),
        (ticket, replace(analysis, id="other"), "key-1"),
        (ticket, analysis, "key-2"),
    ):
        assert export_store.redeem(repo, wrong_ticket, wrong_analysis, wrong_key, 10) is None
    assert export_store.redeem(repo, ticket, analysis, "key-1", 2) is None
    assert export_store.redeem(repo, ticket, analysis, "key-1", 3) == b"one"
    assert export_store.redeem(repo, ticket, analysis, "key-1", 3) is None


@pytest.mark.parametrize("change", ["expired", "moved", "different_capture", "deleted"])
def test_change_after_publication_denies_download(case, change, monkeypatch):
    repo, analysis, _, _ = case
    ticket = submit(repo, analysis)
    finish(repo, ticket, b"zip")
    if change == "expired":
        now = time.time()
        monkeypatch.setattr(export_store.time, "time", lambda: now + export_store.RESULT_TTL + 1)
    elif change == "moved":
        repo.create_case(Case(id="other", title="Different case"))
        repo.save_analysis(replace(analysis, case_id="other"))
    elif change == "different_capture":
        repo.save_analysis(replace(analysis, pcap_hash="0" * 64))
    else:
        repo.delete_case(analysis.case_id)
    assert export_store.redeem(repo, ticket, analysis, "key-1", 10) is None
    if change == "expired":
        export_store.expire_exports(repo)
        assert repo.get_job(ticket.job_id) is None


def test_capacity_includes_unclaimed_results_and_releases_slot(case):
    repo, analysis, _, _ = case
    first = submit(repo, analysis)
    submit(repo, analysis)
    finish(repo, first, b"done")
    with pytest.raises(LineageError, match="supporting_export_busy"):
        submit(repo, analysis)
    submit(repo, analysis, "key-2")
    submit(repo, analysis, "key-2")
    with pytest.raises(LineageError, match="supporting_export_busy"):
        submit(repo, analysis, "ui")
    export_store.abandon(repo, first)
    assert submit(repo, analysis)


def test_full_analysis_queue_and_full_export_queue_admit_independently(case):
    from app.database.models import Job

    repo, analysis, _, _ = case
    export = submit(repo, analysis, depth=1)
    assert repo.count_active_jobs() == 0
    repo.create_job(Job(case_id=analysis.case_id, pcap_path=analysis.pcap_path), queue_depth=1)
    with pytest.raises(LineageError, match="supporting_export_busy"):
        submit(repo, analysis, "key-2", depth=1)
    export_store.abandon(repo, export)
    assert submit(repo, analysis, depth=1)


class Engine:
    """Emulate Engine transport; run the actual renderer for the successful round trip."""

    cid = "3" * 64

    def __init__(self, behavior, on_poll):
        self.behavior = behavior
        self.on_poll = on_poll
        self.specs = []
        self.removed = []

    def json(self, method, path, payload=None, **kwargs):
        if path.startswith("/containers/json?"):
            return []
        if path.startswith("/images/"):
            return {"Id": "sha256:" + "1" * 64, "Architecture": "arm64", "Os": "linux"}
        if path == "/info":
            return {"SecurityOptions": ["name=seccomp,profile=builtin"]}
        if path.startswith("/containers/create?"):
            self.specs.append(payload)
            return {"Id": self.cid}
        assert path == f"/containers/{self.cid}/json"
        self.on_poll()
        return {"State": {"Running": self.behavior in ("timeout", "cancel"), "ExitCode": 0}}

    def request(self, method, path, *args, **kwargs):
        if method == "DELETE":
            self.removed.append(path)
            return
        assert path == f"/containers/{self.cid}/start"
        spec = self.specs[0]
        capture, output = (Path(m["Source"]) for m in spec["HostConfig"]["Mounts"])
        if self.behavior == "success":
            _, name, sha, query, _ = spec["Cmd"]
            export_job.render_export(capture, name, sha, query, output)
        elif self.behavior == "oversize":
            (output / "supporting.zip").write_bytes(b"x" * 11)
        elif self.behavior == "missing_tshark":
            (output / "error.json").write_text('[503,"tshark_not_found"]')


@pytest.mark.parametrize("behavior", ["success", "oversize", "missing_tshark", "timeout", "cancel"])
def test_worker_round_trip_and_cleanup(case, monkeypatch, behavior):
    repo, analysis, packet, staging = case
    ticket = submit(repo, analysis)
    lease = claim_job(repo, ticket.job_id, expected_owner=None)
    job = repo.get_job(ticket.job_id)
    options = json.loads(job.options_json)

    def on_poll():
        if behavior == "cancel":
            export_store.abandon(repo, ticket)

    engine = Engine(behavior, on_poll)
    monkeypatch.setattr(capture_job, "_docker", lambda: engine)
    if behavior == "timeout":
        monkeypatch.setattr(export_job, "REQUEST_SECONDS", 0.3)
    if behavior == "oversize":
        monkeypatch.setattr(export_job, "ZIP_LIMIT", 10)
    if behavior == "success" and not shutil.which("tshark"):
        pytest.skip("Native parser required")
    _worker_run(job.id, str(repo._db_path), job.pcap_path, options, lease=lease)
    assert len(engine.specs) == len(engine.removed) == 1 and list(staging.iterdir()) == []
    spec = engine.specs[0]
    assert spec["HostConfig"]["NetworkMode"] == "none"
    mounts = spec["HostConfig"]["Mounts"]
    assert len(mounts) == 2 and mounts[0]["ReadOnly"] and mounts[1]["Target"] == "/job/results"
    assert all(Path(m["Source"]).is_relative_to(staging) for m in mounts)
    if behavior == "cancel":
        assert repo.get_job(job.id) is None
    elif behavior == "success":
        raw = export_store.redeem(repo, ticket, analysis, "key-1", export_job.ZIP_LIMIT)
        assert raw, repo.get_job(job.id)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            manifest = json.loads(z.read("manifest.json"))
            assert set(z.namelist()) == {"supporting.pcapng", "manifest.json"}
            assert manifest["capture_sha256"] == analysis.pcap_hash and manifest["packet_count"] == 2
            cleaned = z.read("supporting.pcapng")
            assert cleaned.count(packet) == 2 and b"fixture-only-private-argument" not in cleaned
    else:
        job = repo.get_job(job.id)
        assert job.status == JobStatus.FAILED
        assert (job.error_code, job.error_detail) == {
            "timeout": ("supporting_export_failed", "422"),
            "oversize": ("supporting_pcap_too_large", "413"),
            "missing_tshark": ("tshark_not_found", "503"),
        }[behavior]
        assert export_store.redeem(repo, ticket, analysis, "key-1", export_job.ZIP_LIMIT) is None


@pytest.mark.parametrize("disconnect", [True, False])
def test_waiter_abandons_request_on_disconnect_or_timeout(case, disconnect, monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock, Mock

    repo, analysis, _, _ = case
    request = Mock(is_disconnected=AsyncMock(return_value=disconnect))
    sleeps = []
    if not disconnect:
        # The timeout case runs on a controlled clock that stands still until the first polling
        # sleep, then jumps past the request deadline but stays below the separate queue deadline.
        # Only the request-deadline loop guard can then end the wait; a second sleep means it did not.
        assert export_download.QUEUE_WAIT_SECONDS > 5
        monkeypatch.setattr(export_download, "REQUEST_SECONDS", 2)
        now = [1000.0]

        async def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) > 1:
                raise AssertionError("waiter kept polling after the request deadline")
            now[0] += 5
            await asyncio.sleep(0)

        monkeypatch.setattr(export_download, "time", SimpleNamespace(monotonic=lambda: now[0], time=time.time))
        monkeypatch.setattr(export_download, "asyncio", SimpleNamespace(sleep=sleep))
    with pytest.raises(LineageError) as error:
        asyncio.run(
            export_download.supporting_download(
                request, repo, analysis, LineageQuery(frames=[1]), "ui", lambda: "ui", 10
            )
        )
    assert (error.value.status_code, error.value.detail) == (
        (422, "supporting_export_failed") if disconnect else (503, "supporting_export_busy")
    )
    assert len(sleeps) == (0 if disconnect else 1)
    with closing(repo._get_conn()) as conn, conn:
        assert conn.execute("SELECT COUNT(*) FROM supporting_exports").fetchone()[0] == 0


def test_legacy_digest_is_computed_with_bounded_admission(case, monkeypatch):
    import threading

    repo, analysis, _, _ = case
    legacy = replace(analysis, pcap_hash="")
    repo.save_analysis(legacy)
    ticket = submit(repo, legacy)
    assert json.loads(repo.get_job(ticket.job_id).options_json)["capture_sha256"] == analysis.pcap_hash
    export_store.abandon(repo, ticket)
    monkeypatch.setattr(export_download, "_legacy_hash_slots", threading.BoundedSemaphore(0))
    with pytest.raises(LineageError, match="supporting_export_busy"):
        submit(repo, legacy)
    assert repo.list_jobs(case_id=analysis.case_id) == []
