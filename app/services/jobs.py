"""Submit durable jobs and execute them from a single service per deployment."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable
from concurrent.futures import Future, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path

from app.database.export_store import expire_exports
from app.database.job_store import LEASE_PREFIX, JobCapacityError, JobLease
from app.database.models import Case, Job, JobKind, JobStatus
from app.database.repository import CaseRepository
from app.security.capture_guard import guard_worker_parser_commands
from app.services.job_capacity import configured_worker_count
from app.services.job_worker import (
    ERROR_INPUT_MISSING,
    JOB_SWEEP_INTERVAL_SECONDS,
    JobSubmission,
    QueueFullError,
    _job_input_available,
    _job_options,
    _mp_context,
    _worker_run,
    build_queued_job,
    recover_stale_running_jobs,
)
from app.services.job_worker import (
    cancel_queued_job as cancel_queued_job,
)
from app.services.paths import DataPaths

logger = logging.getLogger(__name__)
MIN_POLL_SECONDS = 0.10
MAX_POLL_SECONDS = 2.0
JobExecution = Callable[[str, str, str, dict, str | None, JobLease], None]


_DISPATCHER_HEARTBEAT_INTERVAL = 5.0


def _dispatcher_heartbeat(repo: CaseRepository) -> Path:
    return repo._db_path.with_suffix(repo._db_path.suffix + ".dispatcher-heartbeat")


def dispatcher_ready(repo: CaseRepository) -> bool | None:
    """A recent poll proves the dispatcher can service this database, including while idle."""
    try:
        age = time.time() - _dispatcher_heartbeat(repo).stat().st_mtime
    except OSError:
        return None
    return 0 <= age <= 3 * _DISPATCHER_HEARTBEAT_INTERVAL


def jobs_mode() -> str:
    """Select the embedded service for one server or an external shared service."""
    mode = os.environ.get("PCAP_HUNTER_JOBS_MODE", "in-process")
    if mode not in {"in-process", "external"}:
        raise ValueError("PCAP_HUNTER_JOBS_MODE must be in-process or external")
    return mode


class DurableJobQueue:
    """Request-side admission. SQLite retains accepted work across server restarts."""

    def __init__(self, repo: CaseRepository, queue_depth: int) -> None:
        self._repo = repo
        self._queue_depth = queue_depth

    @staticmethod
    def _queued_job(submission: JobSubmission) -> Job:
        message = "Waiting for the jobs service to claim this job"
        job = build_queued_job(submission, progress_message=message)
        job.progress_stage = "Waiting for jobs service"
        return job

    def enqueue_case(self, case: Case, submissions: list[JobSubmission]) -> list[str]:
        jobs = [self._queued_job(submission) for submission in submissions]
        try:
            return self._repo.create_case_with_jobs(case, jobs, self._queue_depth)
        except JobCapacityError as exc:
            raise QueueFullError(str(exc)) from exc

    def enqueue(self, submission: JobSubmission) -> str:
        try:
            return self._repo.create_job(self._queued_job(submission), queue_depth=self._queue_depth)
        except JobCapacityError as exc:
            raise QueueFullError(str(exc)) from exc

    def dispatch(self, job_id: str) -> None:
        """Publish an agent job to its existing offline spool."""
        job = self._repo.get_job(job_id)
        if job and job.status == JobStatus.QUEUED and job.kind == JobKind.AGENT_ANALYSIS:
            if not _job_options(job).get("_agent_id"):
                self._repo.fail_job_if_active(job.id, "job_kind_mismatch", "Agent job has no agent principal.")
                return
            from app.agents.spool import dispatch

            dispatch(job, self._repo)


def claim_job(repo: CaseRepository, job_id: str, *, expected_owner: str | None) -> JobLease | None:
    """Acquire an execution lease. A new token fences off any prior attempt."""
    lease = JobLease(job_id=job_id, token=LEASE_PREFIX + uuid.uuid4().hex)
    return lease if repo.claim_job_lease(lease, expected_owner=expected_owner) else None


def _init_worker() -> None:
    # The server handles Ctrl-C and drains; workers finish their in-flight work.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    guard_worker_parser_commands()


class _WorkerPool:
    """Claim only the jobs this pool has capacity to execute immediately."""

    def __init__(self, repo: CaseRepository, max_workers: int, *, exports_only: bool) -> None:
        self._repo = repo
        self._max_workers = max_workers
        self._exports_only = exports_only
        self._executor: ProcessPoolExecutor | None = None
        self.active: dict[Future, JobLease] = {}

    def _reap(self) -> None:
        broken = False
        for future, lease in list(self.active.items()):
            if not future.done():
                continue
            error = future.exception()
            if error is not None:
                broken |= isinstance(error, BrokenProcessPool)
                logger.error("Worker exited while executing job %s: %s", lease.job_id, error)
                self._fail(lease, "worker_crashed", "The worker exited before finishing this job. Resubmit to retry.")
            else:
                self._fail(lease, "worker_incomplete", "The worker returned without recording a job outcome.")
            del self.active[future]
        if broken and self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None

    def _fail(self, lease: JobLease, code: str, detail: str) -> None:
        self._repo.fail_job_if_active(
            lease.job_id, code, detail, from_status=JobStatus.RUNNING, owner_token=lease.token
        )

    def dispatch(self, execute: JobExecution) -> bool:
        self._reap()
        slots = self._max_workers - len(self.active)
        if not slots:
            return False

        submitted = False
        for job in self._repo.list_dispatchable_jobs(slots, exports_only=self._exports_only):
            lease = claim_job(self._repo, job.id, expected_owner=job.owner_token)
            if lease is None:
                continue
            options = _job_options(job)
            if job.kind != JobKind.UNKNOWN and not _job_input_available(self._repo, job, options):
                self._fail(lease, ERROR_INPUT_MISSING, "The capture or analysis input is missing. Resubmit to retry.")
                continue
            task = execute
            if execute is _worker_run and job.kind == JobKind.ANALYSIS:
                from app.services.capture_job import capture_execution

                try:
                    task = partial(execute, capture_mode=capture_execution())
                except ValueError as error:
                    self._fail(lease, "capture_execution_unavailable", str(error))
                    continue
            try:
                if self._executor is None:
                    self._executor = ProcessPoolExecutor(
                        max_workers=self._max_workers, mp_context=_mp_context(), initializer=_init_worker
                    )
                future = self._executor.submit(
                    task, job.id, str(self._repo._db_path), job.pcap_path, options, None, lease
                )
            except BrokenProcessPool:
                self._fail(lease, "worker_crashed", "The worker pool exited during dispatch. Resubmit to retry.")
                self._executor.shutdown(wait=True)
                self._executor = None
                break
            except Exception:
                self._fail(lease, "worker_start_failed", "The job could not start. Resubmit to retry.")
                raise
            self.active[future] = lease
            submitted = True
        return submitted

    def shutdown(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None
        self._reap()


class JobsService:
    """Dispatch analyses and supporting exports into independently bounded worker pools."""

    def __init__(self, repo: CaseRepository, max_workers: int) -> None:
        self._repo = repo
        self._analysis = _WorkerPool(repo, max_workers, exports_only=False)
        self._exports = _WorkerPool(repo, 1, exports_only=True)
        self._next_sweep = 0.0
        self._closed = False

    def __enter__(self) -> JobsService:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.shutdown()

    def run_once(self, *, execute: JobExecution = _worker_run) -> bool:
        if self._closed:
            raise RuntimeError("Jobs service has already shut down")
        submitted_analysis = self._analysis.dispatch(execute)
        submitted_export = self._exports.dispatch(execute)
        return submitted_analysis or submitted_export

    def serve(self, stop: threading.Event) -> None:
        """Poll with bounded idle backoff, stopping intake before draining the pool."""
        interval = MIN_POLL_SECONDS
        next_heartbeat = 0.0
        with self:
            while not stop.is_set():
                worked = self.run_once()
                if time.monotonic() >= next_heartbeat:
                    try:
                        _dispatcher_heartbeat(self._repo).touch()
                    except OSError:
                        logger.warning("Could not publish the dispatcher heartbeat", exc_info=True)
                    next_heartbeat = time.monotonic() + _DISPATCHER_HEARTBEAT_INTERVAL
                if time.monotonic() >= self._next_sweep:
                    # Legacy in-flight rows already persisted by an older server.
                    recover_stale_running_jobs(self._repo, confirm_stale=True)
                    expire_exports(self._repo)
                    _recover_capture_workers()
                    self._next_sweep = time.monotonic() + JOB_SWEEP_INTERVAL_SECONDS
                busy = worked or self._analysis.active or self._exports.active
                interval = MIN_POLL_SECONDS if busy else min(interval * 2, MAX_POLL_SECONDS)
                stop.wait(interval)

    def shutdown(self) -> None:
        self._closed = True
        try:
            self._analysis.shutdown()
        finally:
            self._exports.shutdown()


# Multiple lifespan users in the same server process share one service per database.
_embedded_lock = threading.Lock()
_embedded: dict[Path, tuple[threading.Thread, threading.Event, int]] = {}


def _start_embedded(repo: CaseRepository, max_workers: int) -> Path:
    _prepare_capture_worker()
    db_path = repo._db_path.resolve()
    with _embedded_lock:
        if db_path in _embedded:
            thread, stop, users = _embedded[db_path]
        else:
            stop = threading.Event()
            service = JobsService(repo, max_workers)
            thread = threading.Thread(target=service.serve, args=(stop,), name="jobs-service")
            thread.start()
            users = 0
        _embedded[db_path] = thread, stop, users + 1
    return db_path


def _stop_embedded(db_path: Path) -> None:
    with _embedded_lock:
        thread, stop, users = _embedded[db_path]
        if users > 1:
            _embedded[db_path] = thread, stop, users - 1
        else:
            stop.set()
            thread.join()
            del _embedded[db_path]


@asynccontextmanager
async def jobs_lifespan(repo: CaseRepository, max_workers: int) -> AsyncIterator[None]:
    """Lease the embedded service for a server lifespan when configured."""
    if jobs_mode() == "external":
        yield
        return
    db_path = _start_embedded(repo, max_workers)
    try:
        yield
    finally:
        await asyncio.to_thread(_stop_embedded, db_path)


def _prepare_capture_worker() -> None:
    from app.services.capture_job import capture_execution

    if capture_execution() == "container":
        _recover_capture_workers()
    else:
        logger.warning("In-process capture parsing is enabled without container isolation.")


def _recover_capture_workers() -> None:
    from app.services.capture_job import recover_upload_containers
    from app.services.job_container import DockerError, DockerUnavailable

    try:
        recover_upload_containers()
    except (DockerError, DockerUnavailable, OSError, KeyError, TypeError, ValueError):
        logger.warning("Could not reconcile isolated parser containers; will retry at the next jobs sweep")


def main() -> None:
    """Run the external service against the shared case database."""
    from app.utils.logger import get_logger

    get_logger("app")
    _prepare_capture_worker()
    paths = DataPaths.resolve()
    paths.assert_safe_database_locations()
    service = JobsService(CaseRepository(str(paths.cases_db)), configured_worker_count())
    stop = threading.Event()

    def request_stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    service.serve(stop)


if __name__ == "__main__":
    main()
