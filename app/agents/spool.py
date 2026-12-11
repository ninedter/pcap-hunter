"""API-side broker for the isolated offline worker; no Docker socket needed."""

from __future__ import annotations

import asyncio
import errno
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import time
import uuid
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app.agents.provenance import selected_options
from app.agents.registry import canonical, ensure_once
from app.database.models import JobKind, JobStatus
from app.security.egress import EgressPolicy, new_egress_receipt
from app.services.paths import DataPaths

logger = logging.getLogger(__name__)
_retirement_warnings: set[Path] = set()

JOB_ID = re.compile(r"j_[a-f0-9]{16}")
ACTIVE = frozenset({JobStatus.QUEUED, JobStatus.RUNNING})
# Written by the trusted launcher into the results spool after every successful
# Docker ping. Parsers have no mount of that directory, so its timestamp is trusted.
LAUNCHER_HEARTBEAT = "launcher.heartbeat"
DEFAULT_WALL_SECONDS = 600
# How long a job may sit with no sign of a working launcher, on top of its wall budget.
QUEUE_WAIT_ALLOWANCE_SECONDS = 300
# Backstop for a launcher that looks alive but never reaches the job.
MAX_ACTIVE_SECONDS = 24 * 3600
# A launcher acknowledges a cancelled job it never started within one poll; after
# this grace the broker removes the never-dispatched input itself.
UNDISPATCHED_GRACE_SECONDS = 30
DEADLINE_EXCEEDED = "agent_job_deadline_exceeded"
INPUT_UNAVAILABLE = "worker_input_unavailable"
# Failures meaning the launcher never answered. A published result overrides them.
UNANSWERED_REASONS = frozenset({DEADLINE_EXCEEDED, INPUT_UNAVAILABLE})
# A published result the broker could not read, retried until the job's hard deadline.
RESULT_UNREADABLE = "worker_result_unreadable"
# Reported by the launcher when Docker repeatedly refuses to create or start a job.
LAUNCHER_FAILED = "agent_launcher_failed"
CANCELLED_ABORT = "agent_job_cancelled"
# A deadline must be seen expired on passes this far apart before the job is failed.
# After a host suspend every timestamp looks stale for an instant; a live launcher
# refreshes its heartbeat within a second and clears the observation.
DEADLINE_CONFIRM_SECONDS = 10
# The migrated kind column owns dispatch. The principal in options is still
# validated against the authenticated agent job before any result is accepted.
AGENT_JOB_SQL = "kind='agent_analysis'"
# The broker saves each agent job's analysis under a fixed ID in the same transaction that
# completes the job, so a saved analysis is the job's durable completion receipt.
SAVED_ANALYSIS_SQL = (
    "EXISTS (SELECT 1 FROM analyses WHERE analyses.id = jobs.id || '_analysis' AND analyses.case_id = jobs.case_id)"
)
# Broker status writes (a failure, a completion, a staging decision) are retried on a later
# pass, so each waits briefly for the SQLite write lock. The 30-second connection default
# would hold up every other job in the pass.
STATUS_WRITE_BUSY_MS = 1000
_monotonic = time.monotonic  # Measures time spent within a pass; replaceable in tests.
_overdue: dict[tuple[str, str], float] = {}  # (database, job id) -> first pass that saw it overdue
MAX_PARSER_ASSERTED_BYTES = 16 * 1024
_PARSER_ASSERTED_KEYS = (
    "schema_version",
    "completed_at",
    "input_bytes",
    "options",
    "tool_versions",
    "rules_sha256",
    "rules_coverage",
)


def spool_root():
    return DataPaths.resolve().agent_spool


def input_root():
    return DataPaths.resolve().agent_input


def output_root():
    return DataPaths.resolve().agent_output


def bounded_json(raw):
    """Bound structural allocation before decoding parser-controlled JSON."""
    quoted, escaped, depth, nodes = False, False, 0, 0
    for character in raw:
        if quoted:
            if escaped:
                escaped = False
            elif character == 92:
                escaped = True
            elif character == 34:
                quoted = False
        elif character == 34:
            quoted = True
        elif character in (91, 123):
            depth += 1
            nodes += 1
            if depth > 64:
                raise ValueError("Worker output nesting limit")
        elif character in (93, 125):
            depth -= 1
        elif character == 44:
            nodes += 1
        if nodes > 1_000_000:
            raise ValueError("Worker output complexity limit")

    def reject_constant(_value):
        raise ValueError("Non-finite worker output")

    value = json.loads(raw, parse_constant=reject_constant)
    # Reject invalid Unicode before it reaches persistence or evidence serialization.
    json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return value


def read_output(name, maximum):
    """Open a bounded regular output without following worker-controlled links."""
    directory = os.open(output_root(), os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise ValueError("invalid worker output")
        raw = source.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError("worker output too large")
        return bounded_json(raw)


def atomic_json(path, payload):
    temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    try:
        temporary.write_text(canonical(payload))
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def _broker_transaction(repo):
    """Open one broker bookkeeping transaction that gives up quickly when another writer holds the lock.

    The short timeout is set before the write lock is requested. Expiry maintenance in
    ``_get_conn`` claims its own lock without waiting, so it never extends this wait.
    The collector is serial: a blocked bookkeeping write is retried on a later pass rather
    than delaying the other jobs' results.
    """
    with closing(repo._get_conn()) as conn:
        conn.execute(f"PRAGMA busy_timeout={int(STATUS_WRITE_BUSY_MS)}")
        conn.execute("BEGIN IMMEDIATE")
        yield conn


@contextmanager
def _dispatchable(repo, job):
    """Fence short filesystem changes against case deletion and job cancellation."""
    with _broker_transaction(repo) as conn:
        yield (
            conn.execute(
                "SELECT 1 FROM jobs WHERE id=? AND case_id=? AND kind='agent_analysis' "
                "AND status IN ('queued','running')",
                (job.id, job.case_id),
            ).fetchone()
            is not None
        )


def dispatch(job, repo):
    inbox = input_root() / job.id
    if not JOB_ID.fullmatch(job.id) or inbox.is_symlink():
        raise OSError("Invalid agent inbox")
    request = inbox / "request.json"
    if request.exists():
        return
    with _dispatchable(repo, job) as active:
        if not active:
            return
        inbox.mkdir(parents=True, exist_ok=True)
    # The expensive capture copy runs outside the database lock. Recheck before
    # publication so a stale dispatcher cannot recreate a retired request.
    temporary = inbox / (".capture-" + uuid.uuid4().hex)
    try:
        shutil.copyfile(job.pcap_path, temporary)
        with _dispatchable(repo, job) as active:
            if active and not request.exists():
                os.replace(temporary, inbox / "capture.pcap")
                atomic_json(
                    request,
                    {
                        "job_id": job.id,
                        "case_id": job.case_id,
                        "detection_profile": job_options(job).get("detection_profile") or "default",
                    },
                )
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            # Cleanup is not staging: a published request stays valid, and reaping removes the inbox later.
            logger.warning("Could not remove a staging file for agent job %s", job.id, exc_info=True)


@contextmanager
def quarantine_inputs(job_ids):
    """Hide inboxes before case deletion commits. Preserve originals until commit."""
    root = input_root()
    moved = []
    try:
        for job_id in job_ids:
            if not JOB_ID.fullmatch(job_id):
                continue
            original = root / job_id
            hidden = root / (".retire-" + job_id + "-" + uuid.uuid4().hex)
            try:
                original.rename(hidden)
            except FileNotFoundError:
                continue
            moved.append((original, hidden))
        yield
    except BaseException:
        for original, hidden in reversed(moved):
            hidden.rename(original)
        raise
    else:
        for _, hidden in moved:
            shutil.rmtree(hidden, ignore_errors=True)


def _recover_quarantine(repo, folder, job_id):
    # A live deletion owns the write lock. Once it releases it, the committed job
    # state tells us whether an interrupted rename should be restored or reaped.
    with closing(repo._get_conn()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        active = conn.execute("SELECT 1 FROM jobs WHERE id=? AND status IN ('queued','running')", (job_id,)).fetchone()
        inbox = folder.parent / job_id
        if active and not os.path.lexists(inbox):
            with suppress(FileNotFoundError):
                folder.rename(inbox)
            return
    shutil.rmtree(folder, ignore_errors=True)


def _warn_retirement_once(folder, exc):
    if folder not in _retirement_warnings:
        _retirement_warnings.add(folder)
        logger.warning("Agent input cleanup pending for %s: %s", folder.name, exc)


_failing_steps: set[tuple[str, str]] = set()  # (database, broker step) failing on every pass


def _step_failed(repo, step, exc):
    """Warn once while a broker cleanup step keeps failing; every pass retries it."""
    key = (str(repo._db_path), step)
    if key not in _failing_steps:
        _failing_steps.add(key)
        logger.warning("Agent %s failed and is retried every pass: %s", step, exc, exc_info=exc)


def _step_succeeded(repo, step):
    _failing_steps.discard((str(repo._db_path), step))


def retire_case_inputs(repo, case_id=None):
    """Drain committed deletion receipts and return the count and any still-pending job IDs."""
    where = "retired=1" if case_id is None else "retired=1 AND case_id=?"
    retired, pending = 0, set()
    with closing(repo._get_conn()) as conn:
        rows = conn.execute(
            f"SELECT job_id,pcap_path FROM agent_capture_inputs WHERE {where}", () if case_id is None else (case_id,)
        ).fetchall()
        uploads = DataPaths.resolve().uploads
        for row in rows:
            job_id = row["job_id"]
            folder = input_root() / job_id
            try:
                if JOB_ID.fullmatch(job_id):
                    _discard_input(job_id, stop=True)
                path = Path(row["pcap_path"]) if row["pcap_path"] else None
                if (
                    path
                    and path.parent.resolve() == uploads.resolve()
                    and re.fullmatch(r"agent_[0-9a-f]{32}\.pcap", path.name)
                ):
                    path.unlink(missing_ok=True)
            except OSError as exc:
                _warn_retirement_once(folder, exc)
                pending.add(job_id)
                continue
            conn.execute("DELETE FROM agent_capture_inputs WHERE job_id=? AND retired=1", (job_id,))
            conn.commit()
            _retirement_warnings.discard(folder)
            retired += 1
    return retired, pending


def discard_input(job_id, *, stop=False):
    """Retire one job's disposable input directory, then delete it.

    The rename is atomic, so the launcher sees either the complete directory
    (including any ``cancel.json``) or nothing at all. Neither step follows a
    link: ``os.rename`` moves a link itself and ``shutil.rmtree`` refuses one.

    Args:
        job_id: Agent job whose input copy is no longer needed. The original
            capture in application data is never touched.
    """
    if not JOB_ID.fullmatch(job_id):
        return
    try:
        _discard_input(job_id, stop=stop)
    except OSError as exc:
        _warn_retirement_once(input_root() / job_id, exc)
    else:
        _retirement_warnings.discard(input_root() / job_id)


def _discard_input(job_id, *, stop):
    root = input_root()
    if stop:
        # Even a busy inbox can sometimes accept a stop signal.
        with suppress(OSError):
            _write_stop(root / job_id)
    retired = root / (".discard-" + job_id + "-" + uuid.uuid4().hex)
    try:
        os.rename(root / job_id, retired)
    except FileNotFoundError:
        return
    shutil.rmtree(retired, ignore_errors=True)


def _write_stop(folder):
    if folder.is_dir() and not folder.is_symlink():
        atomic_json(folder / "cancel.json", {"cancelled": True})


def request_stop(job_id, create=False):
    """Ask the launcher to stop (or never start) a job the broker has closed.

    Args:
        job_id: Closed agent job.
        create: Create the input directory when it does not exist yet, so a
            dispatch racing with the cancellation still finds the signal.
    """
    folder = input_root() / job_id
    if not JOB_ID.fullmatch(job_id):
        return
    try:
        if create:
            folder.mkdir(parents=True, exist_ok=True)
        _write_stop(folder)
    except OSError:
        if create:
            raise
        logger.warning("Unable to signal the launcher to stop job %s", job_id, exc_info=True)


def fail_active(repo, job_id, reason):
    """Fail a job only while it is still active; a concurrent cancellation stays terminal.

    Failing the job is what releases its queue-depth slot. Daily submission
    quota is counted per accepted submission and is not refunded on any failure.

    A job whose analysis is saved is never failed: that analysis completes it instead. A
    reason that means the launcher never answered also yields to a published result, checked
    under the same write lock: the collector then owns the job.

    Returns:
        True when this call moved the job to ``failed``.

    Raises:
        OSError: The result lookup failed for a reason other than absence. Nothing was
            written; the decision belongs to a later pass.
    """
    with _status_write(repo) as conn:
        if reason in UNANSWERED_REASONS and _exists(output_root() / (job_id + ".json")):
            return False
        return _fail_unsaved(conn, job_id, reason)


def _exists(path):
    """Whether a spool entry exists, without following links.

    Only a confirmed absence returns False. Any other lookup error propagates, because a
    published request or result the broker cannot see must never be treated as missing.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


@contextmanager
def _status_write(repo):
    """Write transaction for one broker status decision; contention defers it to a later pass."""
    with _broker_transaction(repo) as conn:
        yield conn
        conn.commit()


def _relay_heartbeat(repo, job_id):
    """Relay launcher progress in one short write. A job closed meanwhile is left as it is.

    Returns:
        False once the job is closed, so nothing about it is relayed.
    """
    with _status_write(repo) as conn:
        return repo._relay_progress(conn, job_id, "Offline packet analysis", 25, "Running in a private job container")


def _fail_unsaved(conn, job_id, reason):
    return (
        conn.execute(
            "UPDATE jobs SET status='failed',finished_at=?,error_code=? "
            f"WHERE id=? AND status IN ('queued','running') AND NOT {SAVED_ANALYSIS_SQL}",
            (datetime.now().isoformat(), reason, job_id),
        ).rowcount
        > 0
    )


def job_options(job):
    """Options the broker itself persisted at submission (trusted)."""
    try:
        options = json.loads(job.options_json or "{}")
    except (TypeError, ValueError):
        return {}
    return options if isinstance(options, dict) else {}


def wall_budget(options):
    """Seconds one parser run may take, from the broker-written job options."""
    value = options.get("_max_wall_seconds")
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_WALL_SECONDS
    return max(1, min(value, MAX_ACTIVE_SECONDS))


def _epoch(value):
    """Seconds since the epoch; naive values are local time, as job rows are written."""
    return value.timestamp() if isinstance(value, datetime) else None


def _mtime(path, directory=False):
    """Modification time of a regular file (or directory) without following links."""
    try:
        metadata = os.lstat(path)
    except OSError:
        return None
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    return metadata.st_mtime if expected(metadata.st_mode) else None


def _latest(now, *moments):
    """Most recent known moment, never later than ``now``."""
    return max((min(moment, now) for moment in moments if moment is not None), default=None)


def launcher_last_seen(results):
    """Latest trusted sign that the launcher is working: its own or any job's heartbeat."""
    seen = [_mtime(results / LAUNCHER_HEARTBEAT)]
    with suppress(OSError):
        seen.extend(_mtime(path) for path in results.glob("j_*.heartbeat"))
    return max((moment for moment in seen if moment is not None), default=None)


def deadline_passed(job, options, launcher_seen, now):
    """Whether an active agent job has outlived its broker-side deadline.

    The deadline is the job's wall budget plus a queue-wait allowance, measured
    from the latest of its submission, its own launcher heartbeat and any other
    launcher activity. A healthy launcher that is busy with other jobs therefore
    never trips it; an absent, stopped or Docker-less launcher does.
    """
    submitted = _epoch(job.submitted_at)
    latest = _latest(now, submitted, _epoch(job.heartbeat_at), launcher_seen)
    if latest is None:
        return False
    if now - latest > wall_budget(options) + QUEUE_WAIT_ALLOWANCE_SECONDS:
        return True
    return submitted is not None and now - submitted > MAX_ACTIVE_SECONDS


def reap_inputs(repo, now):
    """Remove disposable inputs of closed agent jobs that no launcher will read again.

    An input is removed once the launcher has acknowledged the job with an
    output file. Without an acknowledgement it is removed after a short grace
    when the launcher never started the job (a cancellation or deadline before
    dispatch), and otherwise only after the job's full deadline has passed in
    silence, because a parser container may still be attached to it.
    """
    try:
        _, pending = retire_case_inputs(repo)
    except Exception as exc:
        # Deletion receipts are durable, so the next pass retries them. Keep reaping
        # meanwhile: an inbox whose job row is gone is discarded below as an orphan.
        _step_failed(repo, "input retirement", exc)
        pending = set()
    else:
        _step_succeeded(repo, "input retirement")
    root, results = input_root(), output_root()
    try:
        folders = sorted(root.iterdir())
    except OSError:
        return
    for folder in folders:
        name = folder.name
        if match := re.fullmatch(r"\.retire-(j_[a-f0-9]{16})-[a-f0-9]{32}", name):
            try:
                _recover_quarantine(repo, folder, match[1])
            except (OSError, sqlite3.Error) as exc:
                _warn_retirement_once(folder, exc)
            else:
                _retirement_warnings.discard(folder)
            continue
        if name.startswith(".discard-"):
            shutil.rmtree(folder, ignore_errors=True)  # Interrupted removal; refuses links.
            continue
        if name in pending or not JOB_ID.fullmatch(name):
            continue
        job = repo.get_job(name)
        if job is None:
            # A legacy deletion/expired job may predate durable input ownership.
            discard_input(name, stop=True)
            continue
        if job.status in ACTIVE:
            continue
        options = job_options(job)
        if job.kind != JobKind.AGENT_ANALYSIS:
            continue
        if not os.path.lexists(results / (name + ".json")):
            heartbeat = _mtime(results / (name + ".heartbeat"))
            dispatched = job.started_at is not None or heartbeat is not None
            quiet_since = _latest(now, _epoch(job.finished_at), heartbeat, _mtime(folder, directory=True))
            limit = wall_budget(options) + QUEUE_WAIT_ALLOWANCE_SECONDS if dispatched else UNDISPATCHED_GRACE_SECONDS
            if quiet_since is None or now - quiet_since <= limit:
                continue
        discard_input(name)


def _backfill_cancelled(repo):
    """Give legacy agent cancellations a ``finished_at`` so job retention can reap them."""
    with _status_write(repo) as conn:
        conn.execute(
            "UPDATE jobs SET finished_at=COALESCE(heartbeat_at,started_at,submitted_at,?) "
            "WHERE status='cancelled' AND finished_at IS NULL AND " + AGENT_JOB_SQL,
            (datetime.now().isoformat(),),
        )


def completion_time(repo, analysis_id, case_id):
    """Broker clock for a finished analysis; never a parser-supplied timestamp.

    Collection can be replayed after an interruption. Reusing the stamp already
    stored for this analysis keeps the replayed snapshot identical, and capping
    it at the current time repairs a stamp an older build took from the parser.
    """
    now = datetime.now(UTC)
    with closing(repo._get_conn()) as conn:
        row = conn.execute(
            "SELECT analyzed_at FROM analyses WHERE id=? AND case_id=?", (analysis_id, case_id)
        ).fetchone()
    if row and row[0]:
        try:
            stored = datetime.fromisoformat(str(row[0]))
        except ValueError:
            return now
        if stored.tzinfo is None:
            stored = stored.replace(tzinfo=UTC)
        return min(stored.astimezone(UTC), now)
    return now


def parser_asserted(reported):
    """Bounded copy of what the untrusted parser said about itself."""
    kept = {key: reported[key] for key in _PARSER_ASSERTED_KEYS if key in reported}
    if len(canonical(kept).encode()) > MAX_PARSER_ASSERTED_BYTES:
        return {"omitted": "oversized"}
    return kept


def broker_provenance(job, options, isolation, reported, completed_at, input_bytes: int):
    """Ingest receipt built from broker-held facts.

    Everything at the top level comes from the broker or the trusted launcher.
    Tool versions, rule hashes and timestamps reported by the parser are
    unverifiable, so they are kept only under ``parser_asserted``. ``input_bytes``
    is the capture size the collector already read, so provenance adds no second
    filesystem read that a transient error could turn into a failed job.
    """
    from app.services.settings import CasePolicy, RunSettings, run_profile

    offline_options = selected_options(options) | {
        "egress_policy": EgressPolicy.OFFLINE.value,
        "osint_enabled": False,
        "llm_enabled": False,
    }
    effective = RunSettings.resolve(
        explicit=offline_options,
        saved={},
        environ={},
        policy=CasePolicy(EgressPolicy.OFFLINE),
    )
    profile = run_profile(
        effective,
        tool_versions={"agent_image_id": isolation["image_id"]},
        rules_sha256=None,
    )
    return {
        "schema_version": "2",
        "run_id": job.id,
        "attempt_id": job.id,
        "input_bytes": input_bytes,
        "options": selected_options(options),
        "completed_at": completed_at.isoformat(),
        "isolation": isolation,
        "egress": new_egress_receipt(EgressPolicy.OFFLINE),
        "run_profile": profile,
        "parser_asserted": parser_asserted(reported),
    }


@dataclass(frozen=True)
class _CollectionRetry:
    attempts: int
    retry_at: float
    terminal_error: str | None = None
    reads: int = 0  # Consecutive passes on which a read the result needs failed.
    unreadable_since: float | None = None


class _ResultUnreadable(Exception):
    """A read needed to check a published result failed. The result may be valid, so it is kept."""


def _read_for_collection(read, *args, missing=None):
    """Run one read the collector needs, telling read faults apart from invalid content.

    A link where a regular file belongs, or a receipt confirmed missing (``missing`` is its
    error message), is content that fails validation. Any other filesystem error is a read
    fault: the collector keeps the job and the file and tries again on a later pass.
    """
    try:
        return read(*args)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("linked worker output") from exc
        if missing is not None and isinstance(exc, FileNotFoundError):
            raise ValueError(missing) from exc
        raise _ResultUnreadable(str(exc)) from exc


_collection_retries: dict[tuple[str, str], _CollectionRetry] = {}
_staging_failures: dict[tuple[str, str], float] = {}  # (database, job id) -> when to settle a failed dispatch
_MAX_COLLECTION_ATTEMPTS = 3
_COLLECTION_BACKOFF_SECONDS = 5
_MAX_RESULT_READ_BACKOFF_SECONDS = 60


def _close_failed_result(repo, key, reason, clock):
    """When SQLite cannot record a result's failure yet, retry only the status write."""
    try:
        fail_active(repo, key[1], reason)
    except Exception:
        logger.exception("Could not record terminal failure for agent job %s", key[1])
        _collection_retries[key] = _CollectionRetry(
            _MAX_COLLECTION_ATTEMPTS, clock() + _COLLECTION_BACKOFF_SECONDS, reason
        )
        return
    _collection_retries.pop(key, None)
    # The launcher has answered, so nothing reads this disposable input copy again.
    discard_input(key[1])


def completion_receipt(job_id, case_id):
    """Result recorded on an agent job that is done; its analysis ID is fixed by the job ID."""
    return canonical(
        {
            "schema_version": 1,
            "kind": "agent_analysis",
            "analysis_id": job_id + "_analysis",
            "case_id": case_id,
            "offline": True,
            "evidence_saved": True,
        }
    ).encode()


def _complete_saved(repo, key, case_id):
    """Complete an active job from its saved analysis, without reading or saving evidence again.

    New analyses commit together with their job's completion. An older broker saved first and
    completed in a separate write, which a restart could interrupt.
    """
    try:
        with _status_write(repo) as conn:
            repo._finish_job(conn, key[1], completion_receipt(key[1], case_id))
    except Exception:
        logger.warning("Analysis for agent job %s is saved; completing it next pass", key[1], exc_info=True)
        return
    _collection_retries.pop(key, None)
    discard_input(key[1])


@contextmanager
def _staging_fence(repo, job_id):
    """Hold the write lock that publishers hold, so a request is either published or never will be."""
    with _status_write(repo) as conn:
        yield conn


def _settle_staging(repo, key, clock, error=None):
    """Decide a failed dispatch from the inbox and the database, never from the error alone.

    A published result belongs to the collector, and a ``request.json`` belongs to the launcher:
    another dispatcher may have published it, or this one failed only while cleaning up
    afterwards. Otherwise the job fails if it is still active. The decision is made under the
    write lock publishers take. Only a confirmed absence of both files lets the job fail: a
    lookup error, like a refused write, is settled again on a later pass the same way.
    """
    job_id = key[1]
    request = input_root() / job_id / "request.json"
    answer = output_root() / (job_id + ".json")
    try:
        with _staging_fence(repo, job_id) as conn:
            if _exists(answer):
                outcome = "answered"
            elif _exists(request):
                outcome = "published"
            elif _fail_unsaved(conn, job_id, INPUT_UNAVAILABLE):
                outcome = "failed"
            else:
                outcome = "closed"
    except Exception:
        logger.warning("Could not settle a failed dispatch for agent job %s; retrying", job_id, exc_info=True)
        _staging_failures[key] = clock() + _COLLECTION_BACKOFF_SECONDS
        return
    _staging_failures.pop(key, None)
    if outcome == "failed":
        logger.error("Could not stage the capture for agent job %s", job_id, exc_info=error)
        # The committed failure stops every publisher, so this transition owns the unpublished inbox.
        discard_input(job_id)
    elif outcome == "answered":
        logger.info("Agent job %s has a published result; the collector completes it", job_id, exc_info=error)
    elif outcome == "published":
        logger.info("Agent job %s is published; a failed staging attempt left it queued", job_id, exc_info=error)
    else:
        logger.info("Agent job %s was deleted or closed while its capture was staged", job_id)


def _worker_evidence(data, limits):
    """Adapt the worker's pipeline result and legacy optional sections to the transfer schema."""
    from app.services.capture_schema import DUPLICATE_FEATURES
    from app.services.capture_transfer import (
        RESULT_OBJECTS,
        RESULT_RECORDS,
        RESULT_STRINGS,
        restore_yara_paths,
        validate_evidence,
    )

    if not isinstance(data, dict) or not isinstance(data.get("features"), dict):
        raise ValueError("invalid features")
    fields = {key: data.get(key, {}) for key in RESULT_OBJECTS}
    fields.update({key: data.get(key, []) for key in RESULT_RECORDS | RESULT_STRINGS})
    for key in DUPLICATE_FEATURES:
        if key not in data and key in data["features"]:
            fields[key] = data["features"][key]
    fields.update(
        packet_count=data.get("packet_count", 0),
        duration_seconds=data.get("duration_seconds", 0),
        # Finalization derives the mapping from the validated evidence.
        attack_mapping=None,
        mitre_techniques=[],
    )
    # The compact agent protocol permits absent measurements. Validate present values
    # with the checkpoint schema and retain absence when constructing the saved analysis.
    absent = {
        k: default
        for k, default in (("dns_analysis", {}), ("tls_analysis", {}), ("duration_seconds", 0))
        if data.get(k) is None
    }
    fields.update(absent)
    if isinstance(fields["carved_items"], list):
        for item in fields["carved_items"]:
            if isinstance(item, dict):
                item.pop("path", None)
    metrics = data.get("capture_metrics")
    raw_ja3 = data.get("ja3")
    if raw_ja3 is None:  # older workers did not report JA3 coverage
        raw_ja3 = {"records": [], "summary": {}, "coverage": "unavailable"}
    fields, ja3, yara = validate_evidence(
        fields,
        raw_ja3,
        data.get("yara_results"),
        metrics.get("perf") if isinstance(metrics, dict) else None,
        limits,
        check_ja3_summary=True,
    )
    fields.update(dict.fromkeys(absent))
    return fields, ja3, restore_yara_paths(yara, [])


def collect(repo, now=None):
    """Run one broker pass: enforce deadlines, relay launcher progress, persist results.

    Args:
        repo: Case repository for the shared database.
        now: Current time in epoch seconds; injectable for tests.
    """
    from app.api.queue import _sha256_file
    from app.contracts.analysis import FinalizationInput
    from app.database.job_store import JobClosedError
    from app.services.analysis import finalize_analysis
    from app.services.capture_transfer import TransferLimits

    now = time.time() if now is None else now
    started = _monotonic()

    def clock():
        # ``now`` plus the time this pass has spent, so each retry backs off from its own attempt.
        return now + (_monotonic() - started)

    results = output_root()
    results.mkdir(parents=True, exist_ok=True)
    try:
        ensure_once(repo, "agent_cancel_backfill", lambda: _backfill_cancelled(repo))
    except sqlite3.Error as exc:
        # Optional bookkeeping. It is not cached until it succeeds, so a later pass runs it.
        _step_failed(repo, "cancellation backfill", exc)
    else:
        _step_succeeded(repo, "cancellation backfill")
    try:
        with closing(repo._get_conn()) as conn:
            pending = conn.execute(
                f"SELECT id,case_id,{SAVED_ANALYSIS_SQL} AS saved FROM jobs "
                "WHERE status IN ('queued','running') AND " + AGENT_JOB_SQL
            ).fetchall()
    except sqlite3.OperationalError as exc:
        _step_failed(repo, "job enumeration", exc)
        return
    _step_succeeded(repo, "job enumeration")
    launcher_seen = launcher_last_seen(results)
    database = str(repo._db_path)
    active = {(database, row["id"]) for row in pending}
    saved = {(database, row["id"]) for row in pending if row["saved"]}
    for remembered in (_overdue, _collection_retries, _staging_failures):
        for key in [key for key in remembered if key[0] == database and key not in active]:
            del remembered[key]
    for row in pending:
        observed = (database, row["id"])
        if observed in saved:
            # Its saved analysis is the durable receipt: complete it before any deadline or dispatch.
            _overdue.pop(observed, None)
            _complete_saved(repo, observed, row["case_id"])
            continue
        if os.path.lexists(results / (row["id"] + ".json")):
            # A published result belongs to the collector below, including its database retries.
            _overdue.pop(observed, None)
            _staging_failures.pop(observed, None)
            continue
        if observed in _staging_failures:
            if clock() >= _staging_failures[observed]:
                _settle_staging(repo, observed, clock)
            continue
        retry = _collection_retries.get(observed)
        if retry is not None and retry.terminal_error:
            # SQLite refused to record this job's failure. Retry only that write, after its backoff.
            if clock() >= retry.retry_at:
                _close_failed_result(repo, observed, retry.terminal_error, clock)
            continue
        try:
            job = repo.get_job(row["id"])
            if not job or job.status not in ACTIVE:
                continue
            options = job_options(job)
            if not options.get("_agent_id"):
                fail_active(repo, job.id, "job_kind_mismatch")
                continue
            # A published output is the launcher's answer; never time out a job that has one.
            if not os.path.lexists(results / (job.id + ".json")) and deadline_passed(job, options, launcher_seen, now):
                if now - _overdue.setdefault(observed, now) >= DEADLINE_CONFIRM_SECONDS:
                    # Recheck under the write lock: a result published since the check above
                    # belongs to the collector, which runs later in this pass.
                    if fail_active(repo, job.id, DEADLINE_EXCEEDED):
                        logger.warning("Agent job %s exceeded its deadline without launcher progress", job.id)
                        request_stop(job.id)
                    _overdue.pop(observed, None)
                    continue
            else:
                _overdue.pop(observed, None)
            try:
                dispatch(job, repo)
            except sqlite3.OperationalError:
                raise  # Contention: the job stays queued for the next pass (below).
            except Exception as error:
                # dispatch() closes each fence connection, rolling its transaction back, before an
                # error leaves it, so settling never waits on the broker's own lock.
                _settle_staging(repo, observed, clock, error)
                continue
            heartbeat = results / (job.id + ".heartbeat")
            if heartbeat.is_file() and not heartbeat.is_symlink() and time.time() - heartbeat.stat().st_mtime < 15:
                try:
                    current = read_output(job.id + ".heartbeat", 4096)
                    if abs(time.time() - float(current["heartbeat"])) > 15:
                        continue
                except (ValueError, TypeError, KeyError, OSError):
                    continue
                if not _relay_heartbeat(repo, job.id):
                    logger.info("Agent job %s closed; its launcher heartbeat is not relayed", job.id)
        except sqlite3.OperationalError:
            # Lock contention on one queued job must not hold back other jobs or the published
            # results below. Nothing is failed: the next pass retries, and the deadline above
            # still bounds a job that never dispatches.
            logger.warning("Database unavailable for agent job %s; retrying next pass", row["id"], exc_info=True)
        except Exception:
            # Any other fault stays with this job too. It is kept for the next pass, never failed blind.
            logger.exception("Could not process agent job %s; retrying next pass", row["id"])
    for output in results.glob("j_*.json"):
        job_id = output.stem
        key = (database, job_id)
        if key not in active or key in saved:
            continue
        retry = _collection_retries.get(key)
        if retry is not None:
            if clock() < retry.retry_at:
                continue
            if retry.terminal_error:
                _close_failed_result(repo, key, retry.terminal_error, clock)
                continue
        try:
            job = repo.get_job(job_id)
            if not job or job.status not in ACTIVE or job.kind != JobKind.AGENT_ANALYSIS:
                continue
            opts = job_options(job)
            if not opts.get("_agent_id"):
                _close_failed_result(repo, key, "job_kind_mismatch", clock)
                continue
            capture_bytes = _read_for_collection(os.path.getsize, job.pcap_path)
            limits = TransferLimits.for_capture(opts.get("pyshark_packet_limit"), capture_bytes)
            payload = _read_for_collection(read_output, output.name, min(32 * 1024 * 1024, limits.max_bytes))
            if not isinstance(payload, dict):
                raise ValueError("invalid worker result")
            expected_hash = _read_for_collection(_sha256_file, job.pcap_path)
            if payload.get("input_sha256") != expected_hash or not payload.get("ok"):
                reason = payload.get("error_code")
                # Parser bytes are only ever published beside an isolation receipt, so a
                # failure without one was written by the launcher itself.
                from_launcher = not os.path.lexists(results / (job_id + ".isolation"))
                if not (
                    reason in {"agent_time_budget_exceeded", "cancelled", "agent_result_too_large"}
                    or (reason == LAUNCHER_FAILED and from_launcher)
                ):
                    reason = "offline_worker_failed"
                _close_failed_result(repo, key, reason, clock)
                continue
            isolation = _read_for_collection(
                read_output, job_id + ".isolation", 4096, missing="Missing trusted job isolation receipt"
            )
            if (
                not isinstance(isolation, dict)
                or isolation.get("job_id") != job_id
                or isolation.get("backend") != "docker-per-job"
                or isolation.get("network") != "none"
                or isolation.get("input_scope") != "single-read-only-job"
                or isolation.get("scratch") != "private-tmpfs"
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", isolation.get("image_id", ""))
                or not re.fullmatch(r"[a-f0-9]{64}", isolation.get("container_id", ""))
            ):
                raise ValueError("Missing trusted job isolation receipt")
            reported = payload.get("provenance") or {}
            if not isinstance(reported, dict):
                raise ValueError("invalid provenance")
            analysis_id = job.id + "_analysis"
            completed_at = completion_time(repo, analysis_id, job.case_id)
            data, ja3, yara = _worker_evidence(payload["result"], limits)
            provenance = broker_provenance(job, opts, isolation, reported, completed_at, capture_bytes)
            source = FinalizationInput(
                analysis_id=analysis_id,
                case_id=job.case_id,
                analyzed_at=completed_at,
                pcap_path=job.pcap_path,
                pcap_hash=expected_hash,
                packet_count=data["packet_count"],
                features=data["features"],
                osint={},
                report="",
                dns_analysis=data["dns_analysis"],
                tls_analysis=data["tls_analysis"],
                yara_results=yara,
                beacon_records=data["beacon_df_records"],
                zeek_tables=data["zeek_tables"],
                zeek_log_paths={},
                ja3=ja3,
                carved_items=data["carved_items"],
                stages_run=data["stages_run"],
                warnings=data["warnings"],
                duration_seconds=data["duration_seconds"],
                provenance=provenance,
                rdns_map={},
                detection_profile=str(opts.get("detection_profile") or "default"),
                perf=(data["capture_metrics"] or {}).get("perf"),
            )
            try:
                # The job's done state commits in the analysis transaction, so saved evidence
                # never sits beside an active or failed job.
                finalize_analysis(source, repo=repo, complete_job=(job.id, completion_receipt(job.id, job.case_id)))
            except sqlite3.IntegrityError as error:
                if CANCELLED_ABORT not in str(error):
                    raise
                # The cancellation committed first; the database refused the analysis.
                logger.info("Agent job %s was cancelled before its result was saved", job_id)
                continue
            except JobClosedError:
                # A deadline or another terminal decision committed first; it stands, and nothing is saved.
                logger.info("Agent job %s was closed before its result was saved", job_id)
                continue
            _collection_retries.pop(key, None)
            # This is only the disposable worker copy. The original capture remains in app data.
            discard_input(job_id)
        except sqlite3.OperationalError:
            attempts = retry.attempts + 1 if retry else 1
            if attempts >= _MAX_COLLECTION_ATTEMPTS:
                logger.exception("Agent job %s exhausted its database retries", job_id)
                _close_failed_result(repo, key, "evidence_persistence_failed", clock)
            else:
                delay = _COLLECTION_BACKOFF_SECONDS * 2 ** (attempts - 1)
                _collection_retries[key] = _CollectionRetry(attempts, clock() + delay)
                logger.warning("Database unavailable for agent job %s; retry in %ss", job_id, delay, exc_info=True)
        except (sqlite3.IntegrityError, sqlite3.DataError):
            logger.exception("Could not persist evidence for agent job %s", job_id)
            _close_failed_result(repo, key, "evidence_persistence_failed", clock)
        except _ResultUnreadable:
            # The job and its published files stay. Retries back off, and the job fails with its own
            # code only once it reaches its hard deadline, so one transient error never loses a result.
            reads = (retry.reads if retry else 0) + 1
            since = retry.unreadable_since if retry and retry.unreadable_since is not None else clock()
            submitted = _epoch(job.submitted_at)
            if clock() - (since if submitted is None else submitted) > MAX_ACTIVE_SECONDS:
                logger.exception("Result of agent job %s stayed unreadable until its hard deadline", job_id)
                _close_failed_result(repo, key, RESULT_UNREADABLE, clock)
            else:
                delay = min(_COLLECTION_BACKOFF_SECONDS * 2 ** (reads - 1), _MAX_RESULT_READ_BACKOFF_SECONDS)
                _collection_retries[key] = _CollectionRetry(
                    retry.attempts if retry else 0, clock() + delay, reads=reads, unreadable_since=since
                )
                logger.warning("Could not read the result of agent job %s; retry in %ss", job_id, delay, exc_info=True)
        except Exception:
            logger.exception("Could not collect result for agent job %s", job_id)
            _close_failed_result(repo, key, "worker_result_invalid", clock)
    try:
        reap_inputs(repo, now)
    except Exception as exc:
        # Results are already saved by now; reaping is retried on the next pass.
        _step_failed(repo, "input reaping", exc)
    else:
        _step_succeeded(repo, "input reaping")


async def broker_loop(repo):
    from app.utils.logger import get_logger

    get_logger(__name__)  # Attach the application's handlers to this module's logger.
    while True:
        try:
            await asyncio.to_thread(collect, repo)
        except Exception:
            logger.exception("Agent result collection failed")
        await asyncio.sleep(2)
