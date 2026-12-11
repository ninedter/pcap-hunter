"""Job Store operations behind the CaseRepository facade."""

from __future__ import annotations

import json
import logging
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.contracts.blobs import UnsupportedBlobVersion, decode_blob, encode_blob
from app.database.models import (
    Job,
    JobKind,
    JobStatus,
)

logger = logging.getLogger(__name__)


JOB_LEASE_SECONDS = 120
LEASE_PREFIX = "lease:"
# Durable rows have no owner until claimed. Adopt pre-service web/API rows,
# leaving the legacy Streamlit pool and offline agent launcher alone.
_DISPATCHABLE = (
    "kind!='agent_analysis' AND ("
    "(status='queued' AND (owner_token IS NULL OR owner_token LIKE 'web@%' OR owner_token LIKE 'api@%')) "
    "OR (status='running' AND owner_token LIKE 'lease:%' AND heartbeat_at<=?))"
)


@dataclass(frozen=True)
class JobLease:
    """Identity of one execution attempt, valid while its heartbeat is fresh."""

    job_id: str
    token: str


class JobCapacityError(Exception):
    """The durable queue is at its configured capacity."""


class JobLeaseLostError(Exception):
    """A worker attempted to persist evidence after losing its lease."""


class JobClosedError(Exception):
    """A job's result arrived after the job was failed, cancelled or deleted; nothing was saved."""


def _lease_cutoff() -> str:
    return (datetime.now() - timedelta(seconds=JOB_LEASE_SECONDS)).isoformat()


def _stage_record(stages: Any, warnings: Any, policy: Any) -> dict[str, Any]:
    """One job's recorded stage keys, warnings and egress policy, keeping only well-formed values."""
    return {
        "stages": [stage for stage in stages if isinstance(stage, str)] if isinstance(stages, list) else [],
        "warnings": [item for item in warnings if isinstance(item, str)] if isinstance(warnings, list) else [],
        "egress_policy": policy if isinstance(policy, str) else None,
    }


# A naive wall-clock time was written in the writer's time zone, which nothing stored names. UTC
# offsets run from -12:00 to +14:00, so the instant lies between these two distances from the same
# reading taken as UTC.
_NAIVE_EARLIEST = timedelta(hours=-14)
_NAIVE_LATEST = timedelta(hours=12)


def _instant_bounds(value: Any) -> tuple[datetime, datetime] | None:
    """The earliest and latest instant a stored time can mean, or None when unreadable.

    A time stored with its UTC offset is one instant. A naive one (job ``started_at`` and
    ``finished_at``) is local wall-clock time in the writer's zone, so it is never read in the
    reader's zone: it stands for every instant a UTC offset could give it.
    """
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is not None:
            return moment, moment
        as_utc = moment.replace(tzinfo=UTC)
        return as_utc + _NAIVE_EARLIEST, as_utc + _NAIVE_LATEST
    except (ValueError, OverflowError):
        return None


def _instant(value: Any) -> datetime | None:
    """A time stored with its UTC offset as an aware instant; None for a naive or unreadable one."""
    bounds = _instant_bounds(value)
    return bounds[0] if bounds is not None and bounds[0] == bounds[1] else None


# How one stage of the current attempt ended, as the worker records it in ``jobs.stage_outcomes``:
# it ran to completion, it did not run for a reason the worker names, or it did not run and the
# worker has no fixed reason for it.
STAGE_DONE = "done"
STAGE_SKIPPED = "skipped"
STAGE_SKIP_REASONS = frozenset(
    {
        "disabled",
        "offline",
        "egress_policy",
        "not_configured",
        "settings_unavailable",
        "failed",
        "deadline",
        "nothing_to_scan",
    }
)
_STAGE_OUTCOMES = STAGE_SKIP_REASONS | {STAGE_DONE, STAGE_SKIPPED}


def _outcomes_json(outcomes: dict[str, str]) -> str:
    """The JSON patch for ``jobs.stage_outcomes``; rejects anything but a fixed outcome code."""
    for stage, outcome in outcomes.items():
        if not isinstance(stage, str) or not stage or outcome not in _STAGE_OUTCOMES:
            raise ValueError(f"Unknown stage outcome: {stage!r}={outcome!r}")
    return json.dumps(outcomes)


# Merges newly recorded outcomes into the attempt's record inside the same UPDATE as its progress.
_MERGE_OUTCOMES_SQL = (
    "stage_outcomes=json_patch(CASE WHEN json_valid(stage_outcomes) THEN stage_outcomes ELSE '{}' END, ?)"
)


def _flag(value: Any) -> bool | None:
    """A JSON boolean, as SQLite's ``json_type`` or Python's decoder gives it; None for anything else."""
    if value is True or value == "true":
        return True
    if value is False or value == "false":
        return False
    return None


# The result fields read for each finished job, in this order: stage keys, warnings, egress
# policy, analysis ID, result kind, the JSON type of ``analysis_stages_run``, whether the result
# holds a narrative, and the egress receipt's LLM ``attempted`` and ``blocked`` flags. SQLite
# reads them from a plain JSON result, so a narrative or other large field never reaches Python.
_RESULT_FIELDS_SQL = (
    "json_array(json_extract(result, '$.stages_run'), json_extract(result, '$.warnings'), "
    "json_extract(result, '$.capture_metrics.egress.policy'), json_extract(result, '$.analysis_id'), "
    "json_extract(result, '$.kind'), json_type(result, '$.analysis_stages_run'), "
    "json_type(result, '$.summary_narrative')='text' AND length(json_extract(result, '$.summary_narrative'))>0, "
    "json_type(result, '$.capture_metrics.egress.llm.attempted'), "
    "json_type(result, '$.capture_metrics.egress.llm.blocked'))"
)


def _legacy_result_fields(raw: bytes | str | None) -> list[Any] | None:
    """The ``_RESULT_FIELDS_SQL`` fields of a result that is not plain JSON, such as an older gzip result.

    Uses the bounded job-result decoder. Returns None when the result cannot be read.
    """
    try:
        payload = decode_blob("job_result", raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    metrics = payload.get("capture_metrics")
    egress = metrics.get("egress") if isinstance(metrics, dict) else None
    egress = egress if isinstance(egress, dict) else {}
    llm = egress.get("llm") if isinstance(egress.get("llm"), dict) else {}
    narrative = payload.get("summary_narrative")
    return [
        payload.get("stages_run"),
        payload.get("warnings"),
        egress.get("policy"),
        payload.get("analysis_id"),
        payload.get("kind"),
        "array" if isinstance(payload.get("analysis_stages_run"), list) else None,
        isinstance(narrative, str) and narrative != "",
        _flag(llm.get("attempted")),
        _flag(llm.get("blocked")),
    ]


def count_active_public_jobs(conn) -> int:
    """Count jobs that use ordinary queue capacity, including offline agent jobs."""
    return conn.execute(
        "SELECT COUNT(*) FROM jobs WHERE kind!='supporting_export' AND status IN ('queued','running')"
    ).fetchone()[0]


class JobStore:
    """Job Store methods mixed into CaseRepository."""

    def capture_display_name(self, case_id: str, pcap_path: str) -> str:
        """Resolve the uploaded name even after its job leaves the workbench's recent list."""
        with closing(self._get_conn()) as conn:
            for (options,) in conn.execute(
                "SELECT options_json FROM jobs WHERE case_id=? AND pcap_path=? AND options_json IS NOT NULL "
                "ORDER BY submitted_at DESC",
                (case_id, pcap_path),
            ):
                try:
                    payload = decode_blob("job_options", options)
                except (ValueError, TypeError, UnsupportedBlobVersion):
                    continue
                name = payload.get("display_name") if isinstance(payload, dict) else None
                if isinstance(name, str) and name:
                    return name
        return Path(pcap_path).name

    @staticmethod
    def _version_result(conn, job_id: str, result_json: bytes | None) -> bytes | None:
        """Version a terminal result while keeping its payload fields flat."""
        if result_json is None:
            return None
        row = conn.execute("SELECT kind FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            return result_json
        payload = decode_blob("job_result", result_json)
        return encode_blob("job_result", payload | {"kind": row["kind"]})

    _job_lease: JobLease | None = None

    def _job_write_guard(self, job_id: str) -> tuple[str, tuple]:
        lease = self._job_lease
        if lease is None:
            return "", ()
        return (
            " AND id=? AND status='running' AND owner_token=? "
            "AND julianday(heartbeat_at)>julianday('now','localtime')-?",
            (lease.job_id if job_id == lease.job_id else None, lease.token, JOB_LEASE_SECONDS / 86400),
        )

    def assert_job_lease_for_analysis(self, conn) -> None:
        """Fence analysis writes in the same transaction that saves their evidence."""
        lease = self._job_lease
        if lease is None:
            return
        conn.execute("BEGIN IMMEDIATE")
        guard, params = self._job_write_guard(lease.job_id)
        if conn.execute(f"SELECT 1 FROM jobs WHERE id=?{guard}", (lease.job_id, *params)).fetchone() is None:
            raise JobLeaseLostError(lease.job_id)

    def create_job(self, job: Job, *, queue_depth: int | None = None) -> str:
        conn = self._get_conn()
        try:
            if queue_depth is not None:
                conn.execute("BEGIN IMMEDIATE")
                self._check_capacity(conn, 1, queue_depth)
            self._insert_job(conn, job)
            conn.commit()
            return job.id
        finally:
            conn.close()

    @staticmethod
    def _check_capacity(conn, count: int, depth: int) -> None:
        active = count_active_public_jobs(conn)
        if active + count > depth:
            raise JobCapacityError(f"queue full ({active}/{depth})")

    @staticmethod
    def _insert_job(conn, job: Job) -> None:
        if not job.id:
            job.id = f"j_{uuid.uuid4().hex[:8]}"
        options_json = job.options_json
        if options_json is not None:
            try:
                options_json = encode_blob("job_options", decode_blob("job_options", options_json)).decode("utf-8")
            except UnsupportedBlobVersion:
                raise
            except (TypeError, ValueError):
                # Keep malformed receipts visible so recovery can classify
                # them, without treating them as runnable analyses.
                job.kind = JobKind.UNKNOWN
        conn.execute(
            """
            INSERT INTO jobs (id, case_id, pcap_path, options_json, status,
                              progress_stage, progress_done, progress_total,
                              progress_percent, progress_message,
                              submitted_at, heartbeat_at, owner_token, kind)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job.id,
                job.case_id,
                job.pcap_path,
                options_json,
                job.status.value,
                job.progress_stage,
                job.progress_done,
                job.progress_total,
                job.progress_percent,
                job.progress_message,
                job.submitted_at.isoformat(),
                datetime.now().isoformat(),
                job.owner_token,
                job.kind.value,
            ),
        )

    def get_job(self, job_id: str) -> Job | None:
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            return Job.from_dict(dict(row), decode_result=True)
        finally:
            conn.close()

    def get_public_job(self, job_id: str) -> Job | None:
        """Resolve a user-facing job without exposing private download requests."""
        job = self.get_job(job_id)
        return job if job and job.kind != JobKind.SUPPORTING_EXPORT else None

    def list_jobs(
        self,
        *,
        case_id: str | None = None,
        statuses: list[JobStatus] | None = None,
        limit: int = 100,
    ) -> list[Job]:
        """List recent user-facing jobs, optionally scoped to a case and lifecycle states."""
        clauses = ["kind != 'supporting_export'"]
        params: list[Any] = []
        if case_id:
            clauses.append("case_id = ?")
            params.append(case_id)
        if statuses:
            placeholders = ", ".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")  # noqa: S608 - placeholders only
            params.extend(status.value for status in statuses)

        where = f"WHERE {' AND '.join(clauses)}"
        params.append(max(1, min(int(limit), 1000)))
        conn = self._get_conn()
        try:
            rows = conn.execute(
                f"SELECT id,case_id,pcap_path,options_json,kind,status,progress_stage,progress_done,"
                "progress_total,progress_percent,progress_message,submitted_at,started_at,finished_at,"
                "heartbeat_at,error_code,error_detail,owner_token,NULL AS result_json "
                f"FROM jobs {where} ORDER BY submitted_at DESC LIMIT ?",  # noqa: S608 - fixed clauses
                params,
            ).fetchall()
            return [Job.from_dict(dict(row)) for row in rows]
        finally:
            conn.close()

    def job_stage_records(self, job_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Stage keys, warnings and egress policy recorded for finished jobs.

        SQLite extracts these fields from a plain JSON result, so a result
        payload, which can be large, is not decoded in Python. An older gzip
        result is fetched and decoded one row at a time through the bounded
        job-result decoder, so a poll holds at most one compressed result and
        its decoded form. A receipt without a stage list that names its analysis
        (an agent job's) is read from that analysis's evidence snapshot, which
        records the same pipeline stages, warnings and egress receipt as the
        saved analysis. A job whose record cannot be read, or proves nothing, is
        left out.

        A report-only retry receipt written before the retry kept the analysis's
        coverage apart (no ``analysis_stages_run``) copied the analysis's stage
        list and warnings. Its entry also has ``report_attempt``: whether the
        receipt holds a narrative, the egress receipt's LLM ``attempted`` and
        ``blocked`` flags, and ``copied_warnings``, the warning list of each
        analysis snapshot the retry may have copied (see
        ``_retry_snapshot_warnings``), so the caller can judge the retry by its
        own attempt.

        Only a non-empty string names an analysis. An array or object ID, which
        both decoders keep as a list or dict, names none: that job reads as
        having no analysis, and every other job is read as usual.

        Returns:
            ``{job_id: {"stages": [...], "warnings": [...], "egress_policy": str | None}}``.
        """
        records: dict[str, dict[str, Any]] = {}
        linked: dict[str, tuple[str, str]] = {}  # job id -> (analysis id, case id)
        old_reports: dict[str, tuple[str | None, list[Any]]] = {}  # job id -> (analysis id, fields)
        ids = list(dict.fromkeys(job_ids))
        conn = self._get_conn()
        try:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                placeholders = ", ".join("?" for _ in chunk)
                # Only the extracted fields are fetched here: a result that is not plain JSON is read below on its own.
                rows = conn.execute(
                    f"SELECT id, case_id, kind, CASE WHEN json_valid(result) THEN {_RESULT_FIELDS_SQL} END AS fields "
                    "FROM (SELECT id, case_id, kind, CAST(result_json AS TEXT) AS result FROM jobs "
                    f"WHERE status='done' AND result_json IS NOT NULL AND id IN ({placeholders}))",  # noqa: S608 - placeholders only
                    chunk,
                ).fetchall()
                for row in rows:
                    fields = (
                        json.loads(row["fields"])
                        if row["fields"] is not None
                        else self._legacy_job_fields(conn, row["id"])
                    )
                    if fields is None:
                        continue
                    stages, warnings, policy, analysis_id, kind, analysis_stages_type = fields[:6]
                    analysis_id = analysis_id if isinstance(analysis_id, str) and analysis_id else None
                    if (kind or row["kind"]) == JobKind.LLM_REPORT.value and analysis_stages_type != "array":
                        if isinstance(stages, list):
                            old_reports[row["id"]] = (analysis_id, fields)
                    elif isinstance(stages, list):
                        records[row["id"]] = _stage_record(stages, warnings, policy)
                    elif analysis_id is not None:
                        linked[row["id"]] = (analysis_id, row["case_id"])
            snapshots = self._analysis_stage_fields(conn, sorted({analysis_id for analysis_id, _ in linked.values()}))
            copied = self._retry_snapshot_warnings(
                conn, {job_id: analysis_id for job_id, (analysis_id, _) in old_reports.items() if analysis_id}
            )
        finally:
            conn.close()
        for job_id, key in linked.items():
            if key in snapshots:
                records[job_id] = _stage_record(*snapshots[key])
        for job_id, (_, fields) in old_reports.items():
            stages, warnings, policy, _, _, _, narrative, attempted, blocked = fields
            records[job_id] = _stage_record(stages, warnings, policy) | {
                "report_attempt": {
                    "narrative": bool(narrative),
                    "attempted": _flag(attempted),
                    "blocked": _flag(blocked),
                    "copied_warnings": copied.get(job_id, []),
                }
            }
        return records

    @staticmethod
    def _legacy_job_fields(conn, job_id: str) -> list[Any] | None:
        """Fetch and decode one result that is not plain JSON, releasing the compressed blob on return."""
        row = conn.execute("SELECT result_json FROM jobs WHERE id=?", (job_id,)).fetchone()
        return _legacy_result_fields(row[0]) if row is not None else None

    @staticmethod
    def _retry_snapshot_warnings(conn, retries: dict[str, str]) -> dict[str, list[list[str] | None]]:
        """The warning lists an old report-only retry may have copied from its analysis.

        The retry copied the analysis's warnings as they stood when it ran, and
        every save of the analysis adds an evidence snapshot with them. So it
        copied the latest snapshot saved before it started, or one saved while
        it ran. A snapshot saved after it finished is not a candidate, and a
        missing job time leaves that side open. The retry's times are naive
        local wall-clock time and the snapshots' are UTC, so a snapshot counts
        as before the start or after the finish only when that holds in every
        time zone the retry could have been written in (``_instant_bounds``).
        One saved within that margin stays a candidate, so the same rows give
        the same candidates to a reader in any time zone. A candidate without a warning
        list gives None: its warnings are unknown. An agent receipt's lookup,
        which reads the first snapshot, is separate.

        Args:
            retries: ``{job_id: analysis_id}``.

        Returns:
            ``{job_id: [warnings or None, ...]}``, oldest first, for jobs with a candidate.
        """
        candidates: dict[str, list[list[str] | None]] = {}
        pairs = sorted(retries.items())
        for start in range(0, len(pairs), 400):
            chunk = pairs[start : start + 400]
            rows = conn.execute(
                f"WITH retry(job_id, analysis_id) AS (VALUES {', '.join('(?, ?)' for _ in chunk)}) "  # noqa: S608 - placeholders only
                "SELECT r.job_id, s.created_at, j.started_at, j.finished_at, "
                "CASE WHEN json_type(s.manifest, '$.warnings')='array' "
                "THEN json_extract(s.manifest, '$.warnings') END AS warnings "
                "FROM retry r JOIN jobs j ON j.id=r.job_id "
                "JOIN evidence_snapshots s ON s.analysis_id=r.analysis_id AND s.case_id=j.case_id "
                "WHERE json_valid(s.manifest) ORDER BY r.job_id, s.created_at, s.rowid",
                [value for pair in chunk for value in pair],
            ).fetchall()
            before: dict[str, list[str] | None] = {}
            during: dict[str, list[list[str] | None]] = {}
            for row in rows:
                saved = _instant(row["created_at"])
                started, finished = _instant_bounds(row["started_at"]), _instant_bounds(row["finished_at"])
                warnings = (
                    _stage_record([], json.loads(row["warnings"]), None)["warnings"]
                    if row["warnings"] is not None
                    else None
                )
                if saved is not None and finished is not None and saved > finished[1]:
                    continue  # Saved after the retry finished, whatever the writer's time zone was.
                if saved is not None and started is not None and saved <= started[0]:
                    before[row["job_id"]] = warnings  # In save order, so the latest one stays.
                else:
                    during.setdefault(row["job_id"], []).append(warnings)
            for job_id in sorted({*before, *during}):
                candidates[job_id] = [before[job_id]] if job_id in before else []
                candidates[job_id].extend(during.get(job_id, []))
        return candidates

    def job_stage_outcomes(self, job_ids: list[str]) -> dict[str, dict[str, str]]:
        """How each stage of a job's current attempt ended, as its worker recorded it.

        OSINT and the AI report write their outcome in the same statement that
        publishes the stage's completion. YARA does so only when the worker runs
        the scan in-process or publishes a deadline skip. The seven pipeline
        stages, and YARA under container execution, get theirs together when the
        pipeline returns, so until then a stage can be counted complete with no
        outcome recorded. A claim or reclaim empties the record, so it only ever
        describes the attempt that holds the job. Nothing is matched against
        saved analyses or their times.

        Returns:
            ``{job_id: {stage_key: "done" | "skipped" | reason code}}`` for every job that
            has a record, which may be empty. A job without one (a row written before the
            record existed, or one no attempt has started) is left out.
        """
        records: dict[str, dict[str, str]] = {}
        ids = list(dict.fromkeys(job_ids))
        conn = self._get_conn()
        try:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                rows = conn.execute(
                    "SELECT id, stage_outcomes FROM jobs WHERE stage_outcomes IS NOT NULL "
                    f"AND id IN ({', '.join('?' for _ in chunk)})",  # noqa: S608 - placeholders only
                    chunk,
                ).fetchall()
                for row in rows:
                    try:
                        stored = json.loads(row["stage_outcomes"])
                    except (TypeError, ValueError):
                        stored = None
                    stored = stored if isinstance(stored, dict) else {}
                    records[row["id"]] = {
                        stage: outcome
                        for stage, outcome in stored.items()
                        if isinstance(outcome, str) and outcome in _STAGE_OUTCOMES
                    }
        finally:
            conn.close()
        return records

    def record_job_stage_outcomes(self, job_id: str, outcomes: dict[str, str]) -> None:
        """Record how stages ended when no progress is published with them; the attempt's lease guards the write."""
        if not outcomes:
            return
        guard, lease_params = self._job_write_guard(job_id)
        conn = self._get_conn()
        try:
            conn.execute(
                f"UPDATE jobs SET {_MERGE_OUTCOMES_SQL}, heartbeat_at=? "  # noqa: S608 - fixed clauses
                "WHERE id=? AND status IN ('queued','running')" + guard,
                (_outcomes_json(outcomes), datetime.now().isoformat(), job_id, *lease_params),
            )
            conn.commit()
        finally:
            conn.close()

    def stopped_run_stage_records(self, runs: dict[str, str]) -> dict[str, dict[str, Any]]:
        """The saved stage record of failed or cancelled jobs that have no attempt record of their own.

        Only for a row written before ``jobs.stage_outcomes`` existed. Such a
        job's worker saved its analysis, with the stages run so far, before the
        AI report stage, and each evidence snapshot keeps the run's ingest
        receipt, whose ``run_id`` is the job ID. The run's latest snapshot is
        the record its analysis holds, the one the Dashboard counts. Which
        attempt saved it is not recorded and is not guessed from times: the job
        has stopped, so no attempt is running against it. The manifest is plain
        JSON, so SQLite extracts the fields.

        Args:
            runs: ``{job_id: case_id}`` of the jobs to look up.

        Returns:
            ``{job_id: {"stages": [...], "warnings": [...], "egress_policy": str | None}}``,
            only for jobs whose run saved a record.
        """
        records: dict[str, dict[str, Any]] = {}
        job_ids = sorted(runs)
        conn = self._get_conn()
        try:
            for start in range(0, len(job_ids), 400):
                chunk = job_ids[start : start + 400]
                rows = conn.execute(
                    "SELECT j.id AS run_id, s.case_id, "
                    "json_array(json_extract(s.manifest, '$.coverage.pipeline_stages'), "
                    "json_extract(s.manifest, '$.warnings'), json_extract(s.manifest, '$.provenance.egress.policy')) "
                    "AS fields FROM jobs j JOIN analyses a ON a.case_id=j.case_id "
                    "JOIN evidence_snapshots s ON s.analysis_id=a.id AND s.case_id=j.case_id "
                    f"WHERE j.id IN ({', '.join('?' for _ in chunk)}) AND j.stage_outcomes IS NULL "  # noqa: S608 - placeholders only
                    "AND j.status IN ('failed','cancelled') AND json_valid(s.manifest) "
                    "AND json_type(s.manifest, '$.coverage.pipeline_stages')='array' "
                    "AND json_extract(s.manifest, '$.provenance.run_id')=j.id "
                    "ORDER BY s.created_at, s.rowid",
                    chunk,
                ).fetchall()
                for row in rows:
                    if runs.get(row["run_id"]) == row["case_id"]:
                        records[row["run_id"]] = _stage_record(*json.loads(row["fields"]))  # In save order.
        finally:
            conn.close()
        return records

    @staticmethod
    def _analysis_stage_fields(conn, analysis_ids: list[str]) -> dict[tuple[str, str], tuple[Any, Any, Any]]:
        """Stages, warnings and egress policy of each analysis, from its first evidence snapshot.

        The first snapshot is the one saved with the analysis, in the same transaction that
        completed an agent job. The manifest is plain JSON, so SQLite extracts the fields.
        """
        fields: dict[tuple[str, str], tuple[Any, Any, Any]] = {}
        for start in range(0, len(analysis_ids), 500):
            chunk = analysis_ids[start : start + 500]
            placeholders = ", ".join("?" for _ in chunk)
            rows = conn.execute(
                "SELECT analysis_id, case_id, json_array(json_extract(manifest, '$.coverage.pipeline_stages'), "
                "json_extract(manifest, '$.warnings'), json_extract(manifest, '$.provenance.egress.policy')) AS fields "
                f"FROM evidence_snapshots WHERE analysis_id IN ({placeholders}) AND json_valid(manifest) "  # noqa: S608 - placeholders only
                "AND json_type(manifest, '$.coverage.pipeline_stages')='array' ORDER BY created_at, rowid",
                chunk,
            ).fetchall()
            for row in rows:
                fields.setdefault((row["analysis_id"], row["case_id"]), tuple(json.loads(row["fields"])))
        return fields

    def update_job_status(
        self,
        job_id: str,
        status: JobStatus,
        error_code: str | None = None,
        error_detail: str | None = None,
        result_json: bytes | None = None,
    ) -> bool:
        """Move a job to ``status`` without ever leaving a terminal state.

        Terminal writes (done/failed/cancelled) are compare-and-set: they only
        apply while the job is still queued or running, so a late writer cannot
        overwrite an earlier terminal outcome. A job that already finished is
        likewise never moved back to running.

        Args:
            job_id: Job to update.
            status: Target lifecycle state.
            error_code: Machine-readable failure code (terminal states).
            error_detail: Human-readable failure detail (terminal states).
            result_json: Result payload (terminal states).

        Returns:
            True when a row changed; False when the job is missing or was
            already terminal.
        """
        now = datetime.now().isoformat()
        conn = self._get_conn()
        try:
            if status == JobStatus.RUNNING:
                cur = conn.execute(
                    "UPDATE jobs SET status=?, started_at=?, heartbeat_at=?, "
                    "stage_outcomes=CASE WHEN status='queued' THEN '{}' ELSE stage_outcomes END "
                    "WHERE id=? AND status IN ('queued','running')",
                    (status.value, now, now, job_id),
                )
            elif status in (JobStatus.DONE, JobStatus.FAILED, JobStatus.CANCELLED):
                result_json = self._version_result(conn, job_id, result_json)
                cur = conn.execute(
                    """UPDATE jobs SET status=?, finished_at=?, error_code=?,
                                        error_detail=?, result_json=?
                       WHERE id=? AND status IN ('queued','running')""",
                    (status.value, now, error_code, error_detail, result_json, job_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE jobs SET status=? WHERE id=? AND status IN ('queued','running')", (status.value, job_id)
                )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def start_job_if_queued(self, job_id: str, owner_token: str | None = None) -> bool:
        """Atomically flip a QUEUED job to RUNNING; False if it is missing or no longer queued.

        Args:
            job_id: Job to start.
            owner_token: Identity of the process running the job. When given it
                replaces the dispatcher's token so restart recovery can tell
                whose job this is; ``None`` keeps whatever is stored.
        """
        now = datetime.now().isoformat()
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='running', started_at=?, heartbeat_at=?, stage_outcomes='{}', "
                "owner_token=COALESCE(?, owner_token) WHERE id=? AND status='queued'",
                (now, now, owner_token, job_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def claim_queued_job(self, job_id: str, owner_token: str, *, expected_owner: str | None) -> bool:
        """Atomically hand a still-QUEUED job to a new dispatcher.

        Args:
            job_id: Job to adopt.
            owner_token: The adopting process's token.
            expected_owner: Owner the caller observed (``None`` for legacy rows);
                the claim fails if another process changed it in the meantime.

        Returns:
            True when this call took ownership.
        """
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET owner_token=? WHERE id=? AND status='queued' AND owner_token IS ?",
                (owner_token, job_id, expected_owner),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def list_dispatchable_jobs(self, limit: int, *, exports_only: bool = False) -> list[Job]:
        """Select waiting or expired jobs FIFO within the requested worker pool."""
        kind_filter = "kind='supporting_export'" if exports_only else "kind!='supporting_export'"
        with closing(self._get_conn()) as conn:
            rows = conn.execute(
                "SELECT id,case_id,pcap_path,options_json,kind,status,submitted_at,heartbeat_at,owner_token "
                f"FROM jobs WHERE {kind_filter} AND {_DISPATCHABLE} ORDER BY submitted_at,id LIMIT ?",
                (_lease_cutoff(), limit),
            ).fetchall()
            return [Job.from_dict(dict(row)) for row in rows]

    def claim_job_lease(self, lease: JobLease, *, expected_owner: str | None) -> bool:
        """Start or reclaim a job only if its observed owner and state still allow it."""
        conn = self._get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            now = datetime.now().isoformat()
            cur = conn.execute(
                "UPDATE jobs SET status='running', owner_token=?, started_at=?, heartbeat_at=?, "
                "progress_stage=NULL, progress_done=0, progress_percent=0, progress_message='Starting analysis', "
                # The stage outcomes belong to the attempt, like the progress above: a new attempt starts with none.
                "stage_outcomes='{}' "
                f"WHERE id=? AND owner_token IS ? AND {_DISPATCHABLE}",
                (lease.token, now, now, lease.job_id, expected_owner, _lease_cutoff()),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def cancel_job_if_queued(self, job_id: str) -> bool:
        """Atomically cancel a job only while it is still QUEUED; False if missing or already started."""
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='cancelled', finished_at=?, error_code=NULL, error_detail=NULL, "
                "result_json=NULL WHERE id=? AND status='queued'",
                (datetime.now().isoformat(), job_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def complete_job(self, job_id: str, result_json: bytes, *, only_active: bool = True) -> bool:
        """Mark a job done and reconcile its progress in one atomic write.

        Skipped stages never emit progress events, so a finished job would
        otherwise freeze at its last snapshot (e.g. 50%).

        The write is compare-and-set: it only applies while the job is still
        queued or running, so a late ``done`` cannot resurrect a job that was
        already failed or cancelled (for example by restart recovery).

        Args:
            job_id: Job to finish.
            result_json: Serialized result payload.
            only_active: Retained for call-site compatibility; the write is
                always conditional on an active job.

        Returns:
            True when the job was marked done by this call.
        """
        del only_active  # always enforced
        conn = self._get_conn()
        try:
            finished = self._finish_job(conn, job_id, result_json)
            conn.commit()
            return finished
        finally:
            conn.close()

    def _finish_job(self, conn, job_id: str, result_json: bytes | None) -> bool:
        """Mark an active job done on ``conn`` without committing; the caller owns the transaction."""
        now = datetime.now().isoformat()
        guard, lease_params = self._job_write_guard(job_id)
        result_json = self._version_result(conn, job_id, result_json)
        cur = conn.execute(
            "UPDATE jobs SET status='done', finished_at=?, heartbeat_at=?, error_code=NULL, "
            "error_detail=NULL, result_json=?, progress_stage='Complete', progress_done=progress_total, "
            "progress_percent=100, progress_message='All stages completed' "
            f"WHERE id=? AND status IN ('queued','running'){guard}",
            (now, now, result_json, job_id, *lease_params),
        )
        return cur.rowcount > 0

    def fail_job_if_active(
        self,
        job_id: str,
        error_code: str,
        error_detail: str | None = None,
        *,
        from_status: JobStatus | None = None,
        stale_before: datetime | None = None,
        owner_token: str | None = None,
    ) -> bool:
        """Compare-and-set a queued/running job to FAILED.

        The optional guards are re-checked inside the UPDATE so recovery never
        fails a job that changed between the caller's read and this write.

        Args:
            job_id: Job to fail.
            error_code: Machine-readable failure code.
            error_detail: Human-readable failure detail.
            from_status: Only fail the job while it is in exactly this state.
            stale_before: Only fail the job if its heartbeat is older than this
                (naive local time, matching how heartbeats are written).
            owner_token: Only fail the job if it is still held by this owner.

        Returns:
            True when the job was marked failed by this call.
        """
        clauses = ["id=?"]
        params: list[Any] = [datetime.now().isoformat(), error_code, error_detail, job_id]
        if from_status is not None:
            clauses.append("status=?")
            params.append(from_status.value)
        else:
            clauses.append("status IN ('queued','running')")
        if stale_before is not None:
            clauses.append("(heartbeat_at IS NULL OR heartbeat_at < ?)")
            params.append(stale_before.isoformat())
        if owner_token is not None:
            clauses.append("owner_token=?")
            params.append(owner_token)
        guard, lease_params = self._job_write_guard(job_id)
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET status='failed', finished_at=?, error_code=?, error_detail=? "  # noqa: S608 - fixed clauses
                f"WHERE {' AND '.join(clauses)}{guard}",
                (*params, *lease_params),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def update_job_progress(
        self,
        job_id: str,
        stage: str,
        done: int,
        total: int,
        progress_percent: int = 0,
        progress_message: str | None = None,
    ) -> None:
        guard, lease_params = self._job_write_guard(job_id)
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, progress_done=?, progress_total=?, "
                "progress_percent=?, progress_message=?, heartbeat_at=? WHERE id=?" + guard,
                (
                    stage,
                    done,
                    total,
                    max(0, min(int(progress_percent), 100)),
                    progress_message,
                    datetime.now().isoformat(),
                    job_id,
                    *lease_params,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def update_job_stage(
        self,
        job_id: str,
        stage: str,
        progress_percent: int = 0,
        progress_message: str | None = None,
    ) -> None:
        """Update active-stage detail without rewriting the completed-stage counter."""
        guard, lease_params = self._job_write_guard(job_id)
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, progress_percent=?, progress_message=?, "
                "heartbeat_at=? WHERE id=? AND status IN ('queued','running')" + guard,
                (
                    stage,
                    max(0, min(int(progress_percent), 100)),
                    progress_message,
                    datetime.now().isoformat(),
                    job_id,
                    *lease_params,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _relay_progress(
        self, conn, job_id: str, stage: str, progress_percent: int, progress_message: str | None
    ) -> bool:
        """Start a queued job and record its progress in the caller's transaction.

        Returns:
            True while the job is active; False once it is missing or terminal, in which
            case nothing is written.
        """
        now = datetime.now().isoformat()
        guard, lease_params = self._job_write_guard(job_id)
        conn.execute(
            "UPDATE jobs SET status='running', started_at=?, heartbeat_at=?, stage_outcomes='{}' "
            "WHERE id=? AND status='queued'",
            (now, now, job_id),
        )
        cur = conn.execute(
            "UPDATE jobs SET progress_stage=?, progress_percent=?, progress_message=?, heartbeat_at=? "
            "WHERE id=? AND status IN ('queued','running')" + guard,
            (stage, max(0, min(int(progress_percent), 100)), progress_message, now, job_id, *lease_params),
        )
        return cur.rowcount > 0

    def complete_job_stage(
        self,
        job_id: str,
        stage: str,
        progress_message: str | None = None,
        *,
        outcomes: dict[str, str] | None = None,
    ) -> None:
        """Atomically finish one stage so parallel workers cannot lose increments.

        Args:
            job_id: Job whose stage finished.
            stage: Display name of the stage.
            progress_message: Text shown with the completed stage.
            outcomes: How the stage ended, by stage key: ``"done"``, ``"skipped"`` or a skip
                reason code. When given, it is written in the same statement as the
                completion, so no reader sees this stage counted as complete without how
                it ended. Callers that omit it (the pipeline stages, and YARA's relayed
                container completion) leave the outcome to a later write.
        """
        guard, lease_params = self._job_write_guard(job_id)
        merge = f", {_MERGE_OUTCOMES_SQL}" if outcomes else ""
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, "  # noqa: S608 - fixed clauses
                "progress_done=MIN(progress_done + 1, progress_total), progress_percent=100, "
                f"progress_message=?, heartbeat_at=?{merge} WHERE id=?" + guard,
                (
                    stage,
                    progress_message,
                    datetime.now().isoformat(),
                    *((_outcomes_json(outcomes),) if outcomes else ()),
                    job_id,
                    *lease_params,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def touch_job_heartbeat(self, job_id: str) -> bool:
        """Refresh a job's liveness stamp.

        Returns:
            True while the job is still active; False once it is missing or
            terminal, which tells a heartbeat loop it can stop.
        """
        guard, lease_params = self._job_write_guard(job_id)
        conn = self._get_conn()
        try:
            cur = conn.execute(
                "UPDATE jobs SET heartbeat_at=? WHERE id=? AND status IN ('queued','running')" + guard,
                (datetime.now().isoformat(), job_id, *lease_params),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def find_stale_running_jobs(self, stale_after_seconds: int = 120) -> list[Job]:
        cutoff = (datetime.now() - timedelta(seconds=stale_after_seconds)).isoformat()
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE status='running' AND (heartbeat_at IS NULL OR heartbeat_at < ?)",
                (cutoff,),
            ).fetchall()
            return [Job.from_dict(dict(r)) for r in rows]
        finally:
            conn.close()

    def count_active_jobs(self) -> int:
        with closing(self._get_conn()) as conn:
            return count_active_public_jobs(conn)
