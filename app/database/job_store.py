"""Job Store operations behind the CaseRepository facade."""

from __future__ import annotations

import json
import logging
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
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


def _legacy_result_fields(raw: bytes | str | None) -> list[Any] | None:
    """The stage fields of a result that is not plain JSON, such as an older gzip result.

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
    return [
        payload.get("stages_run"),
        payload.get("warnings"),
        egress.get("policy") if isinstance(egress, dict) else None,
        payload.get("analysis_id"),
        payload.get("kind"),
        "array" if isinstance(payload.get("analysis_stages_run"), list) else None,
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
        result goes through the bounded job-result decoder. A receipt without a
        stage list that names its analysis (an agent job's) is read from that
        analysis's evidence snapshot, which records the same pipeline stages,
        warnings and egress receipt as the saved analysis. A job whose record
        cannot be read, or proves nothing, is left out.

        Returns:
            ``{job_id: {"stages": [...], "warnings": [...], "egress_policy": str | None}}``.
        """
        records: dict[str, dict[str, Any]] = {}
        linked: dict[str, tuple[str, str]] = {}  # job id -> (analysis id, case id)
        ids = list(dict.fromkeys(job_ids))
        conn = self._get_conn()
        try:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                placeholders = ", ".join("?" for _ in chunk)
                rows = conn.execute(
                    "SELECT id, case_id, kind, CASE WHEN json_valid(result) THEN json_array("
                    "json_extract(result, '$.stages_run'), json_extract(result, '$.warnings'), "
                    "json_extract(result, '$.capture_metrics.egress.policy'), json_extract(result, '$.analysis_id'), "
                    "json_extract(result, '$.kind'), json_type(result, '$.analysis_stages_run')) END AS fields, "
                    "CASE WHEN json_valid(result) THEN NULL ELSE result_json END AS raw FROM "
                    "(SELECT id, case_id, kind, result_json, CAST(result_json AS TEXT) AS result FROM jobs "
                    f"WHERE status='done' AND result_json IS NOT NULL AND id IN ({placeholders}))",  # noqa: S608 - placeholders only
                    chunk,
                ).fetchall()
                for row in rows:
                    fields = (
                        json.loads(row["fields"]) if row["fields"] is not None else _legacy_result_fields(row["raw"])
                    )
                    if fields is None:
                        continue
                    stages, warnings, policy, analysis_id, kind, analysis_stages_type = fields
                    if (kind or row["kind"]) == JobKind.LLM_REPORT.value and analysis_stages_type != "array":
                        # A report-only retry from before it tracked its own LLM outcome copied the
                        # analysis's stage list, so its LLM stage says nothing about this job.
                        continue
                    if isinstance(stages, list):
                        records[row["id"]] = _stage_record(stages, warnings, policy)
                    elif isinstance(analysis_id, str) and analysis_id:
                        linked[row["id"]] = (analysis_id, row["case_id"])
            snapshots = self._analysis_stage_fields(conn, sorted({analysis_id for analysis_id, _ in linked.values()}))
        finally:
            conn.close()
        for job_id, key in linked.items():
            if key in snapshots:
                records[job_id] = _stage_record(*snapshots[key])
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
                    "UPDATE jobs SET status=?, started_at=?, heartbeat_at=? "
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
                "UPDATE jobs SET status='running', started_at=?, heartbeat_at=?, "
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
                "progress_stage=NULL, progress_done=0, progress_percent=0, progress_message='Starting analysis' "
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
            "UPDATE jobs SET status='running', started_at=?, heartbeat_at=? WHERE id=? AND status='queued'",
            (now, now, job_id),
        )
        cur = conn.execute(
            "UPDATE jobs SET progress_stage=?, progress_percent=?, progress_message=?, heartbeat_at=? "
            "WHERE id=? AND status IN ('queued','running')" + guard,
            (stage, max(0, min(int(progress_percent), 100)), progress_message, now, job_id, *lease_params),
        )
        return cur.rowcount > 0

    def complete_job_stage(self, job_id: str, stage: str, progress_message: str | None = None) -> None:
        """Atomically finish one stage so parallel workers cannot lose increments."""
        guard, lease_params = self._job_write_guard(job_id)
        conn = self._get_conn()
        try:
            conn.execute(
                "UPDATE jobs SET progress_stage=?, "
                "progress_done=MIN(progress_done + 1, progress_total), progress_percent=100, "
                "progress_message=?, heartbeat_at=? WHERE id=?" + guard,
                (stage, progress_message, datetime.now().isoformat(), job_id, *lease_params),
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
