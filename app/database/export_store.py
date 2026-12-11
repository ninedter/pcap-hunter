"""Transient, one-use downloads kept outside the public job-result interface."""

from __future__ import annotations

import hashlib
import secrets
import time
from contextlib import closing
from dataclasses import dataclass

from app.database.job_store import JobCapacityError
from app.database.models import Analysis, Job
from app.database.repository import CaseRepository

MAX_OUTSTANDING = 4
MAX_PER_PRINCIPAL = 2
RESULT_TTL = 60


@dataclass(frozen=True)
class ExportTicket:
    job_id: str
    secret: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.secret.encode()).hexdigest()


def expire_exports(repo: CaseRepository) -> None:
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "DELETE FROM jobs WHERE id IN (SELECT job_id FROM supporting_exports WHERE expires<=?)", (time.time(),)
        )


def admit(
    repo: CaseRepository, job: Job, analysis: Analysis, principal: str, depth: int, expires: float
) -> ExportTicket:
    secret = secrets.token_urlsafe(32)
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "DELETE FROM jobs WHERE id IN (SELECT job_id FROM supporting_exports WHERE expires<=?)", (time.time(),)
        )
        total, owned = conn.execute(
            "SELECT COUNT(*), COUNT(CASE WHEN principal=? THEN 1 END) FROM supporting_exports", (principal,)
        ).fetchone()
        if total >= min(MAX_OUTSTANDING, depth) or owned >= MAX_PER_PRINCIPAL:
            raise JobCapacityError("supporting capture queue full")
        repo._insert_job(conn, job)
        ticket = ExportTicket(job.id, secret)
        conn.execute(
            "INSERT INTO supporting_exports(job_id,ticket_hash,principal,analysis_id,stored_hash,expires) "
            "VALUES (?,?,?,?,?,?)",
            (job.id, ticket.digest, principal, analysis.id, analysis.pcap_hash or "", expires),
        )
        return ticket


def publish_export(repo: CaseRepository, job_id: str, payload: bytes, maximum: int) -> bool:
    if len(payload) > maximum:
        raise ValueError("Oversized supporting export")
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        now = time.time()
        if not conn.execute("SELECT 1 FROM supporting_exports WHERE job_id=? AND expires>?", (job_id, now)).fetchone():
            return False
        if not repo._finish_job(conn, job_id, None):
            return False
        conn.execute(
            "UPDATE supporting_exports SET payload=?,expires=MIN(expires,?) WHERE job_id=?",
            (payload, now + RESULT_TTL, job_id),
        )
        return True


def redeem(
    repo: CaseRepository, ticket: ExportTicket, analysis: Analysis, principal: str, maximum: int
) -> bytes | None:
    """Authorize and consume once under the same lock, including current case and capture identity."""
    with closing(repo._get_conn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT e.payload FROM supporting_exports e JOIN jobs j ON j.id=e.job_id "
            "JOIN analyses a ON a.id=e.analysis_id JOIN cases c ON c.id=a.case_id "
            "WHERE e.job_id=? AND e.ticket_hash=? AND e.principal=? AND e.expires>? "
            "AND j.kind='supporting_export' AND j.status='done' AND a.id=? AND c.id=? AND c.id=j.case_id "
            "AND a.pcap_path=j.pcap_path AND COALESCE(a.pcap_hash,'')=e.stored_hash "
            "AND length(e.payload) BETWEEN 1 AND ?",
            (ticket.job_id, ticket.digest, principal, time.time(), analysis.id, analysis.case_id, maximum),
        ).fetchone()
        if row is None:
            return None
        conn.execute("DELETE FROM jobs WHERE id=?", (ticket.job_id,))
        return row[0]


def abandon(repo: CaseRepository, ticket: ExportTicket) -> None:
    """Fence the worker lease and drop any undelivered bytes, even on disconnect."""
    with closing(repo._get_conn()) as conn, conn:
        conn.execute(
            "DELETE FROM jobs WHERE id=? AND id IN (SELECT job_id FROM supporting_exports WHERE ticket_hash=?)",
            (ticket.job_id, ticket.digest),
        )
