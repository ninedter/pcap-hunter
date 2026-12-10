"""Analysis Store operations behind the CaseRepository facade."""

from __future__ import annotations

import gzip
import json
import logging
import sqlite3
import threading
import uuid
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any, cast

from app.contracts.blobs import (
    MAX_STORED_JSON_BYTES,
    UnsupportedBlobVersion,
    decode_blob,
    encode_blob,
    normalize_json,
    redact_stored_osint,
)
from app.contracts.bootstrap import BOOTSTRAP_CHART_KEY, packet_sample_charts
from app.contracts.findings import Finding
from app.contracts.ja3 import ja3_artifact_contexts, ja3_artifact_servers, with_ja3_artifacts
from app.database.evidence_store import EvidenceStore
from app.database.ioc_severity import apply_finding_severities, ioc_lookup_alias
from app.database.job_store import JobClosedError
from app.database.models import (
    IOC,
    Analysis,
    Case,
    IOCType,
    JobKind,
    Severity,
)
from app.utils.ioc_export import file_hash_contexts

logger = logging.getLogger(__name__)

JSON_COMPRESSION_LEVEL = 6
_FLOW_COUNT_CACHE_MAX = 4096
_flow_count_cache: OrderedDict[tuple[str, str, str, int], int] = OrderedDict()
_flow_count_lock = threading.Lock()


class AnalysisStore:
    """Analysis Store methods mixed into CaseRepository."""

    def _flow_count(self, conn: sqlite3.Connection, row: sqlite3.Row) -> int:
        """Number of flows in an analysis, decompressing its features blob at most once."""
        features_len = row["features_len"]
        if not features_len:
            return 0
        key = (str(self._db_path), row["id"], str(row["analyzed_at"]), int(features_len))
        with _flow_count_lock:
            cached = _flow_count_cache.get(key)
            if cached is not None:
                _flow_count_cache.move_to_end(key)
                return cached
        blob = conn.execute("SELECT features_json FROM analyses WHERE id = ?", (row["id"],)).fetchone()
        features = self._decompress_json(blob["features_json"]) if blob else None
        flows = features.get("flows") if isinstance(features, dict) else None
        try:
            count = len(flows or [])
        except TypeError:
            count = 0
        with _flow_count_lock:
            _flow_count_cache[key] = count
            while len(_flow_count_cache) > _FLOW_COUNT_CACHE_MAX:
                _flow_count_cache.popitem(last=False)
        return count

    def save_analysis(self, analysis: Analysis, *, complete_job: tuple[str, bytes] | None = None) -> str:
        """
        Save analysis to database.

        Args:
            analysis: Analysis object.
            complete_job: Optional ``(job_id, result_json)`` to mark that agent job done in
                the same transaction, so the evidence is saved exactly when its job completes.
                If the job's analysis is already saved, for example by another broker, that
                analysis is its receipt: the job is completed and nothing is rewritten.

        Returns:
            Analysis ID.

        Raises:
            JobClosedError: ``complete_job`` named a job that is no longer active; nothing
                was saved.
            ValueError: ``complete_job`` is not the agent job this analysis and receipt
                belong to; nothing was saved.
        """
        if not analysis.id:
            analysis.id = str(uuid.uuid4())[:12]

        evidence = EvidenceStore(self)
        conn = self._get_conn()
        try:
            # Compress JSON fields
            features = analysis.features or {}
            charts = packet_sample_charts(features.get("flows") or [])
            features_json = encode_blob("features", features | {BOOTSTRAP_CHART_KEY: charts}, gzip_bytes=True)
            osint_json = encode_blob("osint", redact_stored_osint(analysis.osint), gzip_bytes=True)
            yara_json = (
                encode_blob("yara", analysis.yara_results, gzip_bytes=True)
                if analysis.yara_results is not None
                else None
            )
            dns_json = (
                encode_blob("dns", analysis.dns_analysis, gzip_bytes=True)
                if analysis.dns_analysis is not None
                else None
            )
            tls_json = (
                encode_blob("tls", analysis.tls_analysis, gzip_bytes=True)
                if analysis.tls_analysis is not None
                else None
            )
            attack_mapping_json = (
                encode_blob("attack_mapping", analysis.attack_mapping, gzip_bytes=True)
                if analysis.attack_mapping is not None
                else None
            )
            capture_metrics_json = (
                encode_blob("capture_metrics", analysis.capture_metrics, gzip_bytes=True)
                if analysis.capture_metrics is not None
                else None
            )
            correlations_json = (
                encode_blob("correlations", analysis.correlations, gzip_bytes=True)
                if analysis.correlations is not None
                else None
            )
            attack_timeline_json = (
                encode_blob("attack_timeline", analysis.attack_timeline, gzip_bytes=True)
                if analysis.attack_timeline is not None
                else None
            )
            session_artifacts_json = (
                encode_blob("session_artifacts", analysis.session_artifacts, gzip_bytes=True)
                if analysis.session_artifacts is not None
                else None
            )
            findings_json = (
                encode_blob(
                    "findings",
                    [
                        finding.to_dict() | {"suppressed": False, "suppression_reason": None}
                        for finding in analysis.findings
                    ],
                    gzip_bytes=True,
                )
                if analysis.findings
                else None
            )
            detector_versions_json = (
                encode_blob("detector_versions", analysis.detector_versions, gzip_bytes=True)
                if analysis.detector_versions
                else None
            )

            params = (
                analysis.id,
                analysis.case_id,
                analysis.pcap_path,
                analysis.pcap_hash,
                analysis.packet_count,
                analysis.analyzed_at.isoformat(),
                features_json,
                osint_json,
                analysis.report,
                yara_json,
                dns_json,
                tls_json,
                attack_mapping_json,
                capture_metrics_json,
                correlations_json,
                attack_timeline_json,
                session_artifacts_json,
                findings_json,
                detector_versions_json,
                analysis.detection_profile_hash,
                # Bound to the DO UPDATE branch only: a first insert leaves
                # report_updated_at NULL ("no rewrite since analysis").
                datetime.now(UTC).isoformat(),
            )
            prepared_evidence = self._prepare_evidence_for_save(conn, evidence, analysis)
            if complete_job is not None:
                if not conn.in_transaction:
                    conn.execute("BEGIN IMMEDIATE")
                try:
                    saved = self._completion_saved(conn, analysis, *complete_job)
                    if saved and not self._finish_job(conn, *complete_job):
                        raise JobClosedError(complete_job[0])
                except (JobClosedError, ValueError):
                    conn.rollback()
                    raise
                if saved:
                    # The saved analysis and its snapshot stand. Rebuilding them would add a second snapshot.
                    conn.commit()
                    logger.info("Analysis %s was already saved; completed its job", analysis.id)
                    return analysis.id
            conn.execute(
                """
                INSERT INTO analyses
                (id, case_id, pcap_path, pcap_hash, packet_count, analyzed_at,
                 features_json, osint_json, report_md, yara_json, dns_json, tls_json,
                 attack_mapping_json, capture_metrics_json, correlations_json,
                 attack_timeline_json, session_artifacts_json, findings_json, detector_versions_json,
                 detection_profile_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    -- Evaluated against the pre-update row: the stamp moves only
                    -- when the narrative text actually changed.
                    report_updated_at = CASE
                        WHEN COALESCE(analyses.report_md, '') = COALESCE(excluded.report_md, '')
                        THEN analyses.report_updated_at
                        ELSE ?
                    END,
                    case_id = excluded.case_id,
                    pcap_path = excluded.pcap_path,
                    pcap_hash = excluded.pcap_hash,
                    packet_count = excluded.packet_count,
                    analyzed_at = excluded.analyzed_at,
                    features_json = excluded.features_json,
                    osint_json = excluded.osint_json,
                    report_md = excluded.report_md,
                    yara_json = excluded.yara_json,
                    dns_json = excluded.dns_json,
                    tls_json = excluded.tls_json,
                    attack_mapping_json = excluded.attack_mapping_json,
                    capture_metrics_json = excluded.capture_metrics_json,
                    correlations_json = excluded.correlations_json,
                    attack_timeline_json = excluded.attack_timeline_json,
                    session_artifacts_json = excluded.session_artifacts_json,
                    findings_json = excluded.findings_json,
                    detector_versions_json = excluded.detector_versions_json,
                    detection_profile_hash = excluded.detection_profile_hash
                """,
                params,
            )

            # Save IOCs as a replacement set for this analysis ID.
            conn.execute("DELETE FROM iocs WHERE analysis_id = ?", (analysis.id,))
            conn.executemany(
                """
                INSERT OR IGNORE INTO iocs (analysis_id, ioc_type, value, context, severity, lookup_alias)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        analysis.id,
                        ioc.ioc_type.value,
                        ioc.value,
                        ioc.context,
                        ioc.severity.value,
                        ioc_lookup_alias(ioc.ioc_type, ioc.value),
                    )
                    for ioc in analysis.iocs
                ],
            )

            evidence.persist(prepared_evidence, connection=conn)
            if complete_job is not None and not self._finish_job(conn, *complete_job):
                conn.rollback()
                raise JobClosedError(complete_job[0])
            conn.commit()
            logger.info("Saved analysis: %s", analysis.id)
            return analysis.id
        finally:
            conn.close()

    @staticmethod
    def _completion_saved(conn: sqlite3.Connection, analysis: Analysis, job_id: str, result_json: bytes) -> bool:
        """Check that a completion names this analysis's agent job, and whether it is already saved.

        Raises:
            JobClosedError: The job no longer exists.
            ValueError: The job, the analysis or the receipt do not belong together.
        """
        job = conn.execute("SELECT case_id,kind FROM jobs WHERE id=?", (job_id,)).fetchone()
        if job is None:
            raise JobClosedError(job_id)
        expected = job_id + "_analysis"
        receipt = decode_blob("job_result", result_json)
        saved = conn.execute("SELECT case_id FROM analyses WHERE id=?", (expected,)).fetchone()
        if (
            job["kind"] != JobKind.AGENT_ANALYSIS.value
            or analysis.id != expected
            or analysis.case_id != job["case_id"]
            or not isinstance(receipt, dict)
            or receipt.get("analysis_id") != expected
            or receipt.get("case_id") != job["case_id"]
            or (saved is not None and saved["case_id"] != job["case_id"])
        ):
            raise ValueError(f"Completion for job {job_id} does not match analysis {analysis.id}")
        return saved is not None

    def save_analysis_report(self, analysis: Analysis, narrative: str, report_artifacts: dict) -> None:
        """Update report fields on the saved analysis, preserving its evidence snapshots and IOC rows."""
        metrics = (
            encode_blob("capture_metrics", analysis.capture_metrics, gzip_bytes=True)
            if analysis.capture_metrics is not None
            else None
        )
        conn = self._get_conn()
        try:
            self.assert_job_lease_for_analysis(conn)
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT report_md,session_artifacts_json FROM analyses WHERE id=?", (analysis.id,)
            ).fetchone()
            if row is None:
                raise LookupError("Analysis not found")
            report = narrative or row["report_md"] or ""
            artifacts = cast(dict, decode_blob("session_artifacts", row["session_artifacts_json"]) or {})
            artifacts.update(report_artifacts)
            conn.execute(
                "UPDATE analyses SET report_updated_at=CASE WHEN COALESCE(report_md,'') != ? THEN ? "
                "ELSE report_updated_at END, report_md=?, session_artifacts_json=?, "
                "capture_metrics_json=COALESCE(?,capture_metrics_json) WHERE id=?",
                (
                    report,
                    datetime.now(UTC).isoformat(),
                    report,
                    encode_blob("session_artifacts", artifacts, gzip_bytes=True),
                    metrics,
                    analysis.id,
                ),
            )
            conn.commit()
            analysis.report = report
            analysis.session_artifacts = artifacts
        finally:
            conn.close()

    def save_ja3_backfill(
        self,
        analysis_id: str,
        *,
        records: list[dict],
        summary: dict,
        coverage: str,
        warning: str | None = None,
    ) -> bool:
        """Add JA3 evidence derived from a retained log to a saved analysis, and change nothing else.

        In one write transaction this re-reads the analysis's session artifacts, adds the
        JA3 records, summary and coverage (and ``warning`` to its pipeline warnings), writes
        only that column, and publishes the evidence snapshot of the row as it now stands,
        as a save does. Every other column keeps what is stored, so a writer that committed
        after the caller loaded the analysis (a re-finalization, an explicit save) is not
        overwritten with the caller's stale copy.

        Returns:
            Whether the evidence was saved: False when the analysis no longer exists or
            already records JA3 coverage (a newer writer recorded its own).
        """
        evidence = EvidenceStore(self)
        conn = self._get_conn()
        try:
            self.assert_job_lease_for_analysis(conn)
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM analyses WHERE id=?", (analysis_id,)).fetchone()
            artifacts = cast(dict, decode_blob("session_artifacts", row["session_artifacts_json"]) or {}) if row else {}
            if row is None or "ja3_coverage" in artifacts:
                conn.rollback()
                return False
            if warning is not None:
                warnings = artifacts.get("pipeline_warnings") or []
                artifacts["pipeline_warnings"] = list(dict.fromkeys([*warnings, warning]))
            artifacts.update(ja3_records=records, ja3_analysis=summary, ja3_coverage=coverage)
            blob = encode_blob("session_artifacts", artifacts, gzip_bytes=True)
            conn.execute("UPDATE analyses SET session_artifacts_json=? WHERE id=?", (blob, analysis_id))
            saved = self._row_to_analysis(dict(row) | {"session_artifacts_json": blob}, conn)
            evidence.persist(evidence.prepare(saved, provenance=artifacts.get("evidence_provenance")), connection=conn)
            conn.commit()
            return True
        finally:
            conn.close()

    def _prepare_evidence_for_save(self, conn, evidence, analysis):
        """Build the immutable snapshot without a write lock and fence its dispositions at publication."""
        findings = analysis.findings
        rules = self._finding_rules(conn, analysis.id, findings)
        while True:
            if findings:
                apply_finding_severities(analysis.iocs, findings, rules)
            prepared = evidence.prepare(
                analysis, provenance=(analysis.session_artifacts or {}).get("evidence_provenance")
            )
            self.assert_job_lease_for_analysis(conn)
            if not findings:
                return prepared
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            at = datetime.now(UTC)
            current = self._finding_rules(conn, analysis.id, findings, at=at)
            if current == rules:
                analysis.findings = self._apply_finding_suppressions(findings, rules)
                self._schedule_ioc_expiries(conn, at)
                return prepared
            # A matching rule changed during serialization. Rebuild with the current grades.
            conn.rollback()
            rules = current

    def get_analysis(self, analysis_id: str, *, at: datetime | None = None) -> Analysis | None:
        """
        Get analysis by ID.

        Args:
            analysis_id: Analysis ID.

        Returns:
            Analysis object or None.
        """
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
            if not row:
                return None

            return self._row_to_analysis(dict(row), conn, at=at)
        finally:
            conn.close()

    def analysis_exists(self, analysis_id: str) -> bool:
        """Cheap existence check that does not load or decompress the analysis."""
        conn = self._get_conn()
        try:
            return conn.execute("SELECT 1 FROM analyses WHERE id = ?", (analysis_id,)).fetchone() is not None
        finally:
            conn.close()

    def extract_iocs(self, analysis: Analysis) -> list[IOC]:
        """
        Extract IOCs from analysis results.

        Args:
            analysis: Analysis object.

        Returns:
            List of extracted IOCs.
        """
        iocs = []
        artifacts = analysis.features.get("artifacts", {})

        iocs.extend(
            IOC(ioc_type=IOCType.IP, value=ip, context="Extracted from PCAP") for ip in artifacts.get("ips", [])
        )
        iocs.extend(
            IOC(ioc_type=IOCType.DOMAIN, value=domain, context="Extracted from PCAP")
            for domain in artifacts.get("domains", [])
        )
        iocs.extend(
            IOC(ioc_type=IOCType.HASH, value=value, context=context)
            for value, context in file_hash_contexts(analysis.features).items()
        )
        iocs.extend(
            IOC(ioc_type=IOCType.JA3, value=value, context=context)
            for value, context in ja3_artifact_contexts(artifacts).items()
        )

        return iocs

    def search_iocs(self, value: str, ioc_type: IOCType | None = None) -> list[tuple[IOC, Case]]:
        """
        Search IOCs across all cases.

        Args:
            value: Value to search.
            ioc_type: Optional IOC type filter.

        Returns:
            List of (IOC, Case) tuples.
        """
        conn = self._get_conn()
        try:
            escaped_value = self._escape_like(value)
            query = """
                SELECT i.*, a.case_id, c.title as case_title
                FROM iocs i
                JOIN analyses a ON i.analysis_id = a.id
                JOIN cases c ON a.case_id = c.id
                WHERE i.value LIKE ? ESCAPE '\\'
            """
            params: list[Any] = [f"%{escaped_value}%"]

            if ioc_type:
                query += " AND i.ioc_type = ?"
                params.append(ioc_type.value)

            query += " LIMIT 100"

            rows = conn.execute(query, params).fetchall()
            results = []
            for row in rows:
                ioc = IOC(
                    id=row["id"],
                    ioc_type=IOCType.from_str(row["ioc_type"]),
                    value=row["value"],
                    context=row["context"] or "",
                    severity=Severity.from_str(row["severity"] or "medium"),
                )
                case = Case(id=row["case_id"], title=row["case_title"])
                results.append((ioc, case))

            return results
        finally:
            conn.close()

    def _get_case_analyses(self, conn: sqlite3.Connection, case_id: str) -> list[Analysis]:
        """Get analyses for a case."""
        rows = conn.execute("SELECT * FROM analyses WHERE case_id = ?", (case_id,)).fetchall()
        if not rows:
            return []

        analysis_ids = [row["id"] for row in rows]
        placeholders = ",".join("?" for _ in analysis_ids)
        ioc_rows = conn.execute(
            f"SELECT * FROM iocs WHERE analysis_id IN ({placeholders}) ORDER BY id",
            analysis_ids,
        ).fetchall()
        iocs_by_analysis: dict[str, list[IOC]] = {analysis_id: [] for analysis_id in analysis_ids}
        for row in ioc_rows:
            iocs_by_analysis[row["analysis_id"]].append(self._row_to_ioc(row))
        return [self._row_to_analysis(dict(row), conn, iocs=iocs_by_analysis[row["id"]]) for row in rows]

    def _row_to_analysis(
        self,
        row: dict,
        conn: sqlite3.Connection,
        *,
        iocs: list[IOC] | None = None,
        at: datetime | None = None,
    ) -> Analysis:
        """Convert database row to Analysis object."""
        analyzed_at = row.get("analyzed_at")
        if isinstance(analyzed_at, str):
            analyzed_at = datetime.fromisoformat(analyzed_at)
        report_updated_at = row.get("report_updated_at")
        if isinstance(report_updated_at, str):
            try:
                report_updated_at = datetime.fromisoformat(report_updated_at)
            except ValueError:
                report_updated_at = None

        # Decompress JSON fields
        features = decode_blob("features", row.get("features_json")) or {}
        artifacts = features.get("artifacts") or {}
        if any(isinstance(item, dict) for item in artifacts.get("ja3") or []):
            features["artifacts"] = with_ja3_artifacts(artifacts, ja3_artifact_servers(artifacts))
        bootstrap_charts = features.pop(BOOTSTRAP_CHART_KEY, None)
        osint = redact_stored_osint(decode_blob("osint", row.get("osint_json")) or {})
        yara_results = decode_blob("yara", row.get("yara_json"))
        dns_analysis = decode_blob("dns", row.get("dns_json"))
        tls_analysis = decode_blob("tls", row.get("tls_json"))
        attack_mapping = decode_blob("attack_mapping", row.get("attack_mapping_json"))
        capture_metrics = decode_blob("capture_metrics", row.get("capture_metrics_json"))
        correlations = decode_blob("correlations", row.get("correlations_json"))
        # As stored. Display paths show each event with its finding's severity through
        # ``displayed_attack_timeline``; nothing that saves an analysis sees those values.
        attack_timeline = decode_blob("attack_timeline", row.get("attack_timeline_json"))
        session_artifacts = decode_blob("session_artifacts", row.get("session_artifacts_json"))
        findings = [Finding.from_dict(item) for item in (decode_blob("findings", row.get("findings_json")) or [])]
        findings = self._apply_finding_suppressions(findings, self._finding_rules(conn, row["id"], findings, at=at))
        detector_versions = decode_blob("detector_versions", row.get("detector_versions_json")) or {}

        if iocs is None:
            ioc_rows = conn.execute("SELECT * FROM iocs WHERE analysis_id = ? ORDER BY id", (row["id"],)).fetchall()
            iocs = [self._row_to_ioc(ioc_row) for ioc_row in ioc_rows]

        return Analysis(
            id=row["id"],
            case_id=row.get("case_id") or "",
            pcap_path=row.get("pcap_path") or "",
            pcap_hash=row.get("pcap_hash") or "",
            packet_count=row.get("packet_count") or 0,
            analyzed_at=analyzed_at or datetime.now(UTC),
            features=features,
            bootstrap_charts=bootstrap_charts,
            osint=osint,
            report=row.get("report_md") or "",
            yara_results=yara_results,
            dns_analysis=dns_analysis,
            tls_analysis=tls_analysis,
            attack_mapping=attack_mapping,
            capture_metrics=capture_metrics,
            correlations=correlations,
            attack_timeline=attack_timeline,
            session_artifacts=session_artifacts,
            findings=findings,
            detector_versions=detector_versions,
            detection_profile_hash=row.get("detection_profile_hash"),
            iocs=iocs,
            report_updated_at=report_updated_at if isinstance(report_updated_at, datetime) else None,
        )

    @staticmethod
    def _row_to_ioc(row: sqlite3.Row) -> IOC:
        """Convert a database row to an IOC object."""
        return IOC(
            id=row["id"],
            ioc_type=IOCType.from_str(row["ioc_type"]),
            value=row["value"],
            context=row["context"] or "",
            severity=Severity.from_str(row["severity"] or "medium"),
        )

    @staticmethod
    def _strict_json_value(value: Any) -> Any:
        """Convert supported scalars before strict JSON encoding."""
        return normalize_json(value)

    def _compress_json(self, data: dict | list | None) -> bytes | None:
        """Compress JSON data using strict JSON numbers."""
        if data is None:
            return None
        payload = json.dumps(self._strict_json_value(data), separators=(",", ":"), allow_nan=False).encode("utf-8")
        return gzip.compress(payload, compresslevel=JSON_COMPRESSION_LEVEL, mtime=0)

    def _decompress_json(self, data: bytes | None) -> dict | list | None:
        """Read a legacy blob or a current envelope for compatibility callers."""
        if data is None:
            return None
        try:
            if isinstance(data, bytes) and data.startswith(b"\x1f\x8b"):
                import io

                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    raw = stream.read(MAX_STORED_JSON_BYTES + 1)
            else:
                raw = data
            if len(raw) > MAX_STORED_JSON_BYTES:
                raise ValueError("JSON blob size limit exceeded")
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and "schema_version" in parsed:
                kind = parsed.get("kind")
                if kind is not None:
                    return decode_blob(kind, raw)
            return parsed
        except UnsupportedBlobVersion:
            raise
        except (OSError, EOFError, UnicodeDecodeError, json.JSONDecodeError):
            return None
