from __future__ import annotations

import json
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import BaseModel

from app.schemas.analysis import (
    AnalysisPhase,
    AnalysisReportResponse,
    AnalysisStatusKind,
    AnalysisSummary,
)
from app.schemas.common import ErrorDetail

AnalysisResultStatus = Literal["done", "partial"]
DEFAULT_MAX_RESULT_BYTES = 15 * 1024 * 1024
MAX_EXPIRY_CLEANUP_BATCH_SIZE = 100

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind = 'project'),
    input_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'running', 'done', 'partial', 'failed', 'expired')
    ),
    phase TEXT CHECK (
        phase IS NULL OR phase IN (
            'parsing', 'resolving', 'advisories', 'enriching', 'analyzing'
        )
    ),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    options_json TEXT NOT NULL,
    error_json TEXT
);
CREATE INDEX IF NOT EXISTS analyses_status_idx ON analyses(status);
CREATE INDEX IF NOT EXISTS analyses_expiry_idx ON analyses(expires_at);
CREATE INDEX IF NOT EXISTS analyses_fingerprint_idx
    ON analyses(input_fingerprint, expires_at);

CREATE TABLE IF NOT EXISTS analysis_results (
    analysis_id TEXT PRIMARY KEY REFERENCES analyses(id) ON DELETE CASCADE,
    summary_json TEXT NOT NULL,
    report_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class AnalysisRecord:
    """Persisted lifecycle fields returned by status and report lookups."""

    id: str
    status: AnalysisStatusKind
    phase: AnalysisPhase | None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime
    summary: AnalysisSummary | None
    error: ErrorDetail | None


def deterministic_json(value: BaseModel | dict[str, Any]) -> str:
    """Serialize a Pydantic model or JSON object in stable key order."""
    data = value.model_dump(mode="json") if isinstance(value, BaseModel) else value
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _utc_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _utc_text(value: datetime) -> str:
    normalized = value.replace(tzinfo=UTC) if value.tzinfo is None else value
    return normalized.astimezone(UTC).isoformat(timespec="microseconds")


class AnalysisQueueFull(Exception):
    """Raised when the configured in-process analysis queue has no capacity."""


class AnalysisResultTooLarge(ValueError):
    """Raised when the serialized report exceeds its byte budget."""

    def __init__(self, actual_bytes: int, maximum_bytes: int) -> None:
        super().__init__("The serialized report exceeds its byte limit.")
        self.actual_bytes = actual_bytes
        self.maximum_bytes = maximum_bytes


class AnalysisDatabase:
    """Small SQLite repository for analysis lifecycle and report snapshots."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
    ) -> None:
        if max_result_bytes < 1:
            raise ValueError("The maximum analysis result size must be positive.")
        self.path = Path(path)
        self.max_result_bytes = max_result_bytes

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=5.0,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA synchronous = NORMAL")
        return connection

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.rollback()
                raise
            else:
                connection.commit()
        finally:
            connection.close()

    @contextmanager
    def _read_transaction(self) -> Generator[sqlite3.Connection, None, None]:
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            try:
                yield connection
            except BaseException:
                connection.rollback()
                raise
            else:
                connection.commit()
        finally:
            connection.close()

    def initialize(self) -> None:
        """Create the database file and schema, enabling WAL for concurrent readers."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            version_row = connection.execute("PRAGMA user_version").fetchone()
            version = int(version_row[0]) if version_row is not None else 0
            if version > 1:
                raise RuntimeError(
                    "The analysis database schema is newer than this app."
                )
            connection.executescript(_SCHEMA)
            connection.execute("PRAGMA user_version = 1")
        finally:
            connection.close()

    def recover_interrupted_analyses(self, now: datetime | None = None) -> None:
        """Mark jobs interrupted by a process restart as failed."""
        timestamp = _utc_text(now or datetime.now(UTC))
        error = deterministic_json(
            ErrorDetail(
                code="server_restarted",
                message="The analysis was interrupted by a server restart.",
            ),
        )
        with self._transaction() as connection:
            self._expire_rows(connection, timestamp)
            connection.execute(
                """
                UPDATE analyses
                SET status = 'failed', phase = NULL, updated_at = ?, error_json = ?
                WHERE status IN ('queued', 'running')
                """,
                (timestamp, error),
            )

    def purge_expired_results(
        self,
        now: datetime | None = None,
        *,
        limit: int = MAX_EXPIRY_CLEANUP_BATCH_SIZE,
    ) -> int:
        """Expire a bounded batch of due analyses and remove terminal snapshots."""
        if not 1 <= limit <= MAX_EXPIRY_CLEANUP_BATCH_SIZE:
            raise ValueError(
                "The expiry cleanup batch must be between 1 and "
                f"{MAX_EXPIRY_CLEANUP_BATCH_SIZE}.",
            )
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT a.id
                FROM analyses AS a
                WHERE a.expires_at <= ?
                  AND (
                    a.status != 'expired'
                    OR EXISTS (
                        SELECT 1 FROM analysis_results AS r
                        WHERE r.analysis_id = a.id
                    )
                  )
                ORDER BY a.expires_at, a.id
                LIMIT ?
                """,
                (timestamp, limit),
            ).fetchall()
            if not rows:
                return 0
            analysis_ids = [str(row["id"]) for row in rows]
            for analysis_id in analysis_ids:
                connection.execute(
                    """
                    DELETE FROM analysis_results
                    WHERE analysis_id = ? AND EXISTS (
                        SELECT 1 FROM analyses
                        WHERE id = ? AND expires_at <= ?
                          AND status IN ('done', 'partial', 'expired')
                    )
                    """,
                    (analysis_id, analysis_id, timestamp),
                )
                connection.execute(
                    """
                    UPDATE analyses
                    SET status = 'expired', phase = NULL, updated_at = ?,
                        error_json = NULL
                    WHERE id = ? AND expires_at <= ? AND status != 'expired'
                    """,
                    (timestamp, analysis_id, timestamp),
                )
            return len(analysis_ids)

    @staticmethod
    def _expire_rows(connection: sqlite3.Connection, timestamp: str) -> None:
        connection.execute(
            """
            DELETE FROM analysis_results
            WHERE analysis_id IN (
                SELECT id FROM analyses
                WHERE expires_at <= ?
                  AND status IN ('done', 'partial', 'expired')
            )
            """,
            (timestamp,),
        )
        connection.execute(
            """
            UPDATE analyses
            SET status = 'expired', phase = NULL, updated_at = ?,
                error_json = NULL
            WHERE expires_at <= ? AND status != 'expired'
            """,
            (timestamp, timestamp),
        )

    def create_analysis(
        self,
        *,
        analysis_id: str,
        input_fingerprint: str,
        options: dict[str, Any],
        created_at: datetime,
        expires_at: datetime,
        max_active_analyses: int | None = None,
    ) -> tuple[AnalysisRecord, bool]:
        """Create a queued analysis or reuse an identical active snapshot."""
        created_text = _utc_text(created_at)
        expires_text = _utc_text(expires_at)
        queue_full = False
        created_record: AnalysisRecord | None = None
        with self._transaction() as connection:
            self._expire_rows(connection, created_text)
            existing = connection.execute(
                """
                SELECT id, status, phase, created_at, updated_at, expires_at,
                       error_json
                FROM analyses
                WHERE input_fingerprint = ? AND expires_at > ?
                    AND status IN ('queued', 'running', 'done', 'partial')
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (input_fingerprint, created_text),
            ).fetchone()
            if existing is not None:
                return self._record(existing, None), True

            if max_active_analyses is not None:
                active = connection.execute(
                    """
                    SELECT COUNT(*) FROM analyses
                    WHERE status IN ('queued', 'running')
                    """,
                ).fetchone()
                if active is not None and int(active[0]) >= max_active_analyses:
                    queue_full = True

            if not queue_full:
                connection.execute(
                    """
                    INSERT INTO analyses (
                        id, kind, input_fingerprint, status, phase, created_at,
                        updated_at, expires_at, options_json, error_json
                    ) VALUES (?, 'project', ?, 'queued', NULL, ?, ?, ?, ?, NULL)
                    """,
                    (
                        analysis_id,
                        input_fingerprint,
                        created_text,
                        created_text,
                        expires_text,
                        deterministic_json(options),
                    ),
                )
                row = connection.execute(
                    """
                    SELECT id, status, phase, created_at, updated_at, expires_at,
                           error_json
                    FROM analyses WHERE id = ?
                    """,
                    (analysis_id,),
                ).fetchone()
                if row is None:
                    raise RuntimeError(
                        "Newly created analysis could not be retrieved.",
                    )
                created_record = self._record(row, None)
        if queue_full:
            raise AnalysisQueueFull
        if created_record is None:
            raise RuntimeError("Analysis creation did not produce a record.")
        return created_record, False

    def try_start_analysis(
        self,
        analysis_id: str,
        *,
        phase: AnalysisPhase,
        max_running: int,
        now: datetime | None = None,
    ) -> bool:
        """Atomically claim a queued job if a global running slot is available."""
        if max_running < 1:
            raise ValueError("The maximum number of running analyses must be positive.")
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT status FROM analyses WHERE id = ?",
                (analysis_id,),
            ).fetchone()
            if row is None or row["status"] != "queued":
                raise RuntimeError("Analysis is no longer queued.")
            running = connection.execute(
                "SELECT COUNT(*) FROM analyses WHERE status = 'running'",
            ).fetchone()
            if running is not None and int(running[0]) >= max_running:
                return False
            result = connection.execute(
                """
                UPDATE analyses
                SET status = 'running', phase = ?, updated_at = ?
                WHERE id = ? AND status = 'queued'
                """,
                (phase, timestamp, analysis_id),
            )
            return result.rowcount == 1

    def set_phase(
        self,
        analysis_id: str,
        phase: AnalysisPhase,
        now: datetime | None = None,
    ) -> None:
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._transaction() as connection:
            result = connection.execute(
                """
                UPDATE analyses
                SET status = 'running', phase = ?, updated_at = ?
                WHERE id = ? AND status IN ('queued', 'running')
                """,
                (phase, timestamp, analysis_id),
            )
            if result.rowcount != 1:
                raise RuntimeError("Analysis is no longer available for processing.")

    def complete_analysis(
        self,
        *,
        analysis_id: str,
        status: AnalysisResultStatus,
        report: AnalysisReportResponse,
        metadata: dict[str, Any],
        now: datetime | None = None,
    ) -> None:
        """Atomically persist a complete snapshot and mark its final status."""
        if report.analysis_id != analysis_id:
            raise ValueError("The report analysis ID does not match its record.")
        timestamp = _utc_text(now or datetime.now(UTC))
        report_data = report.model_dump(mode="json")
        summary_data = report.summary.model_dump(mode="json")
        report_json = deterministic_json(report_data)
        result_size = len(report_json.encode("utf-8"))
        if result_size > self.max_result_bytes:
            raise AnalysisResultTooLarge(result_size, self.max_result_bytes)
        summary_json = deterministic_json(summary_data)
        metadata_json = deterministic_json(metadata)
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT status, expires_at FROM analyses WHERE id = ?
                """,
                (analysis_id,),
            ).fetchone()
            if (
                row is None
                or row["status"] not in ("queued", "running")
                or row["expires_at"] <= timestamp
            ):
                raise RuntimeError("Analysis is no longer available for completion.")
            connection.execute(
                """
                INSERT INTO analysis_results (
                    analysis_id, summary_json, report_json, metadata_json
                ) VALUES (?, ?, ?, ?)
                """,
                (analysis_id, summary_json, report_json, metadata_json),
            )
            result = connection.execute(
                """
                UPDATE analyses
                SET status = ?, phase = NULL, updated_at = ?, error_json = NULL
                WHERE id = ? AND status IN ('queued', 'running')
                """,
                (status, timestamp, analysis_id),
            )
            if result.rowcount != 1:
                raise RuntimeError("Analysis status changed before completion.")

    def fail_analysis(
        self,
        analysis_id: str,
        error: ErrorDetail,
        now: datetime | None = None,
    ) -> None:
        """Persist a sanitized failure state and discard any result snapshot."""
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._transaction() as connection:
            result = connection.execute(
                """
                UPDATE analyses
                SET status = 'failed', phase = NULL, updated_at = ?, error_json = ?
                WHERE id = ? AND status IN ('queued', 'running')
                """,
                (timestamp, deterministic_json(error), analysis_id),
            )
            if result.rowcount == 1:
                connection.execute(
                    "DELETE FROM analysis_results WHERE analysis_id = ?",
                    (analysis_id,),
                )

    def get_analysis(
        self,
        analysis_id: str,
        now: datetime | None = None,
    ) -> AnalysisRecord | None:
        record, _ = self._load(analysis_id, include_report=False, now=now)
        return record

    def get_report_state(
        self,
        analysis_id: str,
        now: datetime | None = None,
    ) -> tuple[AnalysisRecord | None, AnalysisReportResponse | None]:
        """Read lifecycle and report together to avoid cross-analysis lookups."""
        return self._load(analysis_id, include_report=True, now=now)

    def get_result_metadata(
        self,
        analysis_id: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Retrieve the persisted graph metrics and upstream outcomes."""
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._read_transaction() as connection:
            row = connection.execute(
                """
                SELECT a.status, a.expires_at, r.metadata_json
                FROM analyses AS a
                LEFT JOIN analysis_results AS r ON r.analysis_id = a.id
                WHERE a.id = ?
                """,
                (analysis_id,),
            ).fetchone()
        if row is None:
            return None
        is_expired = row["status"] == "expired" or row["expires_at"] <= timestamp
        if is_expired:
            self.expire_analysis(analysis_id, now=now)
            return None
        if row["status"] not in ("done", "partial") or row["metadata_json"] is None:
            return None
        metadata = json.loads(row["metadata_json"])
        if not isinstance(metadata, dict):
            raise ValueError("Persisted analysis metadata must be an object.")
        return cast(dict[str, Any], metadata)

    def expire_analysis(
        self,
        analysis_id: str,
        now: datetime | None = None,
    ) -> None:
        """Mark a due analysis expired and remove its snapshot atomically."""
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._transaction() as connection:
            connection.execute(
                """
                DELETE FROM analysis_results
                WHERE analysis_id = ? AND EXISTS (
                    SELECT 1 FROM analyses
                    WHERE id = ? AND expires_at <= ?
                      AND status IN ('done', 'partial', 'expired')
                )
                """,
                (analysis_id, analysis_id, timestamp),
            )
            connection.execute(
                """
                UPDATE analyses
                SET status = 'expired', phase = NULL, updated_at = ?,
                    error_json = NULL
                WHERE id = ? AND expires_at <= ? AND status != 'expired'
                """,
                (timestamp, analysis_id, timestamp),
            )

    def _load(
        self,
        analysis_id: str,
        *,
        include_report: bool,
        now: datetime | None,
    ) -> tuple[AnalysisRecord | None, AnalysisReportResponse | None]:
        timestamp = _utc_text(now or datetime.now(UTC))
        with self._read_transaction() as connection:
            if include_report:
                row = connection.execute(
                    """
                    SELECT a.id, a.status, a.phase, a.created_at, a.updated_at,
                           a.expires_at, a.error_json, r.summary_json, r.report_json
                    FROM analyses AS a
                    LEFT JOIN analysis_results AS r ON r.analysis_id = a.id
                    WHERE a.id = ?
                    """,
                    (analysis_id,),
                ).fetchone()
            else:
                row = connection.execute(
                    """
                    SELECT a.id, a.status, a.phase, a.created_at, a.updated_at,
                           a.expires_at, a.error_json, r.summary_json
                    FROM analyses AS a
                    LEFT JOIN analysis_results AS r ON r.analysis_id = a.id
                    WHERE a.id = ?
                    """,
                    (analysis_id,),
                ).fetchone()
            should_expire = row is not None and (
                (
                    row["status"] != "expired"
                    and row["expires_at"] <= timestamp
                )
                or (
                    row["status"] == "expired"
                    and row["summary_json"] is not None
                )
            )
        if row is None:
            return None, None
        if should_expire:
            self.expire_analysis(analysis_id, now=now)
            with self._read_transaction() as connection:
                if include_report:
                    row = connection.execute(
                        """
                        SELECT a.id, a.status, a.phase, a.created_at, a.updated_at,
                               a.expires_at, a.error_json, r.summary_json,
                               r.report_json
                        FROM analyses AS a
                        LEFT JOIN analysis_results AS r ON r.analysis_id = a.id
                        WHERE a.id = ?
                        """,
                        (analysis_id,),
                    ).fetchone()
                else:
                    row = connection.execute(
                        """
                        SELECT a.id, a.status, a.phase, a.created_at, a.updated_at,
                               a.expires_at, a.error_json, r.summary_json
                        FROM analyses AS a
                        LEFT JOIN analysis_results AS r ON r.analysis_id = a.id
                        WHERE a.id = ?
                        """,
                        (analysis_id,),
                    ).fetchone()
            if row is None:
                return None, None
        summary_json = row["summary_json"]
        summary = (
            AnalysisSummary.model_validate_json(summary_json)
            if summary_json is not None and row["status"] in ("done", "partial")
            else None
        )
        record = self._record(row, summary)
        report_json = row["report_json"] if include_report else None
        report = (
            AnalysisReportResponse.model_validate_json(report_json)
            if report_json is not None and record.status in ("done", "partial")
            else None
        )
        if report is not None and report.analysis_id != record.id:
            raise ValueError("Persisted report analysis ID does not match its record.")
        return record, report

    @staticmethod
    def _record(
        row: sqlite3.Row,
        summary: AnalysisSummary | None,
    ) -> AnalysisRecord:
        error_json = row["error_json"]
        return AnalysisRecord(
            id=cast(str, row["id"]),
            status=cast(AnalysisStatusKind, row["status"]),
            phase=cast(AnalysisPhase | None, row["phase"]),
            created_at=_utc_datetime(cast(str, row["created_at"])),
            updated_at=_utc_datetime(cast(str, row["updated_at"])),
            expires_at=_utc_datetime(cast(str, row["expires_at"])),
            summary=summary,
            error=(
                ErrorDetail.model_validate_json(error_json)
                if error_json is not None
                else None
            ),
        )
