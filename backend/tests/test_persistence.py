from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier

import pytest

from app.db.database import (
    DEFAULT_MAX_RESULT_BYTES,
    AnalysisDatabase,
    AnalysisQueueFull,
    AnalysisResultTooLarge,
    deterministic_json,
)
from app.schemas.analysis import (
    AnalysisAdvisorySummary,
    AnalysisCounts,
    AnalysisDepthMetrics,
    AnalysisQualitySummary,
    AnalysisReportResponse,
    AnalysisStructuralSummary,
    AnalysisSummary,
    AnalysisTarget,
    FindingRecord,
    ReportNode,
)
from app.schemas.common import ErrorDetail


def _report(analysis_id: str) -> AnalysisReportResponse:
    return AnalysisReportResponse(
        analysis_id=analysis_id,
        summary=AnalysisSummary(
            target=AnalysisTarget(kind="project"),
            resolution_mode="lockfile",
            generated_at=datetime(2026, 12, 1, tzinfo=UTC),
            counts=AnalysisCounts(
                nodes=0,
                direct=0,
                transitive=0,
                by_scope={"prod": 0, "optional": 0, "dev": 0},
                by_source={"unknown": 0},
            ),
            depth=AnalysisDepthMetrics(max=0, longest_chain=0),
            advisories=AnalysisAdvisorySummary(
                packages_affected=0,
                total=0,
                by_bucket={
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "unknown": 0,
                },
                malicious=0,
            ),
            structural=AnalysisStructuralSummary(
                duplicate_names=0,
                cycles=0,
                top_chokepoints=[],
            ),
            quality=AnalysisQualitySummary(
                partial=False,
                truncated=False,
                limits_hit=[],
                osv_unchecked=0,
                notes=[],
            ),
        ),
        nodes=[
            ReportNode(
                id="",
                name=None,
                version=None,
                is_root=True,
                depth=0,
                scope="root",
                source="unknown",
                osv_status="skipped",
                dependent_count=0,
                exclusive_reach=0,
            ),
        ],
        edges=[],
        advisories=[],
        findings=[],
    )


def _create(
    database: AnalysisDatabase,
    analysis_id: str,
    fingerprint: str,
    now: datetime,
) -> None:
    database.create_analysis(
        analysis_id=analysis_id,
        input_fingerprint=fingerprint,
        options={"include_dev": True},
        created_at=now,
        expires_at=now + timedelta(hours=24),
    )


def _report_with_size(
    analysis_id: str,
    target_bytes: int,
) -> AnalysisReportResponse:
    report = _report(analysis_id)
    finding = FindingRecord(
        id="size-limit",
        kind="data_quality",
        rule_id="test_size",
        confidence="meta",
        title="Size boundary",
        description="x",
        source="test",
    )
    report = report.model_copy(update={"findings": [finding]})
    baseline_bytes = len(deterministic_json(report).encode("utf-8"))
    padding_bytes = target_bytes - baseline_bytes
    if padding_bytes < 0:
        raise ValueError("The target report size is below the test fixture size.")
    description = (
        "x"
        + ("é" * (padding_bytes // 2))
        + ("a" if padding_bytes % 2 else "")
    )
    finding = finding.model_copy(update={"description": description})
    report = report.model_copy(update={"findings": [finding]})
    serialized = deterministic_json(report)
    assert len(serialized.encode("utf-8")) == target_bytes
    return report


def test_initialization_creates_schema_indexes_and_wal(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "analysis.db"
    database = AnalysisDatabase(path)

    database.initialize()
    database.initialize()

    with sqlite3.connect(path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'",
            )
        }
        indexes = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'",
            )
        }
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]

    assert {"analyses", "analysis_results"} <= tables
    assert {
        "analyses_status_idx",
        "analyses_expiry_idx",
        "analyses_fingerprint_idx",
    } <= indexes
    assert journal_mode == "wal"


def test_analysis_creation_and_lookup_keeps_records_independent(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)

    _create(database, "analysis-a", "fingerprint-a", now)
    _create(database, "analysis-b", "fingerprint-b", now)

    first = database.get_analysis("analysis-a")
    second = database.get_analysis("analysis-b")

    assert first is not None
    assert second is not None
    assert first.status == second.status == "queued"
    assert first.id != second.id
    assert database.get_analysis("missing") is None


def test_completed_report_round_trips_with_deterministic_json(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    report = _report("analysis-a")
    _create(database, "analysis-a", "fingerprint-a", now)

    database.complete_analysis(
        analysis_id="analysis-a",
        status="done",
        report=report,
        metadata={"metrics": {"nodes": []}},
        now=now + timedelta(seconds=1),
    )
    record, loaded_report = database.get_report_state("analysis-a")

    assert record is not None
    assert record.status == "done"
    assert record.summary == report.summary
    assert loaded_report is not None
    assert loaded_report == report
    assert deterministic_json(loaded_report) == deterministic_json(report)
    assert database.get_result_metadata("analysis-a") == {
        "metrics": {"nodes": []},
    }

    with sqlite3.connect(database.path) as connection:
        persisted_json = connection.execute(
            "SELECT report_json FROM analysis_results WHERE analysis_id = ?",
            ("analysis-a",),
        ).fetchone()[0]
    assert persisted_json == deterministic_json(report)


def test_failure_state_is_persisted_without_a_report(tmp_path: Path) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    error = ErrorDetail(code="analysis_failed", message="Analysis failed.")

    database.fail_analysis("analysis-a", error, now + timedelta(seconds=1))
    record, report = database.get_report_state("analysis-a")

    assert record is not None
    assert record.status == "failed"
    assert record.error == error
    assert report is None


def test_result_transaction_rolls_back_if_snapshot_insert_fails(
    tmp_path: Path,
) -> None:
    path = tmp_path / "analysis.db"
    database = AnalysisDatabase(path)
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    database.set_phase("analysis-a", "resolving", now)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_analysis_completion
            BEFORE UPDATE OF status ON analyses
            WHEN NEW.status = 'done'
            BEGIN
                SELECT RAISE(ABORT, 'intentional transaction rollback test');
            END
            """,
        )

    with pytest.raises(sqlite3.IntegrityError):
        database.complete_analysis(
            analysis_id="analysis-a",
            status="done",
            report=_report("analysis-a"),
            metadata={},
            now=now + timedelta(seconds=1),
        )

    record, report = database.get_report_state("analysis-a")
    assert record is not None
    assert record.status == "running"
    assert report is None


def test_duplicate_fingerprint_reuses_unexpired_analysis(tmp_path: Path) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "same-fingerprint", now)

    record, reused = database.create_analysis(
        analysis_id="analysis-b",
        input_fingerprint="same-fingerprint",
        options={"include_dev": True},
        created_at=now + timedelta(seconds=2),
        expires_at=now + timedelta(hours=24),
    )

    assert reused is True
    assert record.id == "analysis-a"
    assert record.status == "queued"


def test_expiration_removes_results_and_retains_expired_status(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    database.complete_analysis(
        analysis_id="analysis-a",
        status="done",
        report=_report("analysis-a"),
        metadata={},
        now=now + timedelta(seconds=1),
    )

    record, report = database.get_report_state(
        "analysis-a",
        now=now + timedelta(hours=25),
    )

    assert record is not None
    assert record.status == "expired"
    assert report is None


def test_startup_marks_interrupted_jobs_failed(tmp_path: Path) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    database.set_phase("analysis-a", "advisories", now)

    database.recover_interrupted_analyses(now + timedelta(seconds=1))
    record = database.get_analysis("analysis-a")

    assert record is not None
    assert record.status == "failed"
    assert record.error is not None
    assert record.error.code == "server_restarted"


def test_concurrent_analysis_creations_do_not_corrupt_database(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "analysis.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)

    def create(index: int) -> str:
        record, reused = database.create_analysis(
            analysis_id=f"analysis-{index}",
            input_fingerprint=f"fingerprint-{index}",
            options={},
            created_at=now,
            expires_at=now + timedelta(hours=24),
        )
        assert reused is False
        return record.id

    with ThreadPoolExecutor(max_workers=8) as executor:
        ids = list(executor.map(create, range(16)))

    assert len(set(ids)) == 16
    assert all(database.get_analysis(analysis_id) is not None for analysis_id in ids)


def test_concurrent_duplicate_fingerprints_reuse_one_record(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "duplicate.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)

    def create(index: int) -> tuple[str, bool]:
        record, reused = database.create_analysis(
            analysis_id=f"analysis-{index}",
            input_fingerprint="shared-fingerprint",
            options={},
            created_at=now,
            expires_at=now + timedelta(hours=24),
            max_active_analyses=7,
        )
        return record.id, reused

    with ThreadPoolExecutor(max_workers=12) as executor:
        results = list(executor.map(create, range(12)))

    assert len({analysis_id for analysis_id, _ in results}) == 1
    assert sum(not reused for _, reused in results) == 1
    assert sum(reused for _, reused in results) == 11


def test_concurrent_queue_admission_and_running_slots_are_atomic(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "capacity.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)

    def create(index: int) -> str | None:
        try:
            _create_with_capacity(database, index, now, max_active=7)
        except AnalysisQueueFull:
            return None
        return f"active-{index}"

    with ThreadPoolExecutor(max_workers=12) as executor:
        admitted = list(executor.map(create, range(12)))

    queued_ids = [analysis_id for analysis_id in admitted if analysis_id is not None]
    assert len(queued_ids) == 7

    with ThreadPoolExecutor(max_workers=7) as executor:
        started = list(
            executor.map(
                lambda analysis_id: database.try_start_analysis(
                    analysis_id,
                    phase="resolving",
                    max_running=2,
                ),
                queued_ids,
            ),
        )

    assert sum(started) == 2


def test_full_queue_submission_still_commits_expiry_cleanup(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "full-expiry.db")
    database.initialize()
    initial = datetime(2026, 12, 1, tzinfo=UTC)
    database.create_analysis(
        analysis_id="expired-result",
        input_fingerprint="expired-fingerprint",
        options={},
        created_at=initial,
        expires_at=initial + timedelta(hours=24),
    )
    database.complete_analysis(
        analysis_id="expired-result",
        status="done",
        report=_report("expired-result"),
        metadata={},
        now=initial + timedelta(seconds=1),
    )
    current = initial + timedelta(hours=25)
    database.create_analysis(
        analysis_id="active-result",
        input_fingerprint="active-fingerprint",
        options={},
        created_at=current,
        expires_at=current + timedelta(hours=24),
    )

    with pytest.raises(AnalysisQueueFull):
        database.create_analysis(
            analysis_id="rejected-result",
            input_fingerprint="new-fingerprint",
            options={},
            created_at=current,
            expires_at=current + timedelta(hours=24),
            max_active_analyses=1,
        )

    record = database.get_analysis("expired-result", now=current)
    with sqlite3.connect(database.path) as connection:
        result_count = connection.execute(
            "SELECT COUNT(*) FROM analysis_results WHERE analysis_id = ?",
            ("expired-result",),
        ).fetchone()[0]
    assert record is not None
    assert record.status == "expired"
    assert result_count == 0


def _create_with_capacity(
    database: AnalysisDatabase,
    index: int,
    now: datetime,
    *,
    max_active: int,
) -> None:
    database.create_analysis(
        analysis_id=f"active-{index}",
        input_fingerprint=f"capacity-{index}",
        options={},
        created_at=now,
        expires_at=now + timedelta(hours=24),
        max_active_analyses=max_active,
    )


def test_expiry_purge_deletes_snapshot_without_a_lookup(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "expiry.db")
    database.initialize()
    created = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", created)
    database.complete_analysis(
        analysis_id="analysis-a",
        status="done",
        report=_report("analysis-a"),
        metadata={"metrics": {}},
        now=created + timedelta(seconds=1),
    )

    database.purge_expired_results(created + timedelta(hours=25))

    with sqlite3.connect(database.path) as connection:
        result_count = connection.execute(
            "SELECT COUNT(*) FROM analysis_results WHERE analysis_id = ?",
            ("analysis-a",),
        ).fetchone()[0]
    record = database.get_analysis("analysis-a")
    assert result_count == 0
    assert record is not None
    assert record.status == "expired"


def test_expiry_cleanup_processes_a_bounded_batch(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "bounded-expiry.db")
    database.initialize()
    created = datetime(2026, 12, 1, tzinfo=UTC)
    for analysis_id in ("analysis-a", "analysis-b"):
        _create(database, analysis_id, analysis_id, created)
        database.complete_analysis(
            analysis_id=analysis_id,
            status="done",
            report=_report(analysis_id),
            metadata={},
            now=created + timedelta(seconds=1),
        )

    expired_at = created + timedelta(hours=25)
    assert database.purge_expired_results(expired_at, limit=1) == 1
    with sqlite3.connect(database.path) as connection:
        statuses = dict(
            connection.execute(
                "SELECT id, status FROM analyses WHERE id IN (?, ?)",
                ("analysis-a", "analysis-b"),
            ).fetchall(),
        )
    assert statuses == {"analysis-a": "expired", "analysis-b": "done"}

    assert database.purge_expired_results(expired_at, limit=1) == 1
    with sqlite3.connect(database.path) as connection:
        status = connection.execute(
            "SELECT status FROM analyses WHERE id = ?",
            ("analysis-b",),
        ).fetchone()[0]
    assert status == "expired"


def test_expiry_cleanup_racing_completion_is_atomic(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "expiry-completion-race.db")
    database.initialize()
    created = datetime(2026, 12, 1, tzinfo=UTC)
    expiry = created + timedelta(hours=1)
    database.create_analysis(
        analysis_id="racing-analysis",
        input_fingerprint="racing-fingerprint",
        options={},
        created_at=created,
        expires_at=expiry,
    )
    database.set_phase("racing-analysis", "analyzing", created)
    database.create_analysis(
        analysis_id="unexpired-analysis",
        input_fingerprint="unexpired-fingerprint",
        options={},
        created_at=created,
        expires_at=created + timedelta(hours=3),
    )
    database.complete_analysis(
        analysis_id="unexpired-analysis",
        status="done",
        report=_report("unexpired-analysis"),
        metadata={},
        now=created + timedelta(minutes=30),
    )

    barrier = Barrier(2)
    completion_time = created + timedelta(minutes=30)
    cleanup_time = created + timedelta(hours=2)

    def complete_racing_analysis() -> bool:
        barrier.wait()
        try:
            database.complete_analysis(
                analysis_id="racing-analysis",
                status="done",
                report=_report("racing-analysis"),
                metadata={},
                now=completion_time,
            )
        except RuntimeError:
            return False
        return True

    def cleanup_expired_analyses() -> int:
        barrier.wait()
        return database.purge_expired_results(cleanup_time, limit=1)

    with ThreadPoolExecutor(max_workers=2) as executor:
        completion = executor.submit(complete_racing_analysis)
        cleanup = executor.submit(cleanup_expired_analyses)
        completion.result()
        cleanup.result()

    racing_record, racing_report = database.get_report_state(
        "racing-analysis",
        now=cleanup_time,
    )
    unexpired_record, unexpired_report = database.get_report_state(
        "unexpired-analysis",
        now=cleanup_time,
    )
    assert racing_record is not None and racing_record.status == "expired"
    assert racing_report is None
    assert unexpired_record is not None and unexpired_record.status == "done"
    assert unexpired_report == _report("unexpired-analysis")


def test_failure_after_completion_does_not_delete_a_valid_snapshot(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "completed.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    database.complete_analysis(
        analysis_id="analysis-a",
        status="done",
        report=_report("analysis-a"),
        metadata={},
        now=now + timedelta(seconds=1),
    )

    database.fail_analysis(
        "analysis-a",
        ErrorDetail(code="analysis_cancelled", message="Interrupted."),
        now + timedelta(seconds=2),
    )

    record, report = database.get_report_state("analysis-a")
    assert record is not None
    assert record.status == "done"
    assert report == _report("analysis-a")


def test_oversized_snapshot_is_rejected_before_any_result_is_persisted(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "oversized.db", max_result_bytes=256)
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    database.set_phase("analysis-a", "resolving", now)

    with pytest.raises(AnalysisResultTooLarge):
        database.complete_analysis(
            analysis_id="analysis-a",
            status="done",
            report=_report("analysis-a"),
            metadata={},
            now=now + timedelta(seconds=1),
        )

    record, report = database.get_report_state("analysis-a")
    assert record is not None
    assert record.status == "running"
    assert report is None


@pytest.mark.parametrize(
    ("size_offset", "accepted"),
    [(-1, True), (0, True), (1, False)],
)
def test_report_utf8_byte_limit_below_at_and_above_boundary(
    tmp_path: Path,
    size_offset: int,
    accepted: bool,
) -> None:
    maximum = DEFAULT_MAX_RESULT_BYTES
    report = _report_with_size("analysis-a", maximum + size_offset)
    serialized = deterministic_json(report)
    assert len(serialized.encode("utf-8")) == maximum + size_offset
    assert len(serialized) < len(serialized.encode("utf-8"))

    database = AnalysisDatabase(tmp_path / f"report-size-{size_offset}.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    if accepted:
        database.complete_analysis(
            analysis_id="analysis-a",
            status="done",
            report=report,
            metadata={},
            now=now + timedelta(seconds=1),
        )
        record, persisted = database.get_report_state("analysis-a")
        assert record is not None and record.status == "done"
        assert persisted == report
    else:
        with pytest.raises(AnalysisResultTooLarge) as error:
            database.complete_analysis(
                analysis_id="analysis-a",
                status="done",
                report=report,
                metadata={},
                now=now + timedelta(seconds=1),
            )
        assert error.value.actual_bytes == maximum + 1
        record, persisted = database.get_report_state("analysis-a")
        assert record is not None and record.status == "queued"
        assert persisted is None


def test_report_size_limit_counts_all_sections_together(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "report-sections.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    report = _report("analysis-a")
    finding = FindingRecord(
        id="large-finding",
        kind="data_quality",
        rule_id="test_size",
        confidence="meta",
        title="Large finding",
        description="x" * (8 * 1024 * 1024),
        source="test",
    )
    quality = report.summary.quality.model_copy(
        update={"notes": ["y" * (8 * 1024 * 1024)]},
    )
    summary = report.summary.model_copy(
        update={"quality": quality},
    )
    report = report.model_copy(
        update={"summary": summary, "findings": [finding]},
    )

    assert len(deterministic_json(finding).encode("utf-8")) < DEFAULT_MAX_RESULT_BYTES
    assert len(deterministic_json(quality).encode("utf-8")) < DEFAULT_MAX_RESULT_BYTES
    with pytest.raises(AnalysisResultTooLarge):
        database.complete_analysis(
            analysis_id="analysis-a",
            status="done",
            report=report,
            metadata={},
            now=now + timedelta(seconds=1),
        )

    record, persisted = database.get_report_state("analysis-a")
    assert record is not None and record.status == "queued"
    assert persisted is None


def test_report_cannot_be_persisted_under_a_different_analysis_id(
    tmp_path: Path,
) -> None:
    database = AnalysisDatabase(tmp_path / "mismatched-id.db")
    database.initialize()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    _create(database, "analysis-a", "fingerprint-a", now)
    database.set_phase("analysis-a", "resolving", now)

    with pytest.raises(ValueError, match="does not match"):
        database.complete_analysis(
            analysis_id="analysis-a",
            status="done",
            report=_report("analysis-b"),
            metadata={},
            now=now + timedelta(seconds=1),
        )

    record, report = database.get_report_state("analysis-a")
    assert record is not None
    assert record.status == "running"
    assert report is None
