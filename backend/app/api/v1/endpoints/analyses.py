from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.responses import Response

from app.api.errors import ERROR_RESPONSES, AppError
from app.core.config import settings
from app.db.database import (
    AnalysisDatabase,
    AnalysisQueueFull,
    deterministic_json,
)
from app.parsing.consistency import check_manifest_lockfile_consistency
from app.parsing.lockfile import parse_lockfile
from app.parsing.package_json import parse_manifest
from app.schemas.analysis import (
    AnalysisAcceptedResponse,
    AnalysisReportResponse,
    AnalysisStatusResponse,
    AnalysisSubmissionRequest,
)
from app.schemas.common import ErrorDetail
from app.services.analysis import run_analysis_job

router = APIRouter(prefix="/analyses", tags=["analyses"])
_ANALYSIS_TTL = timedelta(hours=24)
logger = logging.getLogger(__name__)


def _database(request: Request) -> AnalysisDatabase:
    return cast(AnalysisDatabase, request.app.state.database)


def _fingerprint(
    manifest_data: dict[str, Any],
    lockfile_data: dict[str, Any],
    *,
    include_dev: bool,
    include_optional: bool,
) -> str:
    normalized = deterministic_json(
        {
            "analysis_version": settings.app_version,
            "manifest": manifest_data,
            "lockfile": lockfile_data,
            "options": {
                "include_dev": include_dev,
                "include_optional": include_optional,
            },
        },
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@router.post(
    "",
    status_code=202,
    response_model=AnalysisAcceptedResponse,
    responses=ERROR_RESPONSES,
    summary="Submit dependency analysis",
)
async def submit_analysis(
    payload: AnalysisSubmissionRequest,
    background_tasks: BackgroundTasks,
    request: Request,
) -> AnalysisAcceptedResponse:
    """Validate input, persist an analysis, and schedule its in-process task."""
    manifest = parse_manifest(payload.package_json)
    lockfile = parse_lockfile(payload.package_lock_json)
    consistency = check_manifest_lockfile_consistency(manifest, lockfile)
    if not consistency.is_consistent:
        raise AppError(
            code="invalid_upload",
            http_status=422,
            message="package.json and package-lock.json are inconsistent.",
            details={
                "consistency_findings": [
                    finding.model_dump(mode="json")
                    for finding in consistency.findings
                    if finding.severity == "error"
                ],
            },
        )

    options = {
        "include_dev": payload.include_dev,
        "include_optional": payload.include_optional,
    }
    fingerprint = _fingerprint(
        manifest.model_dump(mode="json"),
        lockfile.model_dump(mode="json"),
        include_dev=payload.include_dev,
        include_optional=payload.include_optional,
    )
    now = datetime.now(UTC)
    analysis_id = uuid.uuid4().hex
    database = _database(request)
    try:
        record, reused = database.create_analysis(
            analysis_id=analysis_id,
            input_fingerprint=fingerprint,
            options=options,
            created_at=now,
            expires_at=now + _ANALYSIS_TTL,
            max_active_analyses=(
                settings.max_running_analyses + settings.max_queued_analyses
            ),
        )
    except AnalysisQueueFull as error:
        raise AppError(
            code="busy",
            http_status=503,
            message="Analysis capacity is temporarily full. Retry later.",
            headers={"Retry-After": "5"},
        ) from error
    if not reused:
        try:
            background_tasks.add_task(
                run_analysis_job,
                analysis_id=record.id,
                manifest=manifest,
                lockfile=lockfile,
                consistency=consistency,
                include_dev=payload.include_dev,
                include_optional=payload.include_optional,
                database=database,
                semaphore=request.app.state.analysis_semaphore,
                deadline=(
                    asyncio.get_running_loop().time()
                    + settings.analysis_timeout_s
                ),
            )
        except Exception:
            database.fail_analysis(
                record.id,
                ErrorDetail(
                    code="analysis_schedule_failed",
                    message="The analysis could not be scheduled.",
                ),
            )
            raise
        request.state.analysis_created = True
    return AnalysisAcceptedResponse(
        analysis_id=record.id,
        status=record.status,
        reused=reused,
    )


@router.get(
    "/{analysis_id}",
    response_model=AnalysisStatusResponse,
    responses=ERROR_RESPONSES,
    summary="Get analysis job status",
)
async def get_analysis_status(
    analysis_id: str,
    request: Request,
) -> AnalysisStatusResponse:
    """Return lifecycle state and the summary when a report is available."""
    record = _database(request).get_analysis(analysis_id)
    if record is None:
        raise AppError(
            code="analysis_not_found",
            http_status=404,
            message="Analysis not found.",
        )
    return AnalysisStatusResponse(
        id=record.id,
        status=record.status,
        phase=record.phase,
        created_at=record.created_at,
        expires_at=record.expires_at,
        summary=record.summary,
        error=record.error,
    )


@router.get(
    "/{analysis_id}/report",
    response_model=AnalysisReportResponse,
    responses=ERROR_RESPONSES,
    summary="Get analysis report",
)
async def get_analysis_report(
    analysis_id: str,
    request: Request,
) -> Response:
    """Return the persisted report or a structured not-ready/expired error."""
    record, report = _database(request).get_report_state(analysis_id)
    if record is None:
        raise AppError(
            code="analysis_not_found",
            http_status=404,
            message="Analysis not found.",
        )
    if record.status == "expired":
        raise AppError(
            code="analysis_expired",
            http_status=410,
            message="The analysis report has expired.",
        )
    if report is None:
        raise AppError(
            code="report_unavailable",
            http_status=409,
            message="The analysis report is not available.",
            details={"status": record.status},
        )
    serialized_report = deterministic_json(report)
    if len(serialized_report.encode("utf-8")) > settings.max_analysis_result_bytes:
        logger.error(
            "Stored analysis report %s exceeds the configured response limit.",
            analysis_id,
        )
        raise AppError(
            code="internal_error",
            http_status=500,
            message="The analysis report could not be returned.",
        )
    return Response(content=serialized_report, media_type="application/json")
