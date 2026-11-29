from __future__ import annotations

from fastapi import APIRouter

from app.api.errors import ERROR_RESPONSES, AppError
from app.schemas.analysis import (
    AnalysisAcceptedResponse,
    AnalysisReportResponse,
    AnalysisStatusResponse,
    AnalysisSubmissionRequest,
)

router = APIRouter(prefix="/analyses", tags=["analyses"])


@router.post(
    "",
    status_code=202,
    response_model=AnalysisAcceptedResponse,
    responses=ERROR_RESPONSES,
    summary="Submit dependency analysis",
)
async def submit_analysis(
    _payload: AnalysisSubmissionRequest,
) -> AnalysisAcceptedResponse:
    """Contract endpoint for submitting a project dependency analysis."""
    raise AppError(
        code="not_implemented",
        http_status=501,
        message="Analysis submission is not implemented in Stage 2.",
    )


@router.get(
    "/{analysis_id}",
    response_model=AnalysisStatusResponse,
    responses=ERROR_RESPONSES,
    summary="Get analysis job status",
)
async def get_analysis_status(analysis_id: str) -> AnalysisStatusResponse:
    """Contract endpoint for polling analysis job status."""
    raise AppError(
        code="not_implemented",
        http_status=501,
        message="Analysis status retrieval is not implemented in Stage 2.",
        details={"analysis_id": analysis_id},
    )


@router.get(
    "/{analysis_id}/report",
    response_model=AnalysisReportResponse,
    responses=ERROR_RESPONSES,
    summary="Get analysis report",
)
async def get_analysis_report(analysis_id: str) -> AnalysisReportResponse:
    """Contract endpoint for retrieving a completed analysis report."""
    raise AppError(
        code="not_implemented",
        http_status=501,
        message="Analysis report retrieval is not implemented in Stage 2.",
        details={"analysis_id": analysis_id},
    )
