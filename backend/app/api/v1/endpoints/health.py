from __future__ import annotations

import time

from fastapi import APIRouter

from app.api.errors import ERROR_RESPONSES
from app.core.config import settings
from app.schemas.common import HealthResponse

router = APIRouter(tags=["health"])

APP_START_TIME = time.monotonic()


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={
        429: ERROR_RESPONSES[429],
        500: ERROR_RESPONSES[500],
    },
    summary="Health check",
)
async def health() -> HealthResponse:
    """Return service liveness, version, and process uptime in seconds."""
    return HealthResponse(
        status="ok",
        version=settings.app_version,
        uptime_s=max(0, int(time.monotonic() - APP_START_TIME)),
    )
