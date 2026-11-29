from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """Machine-readable error payload returned inside ErrorResponse."""

    code: str = Field(
        ...,
        min_length=1,
        description="Stable machine-readable error code.",
    )
    message: str = Field(
        ...,
        min_length=1,
        description="Human-readable error description.",
    )
    details: dict[str, Any] | None = Field(
        default=None,
        description="Optional structured context for debugging or validation errors.",
    )


class ErrorResponse(BaseModel):
    """Standard API error envelope."""

    error: ErrorDetail


class HealthResponse(BaseModel):
    """Liveness and version response for /api/v1/health."""

    status: Literal["ok"] = "ok"
    version: str = Field(..., min_length=1)
    uptime_s: int = Field(..., ge=0)
