from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import analyses, health

v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(health.router)
v1_router.include_router(analyses.router)
