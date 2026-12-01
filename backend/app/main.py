from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.admission import AnalysisAdmissionMiddleware
from app.api.errors import register_exception_handlers
from app.api.v1.router import v1_router
from app.core.config import settings
from app.db.database import (
    MAX_EXPIRY_CLEANUP_BATCH_SIZE,
    AnalysisDatabase,
)

logger = logging.getLogger(__name__)


async def _run_expiry_cleanup(database: AnalysisDatabase) -> None:
    while True:
        await asyncio.sleep(settings.analysis_expiry_cleanup_interval_s)
        try:
            database.purge_expired_results(
                limit=MAX_EXPIRY_CLEANUP_BATCH_SIZE,
            )
        except Exception as error:
            logger.error(
                "Periodic analysis expiry cleanup failed (%s).",
                type(error).__name__,
            )


def create_app(database_path: str | Path | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    resolved_database_path = database_path or settings.db_path

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
        database = AnalysisDatabase(
            resolved_database_path,
            max_result_bytes=settings.max_analysis_result_bytes,
        )
        database.initialize()
        database.recover_interrupted_analyses()
        application.state.database = database
        application.state.analysis_semaphore = asyncio.Semaphore(
            settings.max_running_analyses,
        )
        cleanup_task = asyncio.create_task(
            _run_expiry_cleanup(database),
            name="analysis-expiry-cleanup",
        )
        application.state.expiry_cleanup_task = cleanup_task
        try:
            yield
        finally:
            cleanup_task.cancel()
            try:
                await cleanup_task
            except asyncio.CancelledError:
                pass

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
        docs_url=f"{settings.api_v1_prefix}/docs",
        redoc_url=f"{settings.api_v1_prefix}/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(
        AnalysisAdmissionMiddleware,
        max_body_bytes=settings.max_analysis_request_bytes,
        analysis_creations_per_minute=settings.analysis_creations_per_minute,
        api_requests_per_minute=settings.api_requests_per_minute,
        api_prefix=settings.api_v1_prefix,
        max_concurrent_body_reads=settings.max_running_analyses,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)
    app.include_router(v1_router)

    return app


app = create_app()
