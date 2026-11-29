from __future__ import annotations

import time

from fastapi import FastAPI

APP_START_TIME = time.monotonic()
APP_VERSION = "0.1.0"


def create_app() -> FastAPI:
    app = FastAPI(title="Dependency Risk Analyzer", version=APP_VERSION)

    @app.get("/api/v1/health")
    async def health() -> dict[str, str | int]:
        return {
            "status": "ok",
            "version": APP_VERSION,
            "uptime_s": int(time.monotonic() - APP_START_TIME),
        }

    return app


app = create_app()

