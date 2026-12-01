from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from app.api.admission import AnalysisAdmissionMiddleware


def _app(
    *,
    max_body_bytes: int,
    analysis_limit: int = 6,
) -> AnalysisAdmissionMiddleware:
    application = FastAPI()

    @application.post("/api/v1/analyses")
    async def create_analysis(request: Request) -> dict[str, bool]:
        await request.body()
        request.state.analysis_created = True
        return {"created": True}

    @application.get("/api/v1/status")
    async def get_status() -> dict[str, bool]:
        return {"ok": True}

    return AnalysisAdmissionMiddleware(
        application,
        max_body_bytes=max_body_bytes,
        analysis_creations_per_minute=analysis_limit,
        api_requests_per_minute=120,
    )


def test_analysis_body_limit_rejects_before_calling_endpoint() -> None:
    calls = 0
    application = FastAPI()

    @application.post("/api/v1/analyses")
    async def create_analysis() -> dict[str, bool]:
        nonlocal calls
        calls += 1
        return {"created": True}

    guarded = AnalysisAdmissionMiddleware(
        application,
        max_body_bytes=8,
        analysis_creations_per_minute=6,
        api_requests_per_minute=120,
    )
    with TestClient(guarded) as client:
        response = client.post("/api/v1/analyses", content=b"123456789")

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"
    assert calls == 0


def test_creation_rate_limit_uses_asgi_client_not_forwarded_headers() -> None:
    with TestClient(_app(max_body_bytes=1024, analysis_limit=1)) as client:
        first = client.post(
            "/api/v1/analyses",
            content=b"{}",
            headers={"X-Forwarded-For": "198.51.100.1"},
        )
        second = client.post(
            "/api/v1/analyses",
            content=b"{}",
            headers={"X-Forwarded-For": "203.0.113.8"},
        )

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.json()["error"]["code"] == "rate_limited"
    assert int(second.headers["retry-after"]) >= 1


def test_rejected_creation_attempts_still_consume_rate_limit() -> None:
    application = FastAPI()

    @application.post("/api/v1/analyses")
    async def create_analysis() -> None:
        raise HTTPException(status_code=422, detail="Invalid submission.")

    guarded = AnalysisAdmissionMiddleware(
        application,
        max_body_bytes=1024,
        analysis_creations_per_minute=1,
        api_requests_per_minute=120,
    )
    with TestClient(guarded) as client:
        first = client.post("/api/v1/analyses", content=b"{}")
        second = client.post("/api/v1/analyses", content=b"{}")

    assert first.status_code == 422
    assert second.status_code == 429
    assert second.json()["error"]["code"] == "rate_limited"


def test_other_api_request_rate_limit_is_not_refunded() -> None:
    application = FastAPI()

    @application.get("/api/v1/status")
    async def get_status() -> dict[str, bool]:
        return {"ok": True}

    guarded = AnalysisAdmissionMiddleware(
        application,
        max_body_bytes=1024,
        analysis_creations_per_minute=6,
        api_requests_per_minute=1,
    )
    with TestClient(guarded) as client:
        first = client.get("/api/v1/status")
        second = client.get("/api/v1/status")

    assert first.status_code == 200
    assert second.status_code == 429
