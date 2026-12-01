from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(tmp_path / "api.db")) as test_client:
        yield test_client


def test_openapi_schema_contains_v1_paths_and_models(client: TestClient) -> None:
    response = client.get("/api/v1/openapi.json")

    assert response.status_code == 200
    schema = response.json()

    paths = schema["paths"]
    assert "/api/v1/health" in paths
    assert "/api/v1/analyses" in paths
    assert "/api/v1/analyses/{analysis_id}" in paths
    assert "/api/v1/analyses/{analysis_id}/report" in paths

    schemas = schema["components"]["schemas"]
    for model_name in (
        "HealthResponse",
        "ErrorResponse",
        "ErrorDetail",
        "AnalysisSubmissionRequest",
        "AnalysisAcceptedResponse",
        "AnalysisStatusResponse",
        "AnalysisReportResponse",
    ):
        assert model_name in schemas
    assert "package_lock_json" in schemas["AnalysisSubmissionRequest"]["required"]


def test_validation_error_uses_standard_envelope(client: TestClient) -> None:
    response = client.post("/api/v1/analyses", json={"package_json": ""})

    assert response.status_code == 422
    body = response.json()
    assert "error" in body
    assert body["error"]["code"] == "validation_error"
    assert isinstance(body["error"]["message"], str)
    assert isinstance(body["error"]["details"], dict)
    assert all("input" not in error for error in body["error"]["details"]["errors"])
