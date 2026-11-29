from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app


def test_openapi_schema_contains_v1_paths_and_models() -> None:
    with TestClient(app) as client:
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


def test_validation_error_uses_standard_envelope() -> None:
    with TestClient(app) as client:
        response = client.post("/api/v1/analyses", json={"package_json": ""})

    assert response.status_code == 422
    body = response.json()
    assert "error" in body
    assert body["error"]["code"] == "validation_error"
    assert isinstance(body["error"]["message"], str)
    assert isinstance(body["error"]["details"], dict)


def test_analysis_contract_endpoints_return_structured_501() -> None:
    with TestClient(app) as client:
        post_resp = client.post(
            "/api/v1/analyses",
            json={"package_json": '{"name":"demo","version":"1.0.0"}'},
        )
        status_resp = client.get("/api/v1/analyses/test-id")
        report_resp = client.get("/api/v1/analyses/test-id/report")

    for resp in (post_resp, status_resp, report_resp):
        assert resp.status_code == 501
        body = resp.json()
        assert body["error"]["code"] == "not_implemented"
        assert isinstance(body["error"]["message"], str)
