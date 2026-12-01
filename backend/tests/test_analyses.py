from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import networkx as nx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db.database import AnalysisDatabase, deterministic_json
from app.graph.models import ROOT_NODE_ID, DependencyGraphResult
from app.main import create_app
from app.osv.client import OsvClientError
from app.osv.models import OsvPackageIdentity
from app.parsing.consistency import check_manifest_lockfile_consistency
from app.parsing.lockfile import parse_lockfile
from app.parsing.package_json import parse_manifest
from app.schemas.analysis import FindingRecord
from app.services import analysis as analysis_service

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "parsing"
MAX_REPORT_BYTES = 15 * 1024 * 1024


def _fixture(name: str) -> str:
    return (FIXTURE_DIR / name).read_text(encoding="utf-8")


class EmptyOsvClient:
    async def __aenter__(self) -> EmptyOsvClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def query_pages(
        self,
        _identity: OsvPackageIdentity,
    ) -> AsyncIterator[tuple[Any, ...]]:
        assert _identity.ecosystem == "npm"
        yield ()


def _report_with_serialized_size(report: Any, target_bytes: int) -> Any:
    finding = FindingRecord(
        id="size-limit",
        kind="data_quality",
        rule_id="test_size",
        confidence="meta",
        title="Size boundary",
        description="x",
        source="test",
    )
    report = report.model_copy(update={"findings": [finding]})
    padding_bytes = target_bytes - len(
        deterministic_json(report).encode("utf-8"),
    )
    if padding_bytes < 0:
        raise ValueError("The target report size is below the test fixture size.")
    finding = finding.model_copy(
        update={
            "description": (
                "x"
                + ("é" * (padding_bytes // 2))
                + ("a" if padding_bytes % 2 else "")
            ),
        },
    )
    report = report.model_copy(update={"findings": [finding]})
    assert len(deterministic_json(report).encode("utf-8")) == target_bytes
    return report


def _synthetic_graph(package_count: int) -> DependencyGraphResult:
    graph = nx.DiGraph()
    graph.add_node(
        ROOT_NODE_ID,
        package_name="large-app",
        version="1.0.0",
        source="unknown",
        is_root=True,
    )
    previous = ROOT_NODE_ID
    for index in range(package_count):
        install_path = f"node_modules/pkg-{index:04d}"
        graph.add_node(
            install_path,
            package_name="shared-package",
            version="1.0.0",
            source="registry",
            is_root=False,
        )
        graph.add_edge(
            previous,
            install_path,
            kinds=("prod",),
            range="^1.0.0",
            relationships=(("prod", "shared-package", "^1.0.0"),),
        )
        previous = install_path
    return DependencyGraphResult(graph=graph, diagnostics=())


@pytest.fixture
def client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    monkeypatch.setattr(analysis_service, "OsvClient", EmptyOsvClient)
    with TestClient(create_app(tmp_path / "analyses.db")) as test_client:
        yield test_client


def _payload() -> dict[str, Any]:
    return {
        "package_json": _fixture("valid_v3_package.json"),
        "package_lock_json": _fixture("valid_v3_lock.json"),
    }


def test_valid_submission_runs_pipeline_and_returns_persisted_report(
    client: TestClient,
) -> None:
    submitted = client.post("/api/v1/analyses", json=_payload())

    assert submitted.status_code == 202
    accepted = submitted.json()
    assert accepted["status"] == "queued"
    assert accepted["reused"] is False

    status = client.get(f"/api/v1/analyses/{accepted['analysis_id']}")
    assert status.status_code == 200
    status_body = status.json()
    assert status_body["status"] == "done"
    assert status_body["summary"]["resolution_mode"] == "lockfile"
    assert status_body["summary"]["counts"]["nodes"] == 2

    report_response = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    )
    assert report_response.status_code == 200
    report = report_response.json()
    assert report["analysis_id"] == accepted["analysis_id"]
    assert [node["id"] for node in report["nodes"]] == [
        "",
        "node_modules/@scope/core",
        "node_modules/tiny-helper",
    ]
    assert report["edges"] == [
        {
            "source": "",
            "target": "node_modules/@scope/core",
            "kinds": ["prod"],
            "range": "^1.2.0",
        },
        {
            "source": "node_modules/@scope/core",
            "target": "node_modules/tiny-helper",
            "kinds": ["prod"],
            "range": "1.0.0",
        },
    ]
    assert report["nodes"][0]["is_root"] is True
    assert report["summary"]["advisories"]["total"] == 0


def test_missing_lockfile_is_rejected_by_request_contract(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/analyses",
        json={"package_json": '{"name":"demo","version":"1.0.0"}'},
    )

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert any(
        item["loc"][-1] == "package_lock_json"
        for item in error["details"]["errors"]
    )


@pytest.mark.parametrize(
    ("payload", "status_code", "error_code"),
    [
        (
            {
                "package_json": "{not-json",
                "package_lock_json": _fixture("valid_v3_lock.json"),
            },
            400,
            "invalid_upload",
        ),
        (
            {
                "package_json": _fixture("valid_v3_package.json"),
                "package_lock_json": '{"lockfileVersion":1,"packages":{}}',
            },
            422,
            "unsupported_lockfile",
        ),
    ],
)
def test_invalid_manifest_or_lockfile_is_rejected(
    client: TestClient,
    payload: dict[str, Any],
    status_code: int,
    error_code: str,
) -> None:
    response = client.post("/api/v1/analyses", json=payload)

    assert response.status_code == status_code
    assert response.json()["error"]["code"] == error_code


def test_manifest_lockfile_mismatch_is_rejected(client: TestClient) -> None:
    payload = _payload()
    payload["package_json"] = (
        '{"name":"v3-app","version":"2.1.0",'
        '"dependencies":{"@scope/core":"^9.9.9"}}'
    )

    response = client.post("/api/v1/analyses", json=payload)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_upload"
    assert "consistency_findings" in response.json()["error"]["details"]


def test_nonfatal_consistency_warning_is_reported_in_results(
    client: TestClient,
) -> None:
    payload = _payload()
    payload["package_json"] = payload["package_json"].replace(
        '"name": "v3-app"',
        '"name": "renamed-project"',
    )

    accepted = client.post("/api/v1/analyses", json=payload).json()
    status = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}",
    ).json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    ).json()

    assert status["status"] == "done"
    assert status["summary"]["quality"]["partial"] is False
    assert any(
        finding["rule_id"] == "root_name_mismatch"
        for finding in report["findings"]
    )
    assert any(
        "consistency warning" in note
        for note in report["summary"]["quality"]["notes"]
    )


def test_unknown_analysis_status_and_report_use_standard_not_found(
    client: TestClient,
) -> None:
    status = client.get("/api/v1/analyses/not-a-real-analysis")
    report = client.get("/api/v1/analyses/not-a-real-analysis/report")

    assert status.status_code == report.status_code == 404
    assert status.json()["error"]["code"] == "analysis_not_found"
    assert report.json()["error"]["code"] == "analysis_not_found"


def test_report_is_unavailable_while_analysis_is_queued(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(analysis_service, "OsvClient", EmptyOsvClient)
    app = create_app(tmp_path / "queued.db")
    with TestClient(app) as client:
        now = datetime.now(UTC)
        app.state.database.create_analysis(
            analysis_id="queued-analysis",
            input_fingerprint="queued-fingerprint",
            options={},
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        response = client.get("/api/v1/analyses/queued-analysis/report")

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "report_unavailable"


def test_expired_report_returns_gone(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(analysis_service, "OsvClient", EmptyOsvClient)
    app = create_app(tmp_path / "expired.db")
    with TestClient(app) as client:
        now = datetime.now(UTC)
        app.state.database.create_analysis(
            analysis_id="expired-analysis",
            input_fingerprint="expired-fingerprint",
            options={},
            created_at=now - timedelta(hours=25),
            expires_at=now - timedelta(hours=1),
        )
        response = client.get("/api/v1/analyses/expired-analysis/report")
        status = client.get("/api/v1/analyses/expired-analysis")

    assert response.status_code == 410
    assert response.json()["error"]["code"] == "analysis_expired"
    assert status.status_code == 200
    assert status.json()["status"] == "expired"


def test_osv_errors_are_partial_and_never_appear_clean(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailedOsvClient(EmptyOsvClient):
        async def query_pages(
            self,
            identity: OsvPackageIdentity,
        ) -> AsyncIterator[tuple[Any, ...]]:
            if identity.package_name:
                raise OsvClientError("timeout")
            yield ()

    monkeypatch.setattr(analysis_service, "OsvClient", FailedOsvClient)
    accepted = client.post("/api/v1/analyses", json=_payload()).json()
    status = client.get(f"/api/v1/analyses/{accepted['analysis_id']}").json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    ).json()

    assert status["status"] == "partial"
    assert status["summary"]["quality"]["partial"] is True
    assert status["summary"]["quality"]["osv_unchecked"] == 2
    assert all(
        node["osv_status"] != "ok"
        for node in report["nodes"]
        if not node["is_root"]
    )


def test_osv_advisory_and_unknown_severity_are_preserved(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class AdvisoryOsvClient(EmptyOsvClient):
        async def query_pages(
            self,
            identity: OsvPackageIdentity,
        ) -> AsyncIterator[tuple[Any, ...]]:
            if identity.package_name == "@scope/core":
                yield (
                    {
                        "id": "OSV-TEST-1",
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": "npm",
                                    "name": "@scope/core",
                                },
                                "ranges": [],
                            },
                        ],
                    },
                )
            else:
                yield ()

    monkeypatch.setattr(analysis_service, "OsvClient", AdvisoryOsvClient)
    accepted = client.post("/api/v1/analyses", json=_payload()).json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    ).json()

    assert report["advisories"][0]["id"] == "OSV-TEST-1"
    assert report["advisories"][0]["severity"]["bucket"] == "unknown"
    core_node = next(
        node for node in report["nodes"] if node["id"] == "node_modules/@scope/core"
    )
    assert core_node["advisory_ids"] == ["OSV-TEST-1"]
    assert core_node["osv_status"] == "ok"


def test_installation_paths_remain_distinct_for_duplicate_package_instances(
    client: TestClient,
) -> None:
    manifest = {
        "name": "duplicate-app",
        "version": "1.0.0",
        "dependencies": {"a": "^1.0.0", "b": "^1.0.0"},
    }
    descriptors = {
        "": {
            "name": "duplicate-app",
            "version": "1.0.0",
            "dependencies": {"a": "^1.0.0", "b": "^1.0.0"},
        },
        "node_modules/a": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            "dependencies": {"shared": "^1.0.0"},
        },
        "node_modules/b": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
            "dependencies": {"shared": "^1.0.0"},
        },
        "node_modules/a/node_modules/shared": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz",
        },
        "node_modules/b/node_modules/shared": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz",
        },
    }
    payload = {
        "package_json": json.dumps(manifest),
        "package_lock_json": json.dumps(
            {
                "name": "duplicate-app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": descriptors,
            },
        ),
    }

    accepted = client.post("/api/v1/analyses", json=payload).json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    ).json()
    shared_ids = {
        node["id"] for node in report["nodes"] if node["name"] == "shared"
    }

    assert shared_ids == {
        "node_modules/a/node_modules/shared",
        "node_modules/b/node_modules/shared",
    }


def test_identical_completed_submission_reuses_snapshot_but_options_do_not(
    client: TestClient,
) -> None:
    payload = _payload()
    first = client.post("/api/v1/analyses", json=payload).json()
    repeated = client.post("/api/v1/analyses", json=payload).json()
    changed = client.post(
        "/api/v1/analyses",
        json={**payload, "include_dev": False},
    ).json()

    assert repeated["analysis_id"] == first["analysis_id"]
    assert repeated["reused"] is True
    assert changed["analysis_id"] != first["analysis_id"]


def test_fatal_pipeline_failure_persists_failed_state_without_report(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_graph(lockfile: Any) -> Any:
        assert lockfile.lockfile_version == 3
        raise ValueError("private internal detail")

    monkeypatch.setattr(analysis_service, "build_dependency_graph", fail_graph)
    accepted = client.post("/api/v1/analyses", json=_payload()).json()

    status = client.get(f"/api/v1/analyses/{accepted['analysis_id']}").json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    )

    assert status["status"] == "failed"
    assert status["error"]["code"] == "analysis_failed"
    assert "private internal detail" not in json.dumps(status)
    assert report.status_code == 409
    assert report.json()["error"]["code"] == "report_unavailable"


def test_skipped_osv_package_is_explicit_and_never_queried(
    client: TestClient,
) -> None:
    payload = _payload()
    lockfile = json.loads(payload["package_lock_json"])
    lockfile["packages"]["node_modules/tiny-helper"]["resolved"] = "file:../internal"
    payload["package_lock_json"] = json.dumps(lockfile)

    accepted = client.post("/api/v1/analyses", json=payload).json()
    status = client.get(f"/api/v1/analyses/{accepted['analysis_id']}").json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    ).json()
    skipped = next(
        node for node in report["nodes"] if node["id"] == "node_modules/tiny-helper"
    )

    assert status["status"] == "partial"
    assert skipped["osv_status"] == "skipped"
    assert status["summary"]["quality"]["osv_unchecked"] == 1


def test_dependency_options_exclude_dev_installations(
    client: TestClient,
) -> None:
    payload = {
        "package_json": _fixture("optional_dev_package.json"),
        "package_lock_json": _fixture("optional_dev_lock.json"),
        "include_dev": False,
    }

    submitted = client.post("/api/v1/analyses", json=payload)

    assert submitted.status_code == 202
    analysis_id = submitted.json()["analysis_id"]
    report = client.get(f"/api/v1/analyses/{analysis_id}/report").json()
    node_ids = {node["id"] for node in report["nodes"]}

    assert "node_modules/vitest" not in node_ids
    assert "node_modules/express" in node_ids


def test_report_counts_affected_package_versions_not_install_paths(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class AffectedOsvClient(EmptyOsvClient):
        async def query_pages(
            self,
            identity: OsvPackageIdentity,
        ) -> AsyncIterator[tuple[Any, ...]]:
            if identity.package_name == "shared":
                yield (
                    {
                        "id": "OSV-SHARED",
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": "npm",
                                    "name": "shared",
                                },
                                "ranges": [],
                            },
                        ],
                    },
                )
            else:
                yield ()

    monkeypatch.setattr(analysis_service, "OsvClient", AffectedOsvClient)
    manifest = {
        "name": "duplicate-app",
        "version": "1.0.0",
        "dependencies": {
            "a": "^1.0.0",
            "b": "^1.0.0",
            "c": "^1.0.0",
        },
    }
    descriptors = {
        "": {
            "name": "duplicate-app",
            "version": "1.0.0",
            "dependencies": manifest["dependencies"],
        },
        "node_modules/a": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            "dependencies": {"shared": "^1.0.0"},
        },
        "node_modules/b": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
            "dependencies": {"shared": "^1.0.0"},
        },
        "node_modules/c": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/c/-/c-1.0.0.tgz",
            "dependencies": {"shared": "^2.0.0"},
        },
        "node_modules/a/node_modules/shared": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz",
        },
        "node_modules/b/node_modules/shared": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz",
        },
        "node_modules/c/node_modules/shared": {
            "version": "2.0.0",
            "resolved": "https://registry.npmjs.org/shared/-/shared-2.0.0.tgz",
        },
    }
    payload = {
        "package_json": json.dumps(manifest),
        "package_lock_json": json.dumps(
            {
                "name": "duplicate-app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": descriptors,
            },
        ),
    }

    accepted = client.post("/api/v1/analyses", json=payload).json()
    report = client.get(
        f"/api/v1/analyses/{accepted['analysis_id']}/report",
    ).json()

    shared_ids = {
        node["id"] for node in report["nodes"] if node["name"] == "shared"
    }
    assert len(shared_ids) == 3
    assert report["summary"]["advisories"]["packages_affected"] == 2


@pytest.mark.parametrize(
    ("package_count", "expected_status", "truncated"),
    [(999, "done", False), (1000, "partial", True)],
)
def test_api_marks_graphs_over_the_node_cap_as_partial(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    package_count: int,
    expected_status: str,
    truncated: bool,
) -> None:
    built_graph = _synthetic_graph(package_count)

    def use_synthetic_graph(lockfile: Any) -> DependencyGraphResult:
        assert lockfile.entries
        return built_graph

    monkeypatch.setattr(
        analysis_service,
        "build_dependency_graph",
        use_synthetic_graph,
    )

    accepted = client.post("/api/v1/analyses", json=_payload())
    assert accepted.status_code == 202
    analysis_id = accepted.json()["analysis_id"]
    status = client.get(f"/api/v1/analyses/{analysis_id}").json()
    report = client.get(f"/api/v1/analyses/{analysis_id}/report").json()

    assert status["status"] == expected_status
    assert report["summary"]["counts"]["nodes"] == package_count
    assert len(report["nodes"]) == 1000
    assert report["summary"]["quality"]["truncated"] is truncated
    assert report["summary"]["quality"]["partial"] is truncated
    assert (
        "max_report_nodes" in report["summary"]["quality"]["limits_hit"]
    ) is truncated
    if truncated:
        assert "node_modules/pkg-0999" not in {
            node["id"] for node in report["nodes"]
        }


@pytest.mark.parametrize("size_offset", [0, 1])
def test_report_api_enforces_serialized_utf8_limit(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    size_offset: int,
) -> None:
    accepted = client.post("/api/v1/analyses", json=_payload())
    analysis_id = accepted.json()["analysis_id"]
    database = cast(FastAPI, client.app).state.database
    original_get_report_state = database.get_report_state
    record, report = original_get_report_state(analysis_id)
    assert record is not None and report is not None

    if size_offset == 0:
        persisted_id = "report-limit-exact"
        now = datetime.now(UTC)
        bounded_report = _report_with_serialized_size(
            report.model_copy(update={"analysis_id": persisted_id}),
            MAX_REPORT_BYTES,
        )
        database.create_analysis(
            analysis_id=persisted_id,
            input_fingerprint="report-limit-exact-fingerprint",
            options={},
            created_at=now,
            expires_at=now + timedelta(hours=24),
        )
        database.complete_analysis(
            analysis_id=persisted_id,
            status="done",
            report=bounded_report,
            metadata={},
            now=now + timedelta(seconds=1),
        )
        with sqlite3.connect(database.path) as connection:
            persisted_size = connection.execute(
                """
                SELECT length(CAST(report_json AS BLOB))
                FROM analysis_results WHERE analysis_id = ?
                """,
                (persisted_id,),
            ).fetchone()[0]
        assert persisted_size == MAX_REPORT_BYTES
        analysis_id = persisted_id
    else:
        bounded_report = _report_with_serialized_size(
            report,
            MAX_REPORT_BYTES + size_offset,
        )

        def report_with_test_size(
            requested_id: str,
            now: datetime | None = None,
        ) -> tuple[Any, Any]:
            existing_record, _ = original_get_report_state(
                requested_id,
                now=now,
            )
            return existing_record, bounded_report

        monkeypatch.setattr(
            database,
            "get_report_state",
            report_with_test_size,
        )

    response = client.get(f"/api/v1/analyses/{analysis_id}/report")
    if size_offset == 0:
        assert response.status_code == 200
        assert len(response.content) == MAX_REPORT_BYTES
        assert response.json()["analysis_id"] == analysis_id
    else:
        assert response.status_code == 500
        assert len(response.content) < MAX_REPORT_BYTES
        assert response.json()["error"]["code"] == "internal_error"


def test_empty_project_report_contains_only_the_root_node(
    client: TestClient,
) -> None:
    payload = {
        "package_json": '{"name":"empty-app","version":"1.0.0"}',
        "package_lock_json": (
            '{"name":"empty-app","version":"1.0.0","lockfileVersion":3,'
            '"packages":{"":{"name":"empty-app","version":"1.0.0"}}}'
        ),
    }

    accepted = client.post("/api/v1/analyses", json=payload)
    assert accepted.status_code == 202
    report = client.get(
        f"/api/v1/analyses/{accepted.json()['analysis_id']}/report",
    )

    assert report.status_code == 200
    assert [node["id"] for node in report.json()["nodes"]] == [""]
    assert report.json()["edges"] == []


def test_excluded_dev_graph_diagnostics_do_not_make_analysis_partial(
    client: TestClient,
) -> None:
    manifest = {
        "name": "scope-app",
        "version": "1.0.0",
        "devDependencies": {"test-runner": "^1.0.0"},
    }
    lockfile = {
        "name": "scope-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "scope-app",
                "version": "1.0.0",
                "devDependencies": {"test-runner": "^1.0.0"},
            },
            "node_modules/test-runner": {
                "version": "1.0.0",
                "resolved": (
                    "https://registry.npmjs.org/test-runner/-/"
                    "test-runner-1.0.0.tgz"
                ),
                "dependencies": {"missing-nested": "^2.0.0"},
            },
        },
    }
    payload = {
        "package_json": json.dumps(manifest),
        "package_lock_json": json.dumps(lockfile),
    }

    included = client.post("/api/v1/analyses", json=payload).json()
    included_status = client.get(
        f"/api/v1/analyses/{included['analysis_id']}",
    ).json()
    included_report = client.get(
        f"/api/v1/analyses/{included['analysis_id']}/report",
    ).json()

    excluded = client.post(
        "/api/v1/analyses",
        json={**payload, "include_dev": False},
    ).json()
    excluded_status = client.get(
        f"/api/v1/analyses/{excluded['analysis_id']}",
    ).json()
    excluded_report = client.get(
        f"/api/v1/analyses/{excluded['analysis_id']}/report",
    ).json()

    assert included_status["status"] == "partial"
    diagnostic = next(
        finding
        for finding in included_report["findings"]
        if finding["rule_id"] == "dependency_missing"
    )
    assert diagnostic["package_ids"] == ["node_modules/test-runner"]
    assert diagnostic["evidence"]["dependency_name"] == "missing-nested"
    assert excluded_status["status"] == "done"
    assert excluded_status["summary"]["quality"]["partial"] is False
    assert all(
        finding["rule_id"] != "dependency_missing"
        for finding in excluded_report["findings"]
    )


def test_excluded_optional_graph_diagnostics_do_not_make_analysis_partial(
    client: TestClient,
) -> None:
    manifest = {
        "name": "optional-scope-app",
        "version": "1.0.0",
        "optionalDependencies": {"optional-runner": "^1.0.0"},
    }
    lockfile = {
        "name": "optional-scope-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "optional-scope-app",
                "version": "1.0.0",
                "optionalDependencies": {"optional-runner": "^1.0.0"},
            },
            "node_modules/optional-runner": {
                "version": "1.0.0",
                "resolved": (
                    "https://registry.npmjs.org/optional-runner/-/"
                    "optional-runner-1.0.0.tgz"
                ),
                "dependencies": {"missing-nested": "^2.0.0"},
            },
        },
    }
    payload = {
        "package_json": json.dumps(manifest),
        "package_lock_json": json.dumps(lockfile),
    }

    included = client.post("/api/v1/analyses", json=payload).json()
    included_status = client.get(
        f"/api/v1/analyses/{included['analysis_id']}",
    ).json()
    included_report = client.get(
        f"/api/v1/analyses/{included['analysis_id']}/report",
    ).json()
    excluded = client.post(
        "/api/v1/analyses",
        json={**payload, "include_optional": False},
    ).json()
    excluded_status = client.get(
        f"/api/v1/analyses/{excluded['analysis_id']}",
    ).json()
    excluded_report = client.get(
        f"/api/v1/analyses/{excluded['analysis_id']}/report",
    ).json()

    assert included_status["status"] == "partial"
    assert any(
        finding["rule_id"] == "dependency_missing"
        and finding["package_ids"] == ["node_modules/optional-runner"]
        for finding in included_report["findings"]
    )
    assert excluded_status["status"] == "done"
    assert excluded_status["summary"]["quality"]["partial"] is False
    assert all(
        finding["rule_id"] != "dependency_missing"
        for finding in excluded_report["findings"]
    )


def test_application_lifespan_recovers_queued_and_running_analyses(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "recovery.db"
    database = AnalysisDatabase(database_path)
    database.initialize()
    now = datetime.now(UTC)
    for analysis_id in ("queued-on-restart", "running-on-restart"):
        database.create_analysis(
            analysis_id=analysis_id,
            input_fingerprint=analysis_id,
            options={},
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
    database.set_phase("running-on-restart", "resolving", now)

    with TestClient(create_app(database_path)) as app_client:
        statuses = [
            app_client.get(f"/api/v1/analyses/{analysis_id}").json()
            for analysis_id in ("queued-on-restart", "running-on-restart")
        ]

    assert [status["status"] for status in statuses] == ["failed", "failed"]
    assert all(status["error"]["code"] == "server_restarted" for status in statuses)
    assert all(status["phase"] is None for status in statuses)


def test_periodic_cleanup_purges_expired_snapshots_and_survives_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "analysis_expiry_cleanup_interval_s", 0.02)
    original_purge = AnalysisDatabase.purge_expired_results
    purge_calls = 0

    def fail_once_then_purge(
        database: AnalysisDatabase,
        now: datetime | None = None,
        *,
        limit: int = 100,
    ) -> int:
        nonlocal purge_calls
        purge_calls += 1
        if purge_calls == 1:
            raise sqlite3.OperationalError("simulated transient cleanup failure")
        return original_purge(database, now=now, limit=limit)

    monkeypatch.setattr(
        AnalysisDatabase,
        "purge_expired_results",
        fail_once_then_purge,
    )
    database_path = tmp_path / "periodic-cleanup.db"
    with TestClient(create_app(database_path)) as app_client:
        expired_submission = app_client.post(
            "/api/v1/analyses",
            json=_payload(),
        )
        unexpired_submission = app_client.post(
            "/api/v1/analyses",
            json={**_payload(), "include_dev": False},
        )
        expired_id = expired_submission.json()["analysis_id"]
        unexpired_id = unexpired_submission.json()["analysis_id"]
        now = datetime.now(UTC)
        with sqlite3.connect(database_path) as connection:
            connection.execute(
                "UPDATE analyses SET expires_at = ? WHERE id = ?",
                (
                    (now + timedelta(seconds=0.15)).isoformat(
                        timespec="microseconds",
                    ),
                    expired_id,
                ),
            )
            connection.execute(
                "UPDATE analyses SET expires_at = ? WHERE id = ?",
                (
                    (now + timedelta(hours=1)).isoformat(
                        timespec="microseconds",
                    ),
                    unexpired_id,
                ),
            )
        time.sleep(0.35)
        with sqlite3.connect(database_path) as connection:
            states = {
                row[0]: (row[1], row[2])
                for row in connection.execute(
                    """
                    SELECT a.id, a.status,
                           (SELECT COUNT(*) FROM analysis_results AS r
                            WHERE r.analysis_id = a.id)
                    FROM analyses AS a
                    WHERE a.id IN (?, ?)
                    """,
                    (expired_id, unexpired_id),
                )
            }

    assert purge_calls >= 2
    assert states[expired_id] == ("expired", 0)
    assert states[unexpired_id] == ("done", 1)


def test_application_shutdown_cancels_periodic_cleanup_task(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "analysis_expiry_cleanup_interval_s", 3600)
    app = create_app(tmp_path / "cleanup-shutdown.db")

    with TestClient(app):
        cleanup_task = app.state.expiry_cleanup_task
        assert not cleanup_task.done()

    assert cleanup_task.done()
    assert cleanup_task.cancelled()


def test_full_analysis_queue_returns_retryable_busy_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(analysis_service, "OsvClient", EmptyOsvClient)
    app = create_app(tmp_path / "busy.db")
    with TestClient(app) as app_client:
        database = app.state.database
        now = datetime.now(UTC)
        capacity = settings.max_running_analyses + settings.max_queued_analyses
        for index in range(capacity):
            database.create_analysis(
                analysis_id=f"queued-{index}",
                input_fingerprint=f"fingerprint-{index}",
                options={},
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )

        response = app_client.post("/api/v1/analyses", json=_payload())

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "busy"
    assert response.headers["retry-after"] == "5"


def test_serialized_result_limit_fails_without_exposing_a_partial_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(analysis_service, "OsvClient", EmptyOsvClient)
    monkeypatch.setattr(settings, "max_analysis_result_bytes", 256)

    with TestClient(create_app(tmp_path / "small-result.db")) as app_client:
        accepted = app_client.post("/api/v1/analyses", json=_payload()).json()
        status = app_client.get(
            f"/api/v1/analyses/{accepted['analysis_id']}",
        ).json()
        report = app_client.get(
            f"/api/v1/analyses/{accepted['analysis_id']}/report",
        )

    assert status["status"] == "failed"
    assert status["error"]["code"] == "analysis_result_too_large"
    assert report.status_code == 409
    assert report.json()["error"]["details"]["status"] == "failed"


@pytest.mark.asyncio
async def test_deadline_after_lockfile_resolution_persists_partial_coverage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(analysis_service, "OsvClient", EmptyOsvClient)
    original_builder = analysis_service.build_dependency_graph

    def delayed_builder(lockfile: Any) -> Any:
        time.sleep(0.1)
        return original_builder(lockfile)

    monkeypatch.setattr(
        analysis_service,
        "build_dependency_graph",
        delayed_builder,
    )
    manifest = parse_manifest(_fixture("valid_v3_package.json"))
    lockfile = parse_lockfile(_fixture("valid_v3_lock.json"))
    consistency = check_manifest_lockfile_consistency(manifest, lockfile)
    database = AnalysisDatabase(tmp_path / "deadline.db")
    database.initialize()
    now = datetime.now(UTC)
    database.create_analysis(
        analysis_id="deadline-analysis",
        input_fingerprint="deadline-fingerprint",
        options={},
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )

    await analysis_service.run_analysis_job(
        analysis_id="deadline-analysis",
        manifest=manifest,
        lockfile=lockfile,
        consistency=consistency,
        include_dev=True,
        include_optional=True,
        database=database,
        semaphore=asyncio.Semaphore(1),
        deadline=asyncio.get_running_loop().time() + 0.05,
    )

    record, report = database.get_report_state("deadline-analysis")
    assert record is not None
    assert record.status == "partial"
    assert report is not None
    assert report.summary.quality.partial is True
    assert "analysis_timeout" in report.summary.quality.limits_hit
    assert all(
        node.osv_status != "ok"
        for node in report.nodes
        if not node.is_root
    )
