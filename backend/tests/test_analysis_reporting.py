from __future__ import annotations

import networkx as nx

from app.graph.metrics import compute_graph_metrics
from app.graph.models import ROOT_NODE_ID, GraphDiagnostic
from app.osv.models import OsvScanResult
from app.services.analysis import (
    _apply_options,
    _diagnostic_findings,
    _report_node_selection,
    _scoped_diagnostics,
)


def test_graph_diagnostics_are_reportable_and_respect_excluded_scopes() -> None:
    graph = nx.DiGraph()
    graph.add_node(ROOT_NODE_ID)
    graph.add_node("node_modules/production")
    graph.add_edge(ROOT_NODE_ID, "node_modules/production")
    diagnostics = (
        GraphDiagnostic(
            code="dependency_missing",
            install_path=ROOT_NODE_ID,
            dependency_name="test-runner",
            dependency_type="dev",
            spec="^1.0.0",
            candidates=("node_modules/test-runner",),
            message="A dev dependency is missing.",
        ),
        GraphDiagnostic(
            code="dependency_missing",
            install_path="node_modules/dev-only",
            dependency_name="nested",
            dependency_type="prod",
            spec="^1.0.0",
            message="A dev-only installation is missing a dependency.",
        ),
        GraphDiagnostic(
            code="dependency_missing",
            install_path="node_modules/production",
            dependency_name="runtime",
            dependency_type="prod",
            spec="^2.0.0",
            candidates=("node_modules/runtime",),
            message="A production dependency is missing.",
        ),
    )

    scoped = _scoped_diagnostics(
        diagnostics,
        graph,
        include_dev=False,
        include_optional=False,
    )
    findings = _diagnostic_findings(scoped)

    assert len(scoped) == len(findings) == 1
    assert findings[0].package_ids == ["node_modules/production"]
    assert findings[0].evidence["candidate_paths"] == ["node_modules/runtime"]


def test_shared_installation_keeps_only_included_relationship_diagnostics() -> None:
    shared_path = "node_modules/shared"
    optional_path = "node_modules/optional-only"
    graph = nx.DiGraph()
    graph.add_node(ROOT_NODE_ID)
    graph.add_node(
        shared_path,
        is_aliased=False,
        link=False,
        linked_to=None,
    )
    graph.add_node(
        optional_path,
        is_aliased=False,
        link=False,
        linked_to=None,
    )
    graph.add_edge(
        ROOT_NODE_ID,
        shared_path,
        kinds=("dev", "prod"),
        range="^1.0.0",
        relationships=(
            ("dev", "shared", "^1.0.0"),
            ("prod", "shared", "^1.0.0"),
        ),
    )
    graph.add_edge(
        ROOT_NODE_ID,
        optional_path,
        kinds=("optional",),
        range="^1.0.0",
        relationships=(("optional", "optional-only", "^1.0.0"),),
    )
    filtered_graph = _apply_options(
        graph,
        include_dev=False,
        include_optional=False,
    )
    diagnostics = (
        GraphDiagnostic(
            code="dependency_missing",
            install_path=shared_path,
            dependency_name="missing-dev",
            dependency_type="dev",
            message="A dev relationship is missing.",
        ),
        GraphDiagnostic(
            code="dependency_missing",
            install_path=shared_path,
            dependency_name="missing-optional",
            dependency_type="optional",
            message="An optional relationship is missing.",
        ),
        GraphDiagnostic(
            code="dependency_missing",
            install_path=shared_path,
            dependency_name="missing-prod",
            dependency_type="prod",
            message="A production relationship is missing.",
        ),
        GraphDiagnostic(
            code="dependency_missing",
            install_path=optional_path,
            dependency_name="missing-child",
            dependency_type="prod",
            message="An excluded optional installation is incomplete.",
        ),
    )
    scoped = _scoped_diagnostics(
        diagnostics,
        filtered_graph,
        include_dev=False,
        include_optional=False,
    )
    findings = _diagnostic_findings(scoped)

    assert shared_path in filtered_graph
    assert filtered_graph.has_edge(ROOT_NODE_ID, shared_path)
    assert optional_path not in filtered_graph
    assert [finding.evidence["dependency_name"] for finding in findings] == [
        "missing-prod",
    ]
    assert findings[0].package_ids == [shared_path]


def test_report_node_selection_obeys_the_hard_graph_response_cap() -> None:
    graph = nx.DiGraph()
    graph.add_node(ROOT_NODE_ID)
    previous = ROOT_NODE_ID
    for index in range(1, 1005):
        node_id = f"node_modules/pkg-{index:04d}"
        graph.add_node(node_id)
        graph.add_edge(previous, node_id)
        previous = node_id

    selected = _report_node_selection(
        graph,
        compute_graph_metrics(graph),
        OsvScanResult(queries=(), instances=(), advisories=()),
    )

    assert len(selected) == 1000
    assert ROOT_NODE_ID in selected
    assert "node_modules/pkg-0001" in selected
