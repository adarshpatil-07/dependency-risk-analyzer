"""Explainable findings derived from structural dependency graph evidence."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from app.graph.metrics import GraphStructuralMetrics, compute_graph_metrics
from app.schemas.analysis import FindingRecord

_MAX_CHOKEPOINT_FINDINGS = 5


def _package_identity(graph: nx.DiGraph, install_path: str) -> dict[str, Any]:
    attributes = graph.nodes[install_path]
    package_name = attributes.get("package_name")
    return {
        "install_path": install_path,
        "package_name": (
            package_name if isinstance(package_name, str) else install_path
        ),
        "version": attributes.get("version"),
    }


def _finding_id(rule_id: str, package_ids: tuple[str, ...]) -> str:
    return f"{rule_id}:{'|'.join(package_ids)}"


def build_structural_findings(
    graph: nx.DiGraph,
    *,
    metrics: GraphStructuralMetrics | None = None,
) -> tuple[FindingRecord, ...]:
    """Create deterministic structural and graph-completeness findings.

    Chokepoint findings use the specification's top-five ranking and include
    only positive exclusive reach. Depth and fan-in remain exposed metrics:
    the specification defines no thresholds for classifying them as findings.
    """
    structural_metrics = (
        compute_graph_metrics(graph) if metrics is None else metrics
    )
    if set(structural_metrics.node_metrics) != set(graph.nodes):
        raise ValueError("Metrics must describe the supplied graph's node set.")

    findings: list[FindingRecord] = []
    package_versions: dict[str, dict[str, list[str]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for install_path in sorted(graph.nodes):
        attributes = graph.nodes[install_path]
        package_name = attributes.get("package_name")
        version = attributes.get("version")
        if (
            install_path == structural_metrics.root_id
            or attributes.get("is_root") is True
            or not isinstance(package_name, str)
            or not package_name
            or not isinstance(version, str)
            or not version
        ):
            continue
        package_versions[package_name][version].append(install_path)

    for package_name in sorted(package_versions):
        versions = package_versions[package_name]
        if len(versions) < 2:
            continue
        package_ids = tuple(
            sorted(
                install_path
                for install_paths in versions.values()
                for install_path in install_paths
            )
        )
        version_evidence = [
            {
                "version": version,
                "install_paths": sorted(versions[version]),
                "direct_dependent_installation_paths": {
                    install_path: sorted(
                        dependent
                        for dependent in graph.predecessors(install_path)
                        if dependent != structural_metrics.root_id
                    )
                    for install_path in sorted(versions[version])
                },
            }
            for version in sorted(versions)
        ]
        findings.append(
            FindingRecord(
                id=_finding_id("duplicate_versions", package_ids),
                kind="structural",
                rule_id="duplicate_versions",
                confidence="measured",
                title=f"Multiple installed versions of {package_name}",
                description=(
                    f"The lockfile graph contains {len(versions)} resolved "
                    f"versions of '{package_name}' at distinct installations."
                ),
                package_ids=list(package_ids),
                evidence={
                    "package_name": package_name,
                    "version_count": len(versions),
                    "versions": version_evidence,
                },
                source="networkx",
            )
        )

    incomplete_installations: list[dict[str, Any]] = []
    for install_path in sorted(graph.nodes):
        attributes = graph.nodes[install_path]
        if (
            install_path == structural_metrics.root_id
            or attributes.get("is_root") is True
        ):
            continue
        version = attributes.get("version")
        notes = attributes.get("metadata_notes")
        reasons: list[str] = []
        if not isinstance(version, str) or not version:
            reasons.append("version_unavailable")
        if attributes.get("incomplete_metadata") is True:
            reasons.append("lockfile_metadata_incomplete")
        if reasons:
            incomplete_installations.append(
                {
                    **_package_identity(graph, install_path),
                    "reasons": reasons,
                    "metadata_notes": (
                        sorted(note for note in notes if isinstance(note, str))
                        if isinstance(notes, (list, tuple))
                        else []
                    ),
                }
            )
    if incomplete_installations:
        package_ids = tuple(
            item["install_path"] for item in incomplete_installations
        )
        findings.append(
            FindingRecord(
                id=_finding_id("incomplete_installation_metadata", package_ids),
                kind="data_quality",
                rule_id="incomplete_installation_metadata",
                confidence="meta",
                title="Some installation metadata is incomplete",
                description=(
                    f"{len(package_ids)} installation instance(s) have an "
                    "unavailable version or incomplete lockfile metadata; "
                    "this is not evidence that they are safe or complete."
                ),
                package_ids=list(package_ids),
                evidence={"installations": incomplete_installations},
                source="networkx",
            )
        )

    for component in structural_metrics.cycle_components:
        is_self_loop = len(component) == 1 and graph.has_edge(
            component[0], component[0]
        )
        if is_self_loop:
            description = (
                f"'{_package_identity(graph, component[0])['package_name']}' "
                "has a dependency edge to itself."
            )
        else:
            description = (
                f"This strongly connected component contains {len(component)} "
                "installation instances that can reach one another."
            )
        findings.append(
            FindingRecord(
                id=_finding_id("dependency_cycle", component),
                kind="structural",
                rule_id="dependency_cycle",
                confidence="measured",
                title="Dependency cycle detected",
                description=description,
                package_ids=list(component),
                evidence={
                    "members": [
                        _package_identity(graph, install_path)
                        for install_path in component
                    ],
                    "cycle_size": len(component),
                    "self_loop": is_self_loop,
                },
                source="networkx",
            )
        )

    root_id = structural_metrics.root_id
    if structural_metrics.root_found:
        chokepoints: list[tuple[int, str]] = []
        for install_path in graph.successors(root_id):
            if install_path == root_id:
                continue
            exclusive_reach = structural_metrics.node_metrics[
                install_path
            ].exclusive_reach
            if exclusive_reach is not None and exclusive_reach > 0:
                chokepoints.append((exclusive_reach, install_path))
        chokepoints.sort(
            key=lambda item: (
                -item[0],
                _package_identity(graph, item[1])["package_name"],
                item[1],
            )
        )
        for exclusive_reach, install_path in chokepoints[
            :_MAX_CHOKEPOINT_FINDINGS
        ]:
            identity = _package_identity(graph, install_path)
            findings.append(
                FindingRecord(
                    id=_finding_id("chokepoint_exclusive_reach", (install_path,)),
                    kind="structural",
                    rule_id="chokepoint_exclusive_reach",
                    confidence="measured",
                    title=(
                        "Direct dependency with exclusive reach: "
                        f"{identity['package_name']}"
                    ),
                    description=(
                        f"'{identity['package_name']}' dominates "
                        f"{exclusive_reach} other installation instance(s) "
                        "reachable from the root."
                    ),
                    package_ids=[install_path],
                    evidence={
                        "package": identity,
                        "direct_dependency_path": [root_id, install_path],
                        "dominator": structural_metrics.immediate_dominators.get(
                            install_path
                        ),
                        "exclusive_reach": exclusive_reach,
                    },
                    source="networkx",
                )
            )

    return tuple(findings)
