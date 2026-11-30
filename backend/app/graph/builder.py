"""Build an installation-instance graph from a parsed npm lockfile.

Edges point from a dependent package to the package it requires. A DiGraph is
used because relationships sharing endpoints are merged into explicit,
deterministic edge metadata instead of being represented as parallel edges.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from app.graph.models import (
    ROOT_NODE_ID,
    DependencyGraphResult,
    GraphBuildError,
    GraphDiagnostic,
    NodeContext,
)
from app.graph.resolution import (
    candidate_paths,
    declarations,
    edge_attributes,
    is_installation_path,
    missing_relationship_diagnostic,
    resolve_link_context,
)
from app.graph.validation import validate_graph_reachability, validate_lockfile
from app.parsing.lockfile import LockfileModel
from app.parsing.specs import validate_package_name


def _node_attributes(
    lockfile: LockfileModel,
    install_path: str,
    context: NodeContext,
) -> dict[str, Any]:
    install_entry = context.install_entry
    package_entry = context.dependency_entry or install_entry
    is_root = install_path == ROOT_NODE_ID
    package_name = install_entry.package_name
    version = install_entry.version
    if is_root:
        package_name = lockfile.name or package_name
        version = lockfile.version or version
    else:
        package_name = package_entry.package_name
        version = package_entry.version

    return {
        "id": install_path,
        "package_name": package_name,
        "version": version,
        "install_path": install_path,
        "is_root": is_root,
        "resolution": "lockfile",
        "source": "unknown" if is_root else install_entry.source,
        "resolved": install_entry.resolved,
        "package_resolved": package_entry.resolved,
        "has_integrity": package_entry.has_integrity,
        "dev": install_entry.dev,
        "optional": install_entry.optional,
        "dev_optional": install_entry.dev_optional,
        "peer": install_entry.peer,
        "in_bundle": package_entry.in_bundle,
        "has_install_script": package_entry.has_install_script,
        "link": install_entry.link,
        "linked_to": context.link_target_path,
        "is_aliased": install_entry.is_aliased or package_entry.is_aliased,
        "peer_dependencies_meta": deepcopy(package_entry.peer_dependencies_meta),
        "incomplete_metadata": (
            install_entry.incomplete_metadata or package_entry.incomplete_metadata
        ),
        "metadata_notes": tuple(
            sorted(set(install_entry.metadata_notes + package_entry.metadata_notes))
        ),
    }


def _build_nodes(
    lockfile: LockfileModel,
    graph: nx.DiGraph,
) -> tuple[dict[str, NodeContext], list[GraphDiagnostic]]:
    contexts: dict[str, NodeContext] = {}
    diagnostics: list[GraphDiagnostic] = []
    entries = lockfile.entries

    for install_path in sorted(entries):
        install_entry = entries[install_path]
        if install_path != ROOT_NODE_ID and not is_installation_path(install_path):
            continue

        if install_entry.link:
            package_entry, base_path, diagnostic = resolve_link_context(
                install_path,
                install_entry,
                entries,
            )
            if diagnostic is not None:
                diagnostics.append(diagnostic)
            target_path = (
                base_path if base_path is not None else install_entry.resolved
            )
        else:
            package_entry = install_entry
            base_path = install_path
            target_path = None

        context = NodeContext(
            install_entry=install_entry,
            dependency_entry=package_entry,
            resolution_base_path=(
                base_path if base_path is not None else install_path
            ),
            link_target_path=target_path,
        )
        contexts[install_path] = context
        graph.add_node(
            install_path,
            **_node_attributes(lockfile, install_path, context),
        )

    if ROOT_NODE_ID not in graph:
        raise GraphBuildError(
            "missing_root_node",
            "Graph construction did not produce the root project node.",
        )
    return contexts, diagnostics


def build_dependency_graph(lockfile: LockfileModel) -> DependencyGraphResult:
    """Build a directed installation-instance graph from a parsed lockfile."""
    validate_lockfile(lockfile)

    graph = nx.DiGraph()
    contexts, diagnostics = _build_nodes(lockfile, graph)
    merged_relationships: dict[tuple[str, str], set[tuple[str, str, str]]] = {}

    for install_path in sorted(contexts):
        context = contexts[install_path]
        dependency_entry = context.dependency_entry
        if dependency_entry is None:
            continue

        for declaration in declarations(
            dependency_entry,
            is_root=install_path == ROOT_NODE_ID,
        ):
            if not validate_package_name(declaration.dependency_name):
                diagnostics.append(
                    GraphDiagnostic(
                        code="invalid_dependency_name",
                        install_path=install_path,
                        dependency_name=declaration.dependency_name,
                        dependency_type=declaration.dependency_type,
                        spec=declaration.spec,
                        message=(
                            f"Dependency name '{declaration.dependency_name}' "
                            f"declared by '{install_path}' is invalid."
                        ),
                    )
                )
                continue

            candidates = candidate_paths(
                context.resolution_base_path,
                declaration.dependency_name,
            )
            dependency_id = next(
                (candidate for candidate in candidates if candidate in graph),
                None,
            )
            if dependency_id is None:
                diagnostics.append(
                    missing_relationship_diagnostic(
                        install_path,
                        declaration,
                        candidates,
                    )
                )
                continue

            if dependency_id == install_path:
                diagnostics.append(
                    GraphDiagnostic(
                        code="self_dependency_ignored",
                        install_path=install_path,
                        dependency_name=declaration.dependency_name,
                        dependency_type=declaration.dependency_type,
                        spec=declaration.spec,
                        candidates=(dependency_id,),
                        message=(
                            f"Self-dependency '{declaration.dependency_name}' "
                            f"declared by '{install_path}' was not added as an edge."
                        ),
                    )
                )
                continue

            merged_relationships.setdefault(
                (install_path, dependency_id),
                set(),
            ).add(
                (
                    declaration.dependency_type,
                    declaration.dependency_name,
                    declaration.spec,
                )
            )

    for (dependent_id, dependency_id), relationships in sorted(
        merged_relationships.items()
    ):
        graph.add_edge(
            dependent_id,
            dependency_id,
            **edge_attributes(relationships, graph, dependency_id),
        )

    validate_graph_reachability(graph)
    diagnostics.sort(
        key=lambda item: (
            item.code,
            item.install_path,
            item.dependency_name or "",
            item.dependency_type or "",
            item.spec or "",
            item.candidates,
        )
    )
    return DependencyGraphResult(graph, tuple(diagnostics))
