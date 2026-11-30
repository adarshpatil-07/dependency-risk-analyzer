from __future__ import annotations

from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from app.graph.models import (
    Declaration,
    DependencyKind,
    GraphDiagnostic,
)
from app.parsing.lockfile import LockfilePackageEntry
from app.parsing.specs import classify_spec

_DEPENDENCY_SECTIONS: tuple[tuple[str, DependencyKind], ...] = (
    ("dependencies", "prod"),
    ("dev_dependencies", "dev"),
    ("optional_dependencies", "optional"),
    ("peer_dependencies", "peer"),
)
_KIND_ORDER = {
    "prod": 0,
    "dev": 1,
    "optional": 2,
    "peer": 3,
    "peer_optional": 4,
}


def is_installation_path(path: str) -> bool:
    return "node_modules" in path.split("/")


def _parent_package_path(path: str) -> str | None:
    """Return the next package-resolution ancestor, respecting scoped names."""
    parts = path.split("/")
    node_modules_index = max(
        (index for index, part in enumerate(parts) if part == "node_modules"),
        default=-1,
    )
    if node_modules_index >= 0:
        return "/".join(parts[:node_modules_index])

    if "/" in path:
        return path.rsplit("/", 1)[0]
    return ""


def candidate_paths(parent_path: str, dependency_name: str) -> tuple[str, ...]:
    candidates: list[str] = []
    location: str | None = parent_path
    while location is not None:
        candidate = (
            f"{location}/node_modules/{dependency_name}"
            if location
            else f"node_modules/{dependency_name}"
        )
        if candidate not in candidates:
            candidates.append(candidate)
        location = _parent_package_path(location) if location else None
    return tuple(candidates)


def resolve_link_context(
    install_path: str,
    entry: LockfilePackageEntry,
    entries: dict[str, LockfilePackageEntry],
) -> tuple[LockfilePackageEntry | None, str | None, GraphDiagnostic | None]:
    if not entry.link:
        return entry, install_path, None

    visited = {install_path}
    target_path = entry.resolved
    while target_path is not None:
        if target_path in visited:
            diagnostic = GraphDiagnostic(
                code="unresolved_link_target",
                install_path=install_path,
                dependency_name=entry.package_name,
                message=f"Link entry '{install_path}' contains a target cycle.",
                candidates=(target_path,),
            )
            return None, None, diagnostic

        target_entry = entries.get(target_path)
        if target_entry is None:
            diagnostic = GraphDiagnostic(
                code="unresolved_link_target",
                install_path=install_path,
                dependency_name=entry.package_name,
                message=(
                    f"Link entry '{install_path}' points to missing lockfile "
                    f"entry '{target_path}'."
                ),
                candidates=(target_path,),
            )
            return None, None, diagnostic

        visited.add(target_path)
        if not target_entry.link:
            return target_entry, target_path, None
        target_path = target_entry.resolved

    diagnostic = GraphDiagnostic(
        code="unresolved_link_target",
        install_path=install_path,
        dependency_name=entry.package_name,
        message=f"Link entry '{install_path}' has no resolved target.",
    )
    return None, None, diagnostic


def declarations(
    entry: LockfilePackageEntry,
    *,
    is_root: bool,
) -> tuple[Declaration, ...]:
    items: list[Declaration] = []
    for field_name, dependency_type in _DEPENDENCY_SECTIONS:
        if dependency_type == "dev" and not is_root:
            continue
        dependency_map = getattr(entry, field_name)
        for name in sorted(dependency_map):
            if dependency_type == "prod" and name in entry.optional_dependencies:
                continue
            kind = dependency_type
            if (
                dependency_type == "peer"
                and entry.peer_dependencies_meta.get(name, {}).get("optional") is True
            ):
                kind = "peer_optional"
            items.append(Declaration(kind, name, dependency_map[name]))
    return tuple(sorted(items))


def missing_relationship_diagnostic(
    install_path: str,
    declaration: Declaration,
    candidates: tuple[str, ...],
) -> GraphDiagnostic:
    if declaration.dependency_type == "optional":
        code = "optional_dependency_missing"
        message = (
            f"Optional dependency '{declaration.dependency_name}' is not installed "
            f"for '{install_path}'."
        )
    elif declaration.dependency_type in {"peer", "peer_optional"}:
        code = "peer_dependency_not_installed"
        message = (
            f"Peer dependency '{declaration.dependency_name}' is not installed "
            f"for '{install_path}'."
        )
    else:
        code = "dependency_missing"
        message = (
            f"Required dependency '{declaration.dependency_name}' is not installed "
            f"for '{install_path}'."
        )
    return GraphDiagnostic(
        code=code,
        install_path=install_path,
        dependency_name=declaration.dependency_name,
        dependency_type=declaration.dependency_type,
        spec=declaration.spec,
        candidates=candidates,
        message=message,
    )


def edge_attributes(
    relationships: set[tuple[str, str, str]],
    graph: nx.DiGraph,
    target_id: str,
) -> dict[str, Any]:
    ordered_relationships = tuple(
        sorted(
            relationships,
            key=lambda item: (_KIND_ORDER[item[0]], item[1], item[2]),
        )
    )
    kinds = tuple(sorted({item[0] for item in ordered_relationships}))
    names = tuple(sorted({item[1] for item in ordered_relationships}))
    ranges = {
        kind: tuple(
            sorted(
                {
                    spec
                    for rel_kind, _, spec in ordered_relationships
                    if rel_kind == kind
                }
            )
        )
        for kind in kinds
    }
    return {
        "dependency_name": names[0],
        "dependency_names": names,
        "kinds": kinds,
        "range": ordered_relationships[0][2],
        "ranges": ranges,
        "relationships": ordered_relationships,
        "is_alias": any(
            classify_spec(spec) == "alias"
            for _, _, spec in ordered_relationships
        )
        or bool(graph.nodes[target_id]["is_aliased"]),
        "is_link": bool(graph.nodes[target_id]["link"]),
        "link_target_path": graph.nodes[target_id]["linked_to"],
    }
