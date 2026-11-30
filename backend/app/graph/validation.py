from __future__ import annotations

import networkx as nx  # type: ignore[import-untyped]

from app.graph.models import ROOT_NODE_ID, GraphBuildError
from app.parsing.lockfile import LockfileModel, LockfilePackageEntry

_DEPENDENCY_SECTIONS = (
    "dependencies",
    "dev_dependencies",
    "optional_dependencies",
    "peer_dependencies",
)


def validate_lockfile(lockfile: LockfileModel) -> None:
    if not isinstance(lockfile, LockfileModel) or not isinstance(
        lockfile.entries, dict
    ):
        raise GraphBuildError(
            "invalid_lockfile_model",
            "Graph construction requires a parsed LockfileModel.",
        )
    if any(
        value is not None and not isinstance(value, str)
        for value in (lockfile.name, lockfile.version)
    ):
        raise GraphBuildError(
            "invalid_lockfile_model",
            "Lockfile root name and version must be strings when present.",
        )
    if ROOT_NODE_ID not in lockfile.entries:
        raise GraphBuildError(
            "missing_root_entry",
            "Parsed lockfile is missing its root package entry.",
        )
    if any(not isinstance(path, str) for path in lockfile.entries):
        raise GraphBuildError(
            "invalid_lockfile_entry",
            "Lockfile entry keys must be strings.",
        )

    for path in sorted(lockfile.entries):
        entry = lockfile.entries[path]
        if not isinstance(entry, LockfilePackageEntry):
            raise GraphBuildError(
                "invalid_lockfile_entry",
                "Lockfile entries must map string paths to package entries.",
                install_path=path,
            )
        if not isinstance(entry.install_path, str):
            raise GraphBuildError(
                "invalid_install_path",
                f"Lockfile entry '{path}' has a non-string installation path.",
                install_path=path,
            )
        if not isinstance(entry.package_name, str):
            raise GraphBuildError(
                "invalid_lockfile_entry",
                f"Lockfile entry '{path}' has invalid identity metadata.",
                install_path=path,
            )
        if entry.version is not None and not isinstance(entry.version, str):
            raise GraphBuildError(
                "invalid_lockfile_entry",
                f"Lockfile entry '{path}' has a non-string version.",
                install_path=path,
            )
        if entry.resolved is not None and not isinstance(entry.resolved, str):
            raise GraphBuildError(
                "invalid_lockfile_entry",
                f"Lockfile entry '{path}' has invalid link metadata.",
                install_path=path,
            )
        boolean_fields = (
            "is_root",
            "has_integrity",
            "link",
            "dev",
            "optional",
            "dev_optional",
            "in_bundle",
            "has_install_script",
            "peer",
            "is_aliased",
            "incomplete_metadata",
        )
        if any(not isinstance(getattr(entry, field), bool) for field in boolean_fields):
            raise GraphBuildError(
                "invalid_lockfile_entry",
                f"Lockfile entry '{path}' has invalid boolean metadata.",
                install_path=path,
            )
        if not isinstance(entry.metadata_notes, list) or any(
            not isinstance(note, str) for note in entry.metadata_notes
        ):
            raise GraphBuildError(
                "invalid_metadata_notes",
                f"Lockfile entry '{path}' has invalid metadata notes.",
                install_path=path,
            )
        validate_install_path(path)
        if entry.install_path != path:
            raise GraphBuildError(
                "entry_path_mismatch",
                f"Lockfile key '{path}' does not match entry path "
                f"'{entry.install_path}'.",
                install_path=path,
            )
        if entry.is_root != (path == ROOT_NODE_ID):
            raise GraphBuildError(
                "invalid_root_flag",
                f"Lockfile entry '{path}' has an inconsistent root flag.",
                install_path=path,
            )

        for field_name in _DEPENDENCY_SECTIONS:
            dependency_map = getattr(entry, field_name)
            if not isinstance(dependency_map, dict) or any(
                not isinstance(name, str) or not isinstance(spec, str)
                for name, spec in dependency_map.items()
            ):
                raise GraphBuildError(
                    "invalid_dependency_map",
                    f"Lockfile entry '{path}' has an invalid "
                    f"'{field_name}' map.",
                    install_path=path,
                )
        if not isinstance(entry.peer_dependencies_meta, dict) or any(
            not isinstance(name, str) or not isinstance(metadata, dict)
            for name, metadata in entry.peer_dependencies_meta.items()
        ):
            raise GraphBuildError(
                "invalid_peer_metadata",
                f"Lockfile entry '{path}' has invalid peer dependency metadata.",
                install_path=path,
            )


def validate_graph_reachability(
    graph: nx.DiGraph,
    *,
    root_id: str = ROOT_NODE_ID,
) -> None:
    """Reject built graphs containing installations unreachable from the root."""
    if root_id not in graph:
        raise GraphBuildError(
            "missing_root_node",
            "Graph construction did not produce the root project node.",
        )

    reachable = {root_id, *nx.descendants(graph, root_id)}
    unreachable = sorted(set(graph.nodes) - reachable)
    if unreachable:
        first_path = unreachable[0]
        raise GraphBuildError(
            "unreachable_installation",
            (
                f"Graph contains {len(unreachable)} installation instance(s) "
                f"unreachable from root '{root_id}'; first is '{first_path}'."
            ),
            install_path=first_path,
        )


def validate_install_path(path: str) -> None:
    if not path:
        return
    if path.startswith("/") or "\\" in path:
        raise GraphBuildError(
            "invalid_install_path",
            f"Lockfile installation path '{path}' is not a root-relative npm path.",
            install_path=path,
        )

    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise GraphBuildError(
            "invalid_install_path",
            f"Lockfile installation path '{path}' contains an invalid segment.",
            install_path=path,
        )

    for index, part in enumerate(parts):
        if part != "node_modules":
            continue
        if index + 1 >= len(parts):
            raise GraphBuildError(
                "invalid_install_path",
                f"Lockfile installation path '{path}' has no package after "
                "'node_modules'.",
                install_path=path,
            )
        if parts[index + 1].startswith("@") and index + 2 >= len(parts):
            raise GraphBuildError(
                "invalid_install_path",
                f"Lockfile installation path '{path}' has an incomplete scope.",
                install_path=path,
            )
