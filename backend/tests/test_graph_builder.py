from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import networkx as nx
import pytest

from app.graph import GraphBuildError, build_dependency_graph
from app.parsing.lockfile import LockfileModel, parse_lockfile

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "parsing"


def _fixture(name: str) -> bytes:
    return (FIXTURE_DIR / name).read_bytes()


def _lockfile(packages: dict[str, dict[str, Any]]) -> LockfileModel:
    return parse_lockfile(
        json.dumps(
            {
                "name": "graph-app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": packages,
            }
        )
    )


def _nodes_for_package(
    graph: nx.DiGraph,
    package_name: str,
) -> list[str]:
    return [
        node_id
        for node_id, attributes in graph.nodes(data=True)
        if attributes["package_name"] == package_name
    ]


def test_empty_project_creates_only_root_node() -> None:
    lockfile = _lockfile({"": {}})

    result = build_dependency_graph(lockfile)

    assert isinstance(result.graph, nx.DiGraph)
    assert not isinstance(result.graph, nx.MultiDiGraph)
    assert list(result.graph.nodes) == [""]
    assert list(result.graph.edges) == []
    assert result.graph.nodes[""]["is_root"] is True
    assert result.graph.nodes[""]["source"] == "unknown"
    assert result.diagnostics == ()


def test_root_with_one_direct_dependency_creates_dependent_to_dependency_edge() -> None:
    lockfile = parse_lockfile(_fixture("valid_v2_lock.json"))

    graph = build_dependency_graph(lockfile).graph

    assert graph.has_edge("", "node_modules/lodash")
    edge = graph.edges["", "node_modules/lodash"]
    assert edge["dependency_name"] == "lodash"
    assert edge["kinds"] == ("prod",)
    assert edge["range"] == "^4.17.21"
    assert edge["relationships"] == (("prod", "lodash", "^4.17.21"),)


def test_root_with_multiple_direct_dependencies_creates_all_edges() -> None:
    lockfile = parse_lockfile(_fixture("optional_dev_lock.json"))

    graph = build_dependency_graph(lockfile).graph

    assert set(graph.successors("")) == {
        "node_modules/express",
        "node_modules/fsevents",
        "node_modules/vitest",
    }
    assert graph.edges["", "node_modules/express"]["kinds"] == ("prod",)
    assert graph.edges["", "node_modules/vitest"]["kinds"] == ("dev",)
    assert graph.edges["", "node_modules/fsevents"]["kinds"] == ("optional",)
    assert graph.nodes["node_modules/vitest"]["dev"] is True
    assert graph.nodes["node_modules/fsevents"]["optional"] is True
    assert graph.nodes["node_modules/dev-opt-helper"]["dev_optional"] is True


def test_transitive_chain_uses_dependent_to_dependency_direction() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {
                "version": "1.0.0",
                "dependencies": {"b": "^2.0.0"},
            },
            "node_modules/b": {
                "version": "2.0.0",
                "dependencies": {"c": "^3.0.0"},
            },
            "node_modules/c": {"version": "3.0.0"},
        }
    )

    graph = build_dependency_graph(lockfile).graph

    assert list(graph.edges) == [
        ("", "node_modules/a"),
        ("node_modules/a", "node_modules/b"),
        ("node_modules/b", "node_modules/c"),
    ]


def test_dependency_cycles_are_preserved_without_traversal() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {
                "version": "1.0.0",
                "dependencies": {"b": "^1.0.0"},
            },
            "node_modules/b": {
                "version": "1.0.0",
                "dependencies": {"a": "^1.0.0"},
            },
        }
    )

    graph = build_dependency_graph(lockfile).graph

    assert graph.has_edge("", "node_modules/a")
    assert graph.has_edge("node_modules/a", "node_modules/b")
    assert graph.has_edge("node_modules/b", "node_modules/a")


def test_nested_dependency_is_resolved_from_nearest_installation() -> None:
    lockfile = parse_lockfile(_fixture("nested_duplicates_lock.json"))

    graph = build_dependency_graph(lockfile).graph

    assert graph.has_edge("node_modules/a", "node_modules/a/node_modules/shared")
    assert graph.has_edge("node_modules/b", "node_modules/b/node_modules/shared")
    assert graph.has_edge("", "node_modules/shared")
    assert not graph.has_edge("node_modules/a", "node_modules/shared")


def test_duplicate_name_and_version_at_distinct_paths_remain_separate_nodes() -> None:
    lockfile = parse_lockfile(_fixture("nested_duplicates_lock.json"))

    graph = build_dependency_graph(lockfile).graph
    shared_nodes = _nodes_for_package(graph, "shared")

    assert set(shared_nodes) == {
        "node_modules/a/node_modules/shared",
        "node_modules/b/node_modules/shared",
        "node_modules/shared",
    }
    assert (
        graph.nodes["node_modules/a/node_modules/shared"]["version"]
        == graph.nodes["node_modules/shared"]["version"]
    )
    assert graph.number_of_nodes() == len(set(graph.nodes))


def test_scoped_nested_dependency_resolves_by_full_declared_name() -> None:
    lockfile = _lockfile(
        {
            "": {
                "dependencies": {
                    "parent": "^1.0.0",
                    "@scope/tool": "^2.0.0",
                }
            },
            "node_modules/parent": {
                "version": "1.0.0",
                "dependencies": {"@scope/tool": "^2.0.0"},
            },
            "node_modules/@scope/tool": {"version": "2.0.0"},
            "node_modules/parent/node_modules/@scope/tool": {
                "version": "2.1.0"
            },
        }
    )

    graph = build_dependency_graph(lockfile).graph

    assert graph.has_edge(
        "node_modules/parent",
        "node_modules/parent/node_modules/@scope/tool",
    )
    assert not graph.has_edge("node_modules/parent", "node_modules/@scope/tool")


def test_same_endpoint_relationship_types_are_merged_without_losing_specs() -> None:
    lockfile = _lockfile(
        {
            "": {
                "dependencies": {"shared": "^1.0.0"},
                "peerDependencies": {"shared": "^2.0.0"},
            },
            "node_modules/shared": {"version": "1.5.0"},
        }
    )

    graph = build_dependency_graph(lockfile).graph

    assert graph.number_of_edges("", "node_modules/shared") == 1
    edge = graph.edges["", "node_modules/shared"]
    assert edge["kinds"] == ("peer", "prod")
    assert edge["ranges"] == {
        "peer": ("^2.0.0",),
        "prod": ("^1.0.0",),
    }
    assert set(edge["relationships"]) == {
        ("peer", "shared", "^2.0.0"),
        ("prod", "shared", "^1.0.0"),
    }


def test_alias_resolves_using_declared_installation_name() -> None:
    lockfile = parse_lockfile(_fixture("aliases_lock.json"))

    graph = build_dependency_graph(lockfile).graph

    assert graph.has_edge("", "node_modules/fast-json")
    assert graph.nodes["node_modules/fast-json"]["package_name"] == "real-json"
    assert graph.nodes["node_modules/fast-json"]["is_aliased"] is True
    assert graph.edges["", "node_modules/fast-json"]["dependency_name"] == (
        "fast-json"
    )


def test_workspace_link_uses_link_installation_and_target_metadata() -> None:
    lockfile = parse_lockfile(_fixture("workspace_link_lock.json"))

    result = build_dependency_graph(lockfile)
    graph = result.graph

    link_id = "node_modules/@monorepo/utils"
    assert graph.has_edge("", link_id)
    assert graph.nodes[link_id]["link"] is True
    assert graph.nodes[link_id]["linked_to"] == "packages/utils"
    assert graph.nodes[link_id]["version"] == "0.1.0"
    assert graph.nodes[link_id]["source"] == "link"
    assert graph.has_edge(link_id, "node_modules/ms")
    assert not graph.has_node("packages/utils")
    assert result.diagnostics == ()


def test_link_chain_uses_final_workspace_target_for_metadata_and_resolution() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"linked": "workspace:*"}},
            "node_modules/linked": {
                "link": True,
                "resolved": "packages/intermediate",
            },
            "packages/intermediate": {
                "link": True,
                "resolved": "packages/workspace",
            },
            "packages/workspace": {
                "name": "workspace",
                "version": "1.0.0",
                "dependencies": {"dep": "^2.0.0"},
            },
            "node_modules/dep": {"version": "2.1.0"},
        }
    )

    graph = build_dependency_graph(lockfile).graph

    link_id = "node_modules/linked"
    assert graph.nodes[link_id]["linked_to"] == "packages/workspace"
    assert graph.nodes[link_id]["version"] == "1.0.0"
    assert graph.has_edge(link_id, "node_modules/dep")
    assert not graph.has_node("packages/intermediate")
    assert not graph.has_node("packages/workspace")


def test_missing_link_target_is_reported_without_inventing_a_target_edge() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"linked": "workspace:*"}},
            "node_modules/linked": {
                "link": True,
                "resolved": "packages/missing",
            },
        }
    )

    result = build_dependency_graph(lockfile)

    assert result.graph.has_edge("", "node_modules/linked")
    assert not result.graph.has_node("packages/missing")
    assert not result.graph.has_edge("", "packages/missing")
    assert [item.code for item in result.diagnostics] == [
        "unresolved_link_target"
    ]


def test_missing_optional_dependency_is_diagnostic_not_an_edge() -> None:
    lockfile = _lockfile(
        {
            "": {"optionalDependencies": {"not-installed": "^1.0.0"}},
        }
    )

    result = build_dependency_graph(lockfile)

    assert list(result.graph.edges) == []
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "optional_dependency_missing"
    assert diagnostic.dependency_type == "optional"
    assert diagnostic.candidates == ("node_modules/not-installed",)


def test_optional_dependency_takes_precedence_when_installed() -> None:
    lockfile = _lockfile(
        {
            "": {
                "dependencies": {"shared": "^1.0.0"},
                "optionalDependencies": {"shared": "^2.0.0"},
            },
            "node_modules/shared": {"version": "2.1.0"},
        }
    )

    result = build_dependency_graph(lockfile)

    edge = result.graph.edges["", "node_modules/shared"]
    assert edge["kinds"] == ("optional",)
    assert edge["relationships"] == (("optional", "shared", "^2.0.0"),)
    assert result.diagnostics == ()


def test_optional_precedes_required_declaration_when_missing() -> None:
    lockfile = _lockfile(
        {
            "": {
                "dependencies": {"shared": "^1.0.0"},
                "optionalDependencies": {"shared": "^2.0.0"},
            },
        }
    )

    result = build_dependency_graph(lockfile)

    assert list(result.graph.edges) == []
    assert len(result.diagnostics) == 1
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "optional_dependency_missing"
    assert diagnostic.dependency_type == "optional"
    assert diagnostic.spec == "^2.0.0"


def test_peer_dependency_is_connected_only_when_installed() -> None:
    installed_lockfile = _lockfile(
        {
            "": {"peerDependencies": {"peer-lib": "^1.0.0"}},
            "node_modules/peer-lib": {"version": "1.2.0", "peer": True},
        }
    )
    missing_lockfile = _lockfile(
        {"": {"peerDependencies": {"peer-lib": "^1.0.0"}}}
    )

    installed_result = build_dependency_graph(installed_lockfile)
    missing_result = build_dependency_graph(missing_lockfile)

    assert installed_result.graph.has_edge("", "node_modules/peer-lib")
    assert installed_result.graph.nodes["node_modules/peer-lib"]["peer"] is True
    assert not missing_result.graph.has_edge("", "node_modules/peer-lib")
    assert missing_result.diagnostics[0].code == "peer_dependency_not_installed"


def test_optional_peer_metadata_is_preserved_in_relationship_type() -> None:
    lockfile = _lockfile(
        {
            "": {
                "peerDependencies": {"peer-lib": "^1.0.0"},
                "peerDependenciesMeta": {"peer-lib": {"optional": True}},
            }
        }
    )

    result = build_dependency_graph(lockfile)

    assert result.diagnostics[0].dependency_type == "peer_optional"
    assert result.diagnostics[0].code == "peer_dependency_not_installed"


def test_missing_required_dependency_is_diagnostic_without_dangling_edge() -> None:
    lockfile = parse_lockfile(_fixture("missing_entry_lock.json"))

    result = build_dependency_graph(lockfile)

    assert not result.graph.has_edge("", "node_modules/lodash")
    assert result.diagnostics[0].code == "dependency_missing"
    assert result.diagnostics[0].install_path == ""
    assert result.diagnostics[0].dependency_name == "lodash"


def test_self_dependency_is_reported_but_not_added_as_an_edge() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"self": "^1.0.0"}},
            "node_modules/self": {
                "version": "1.0.0",
                "dependencies": {"self": "^1.0.0"},
            },
        }
    )

    result = build_dependency_graph(lockfile)

    assert result.graph.has_edge("", "node_modules/self")
    assert not result.graph.has_edge("node_modules/self", "node_modules/self")
    assert any(
        item.code == "self_dependency_ignored"
        and item.install_path == "node_modules/self"
        for item in result.diagnostics
    )


def test_packages_without_dependencies_are_still_nodes() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"leaf": "^1.0.0"}},
            "node_modules/leaf": {"version": "1.0.0"},
        }
    )

    graph = build_dependency_graph(lockfile).graph

    assert graph.has_node("node_modules/leaf")
    assert graph.out_degree("node_modules/leaf") == 0


def test_disconnected_installation_fails_graph_reachability_validation() -> None:
    lockfile = _lockfile(
        {
            "": {},
            "node_modules/orphan": {"version": "1.0.0"},
        }
    )

    with pytest.raises(GraphBuildError) as exc_info:
        build_dependency_graph(lockfile)

    assert exc_info.value.code == "unreachable_installation"
    assert exc_info.value.install_path == "node_modules/orphan"


def test_construction_is_deterministic() -> None:
    lockfile = parse_lockfile(_fixture("nested_duplicates_lock.json"))

    first = build_dependency_graph(lockfile)
    second = build_dependency_graph(lockfile)

    assert list(first.graph.nodes(data=True)) == list(second.graph.nodes(data=True))
    assert list(first.graph.edges(data=True)) == list(second.graph.edges(data=True))
    assert first.diagnostics == second.diagnostics


def test_graph_metadata_does_not_mutate_parsed_input() -> None:
    lockfile = parse_lockfile(_fixture("valid_v3_lock.json"))
    before = deepcopy(lockfile.model_dump())

    result = build_dependency_graph(lockfile)
    result.graph.nodes[""]["peer_dependencies_meta"]["react"]["optional"] = False

    assert lockfile.model_dump() == before


def test_inconsistent_internal_entry_path_raises_structured_build_error() -> None:
    lockfile = _lockfile(
        {
            "": {},
            "node_modules/actual": {"version": "1.0.0"},
        }
    )
    lockfile.entries["node_modules/actual"].install_path = "node_modules/other"

    with pytest.raises(GraphBuildError) as exc_info:
        build_dependency_graph(lockfile)

    assert exc_info.value.code == "entry_path_mismatch"
    assert exc_info.value.install_path == "node_modules/actual"


def test_malformed_internal_metadata_raises_structured_build_error() -> None:
    lockfile = _lockfile(
        {
            "": {},
            "node_modules/pkg": {"version": "1.0.0"},
        }
    )
    lockfile.entries["node_modules/pkg"].metadata_notes = None

    with pytest.raises(GraphBuildError) as exc_info:
        build_dependency_graph(lockfile)

    assert exc_info.value.code == "invalid_metadata_notes"
    assert exc_info.value.install_path == "node_modules/pkg"


def test_mixed_lockfile_entry_keys_raise_structured_build_error() -> None:
    lockfile = _lockfile({"": {}, "node_modules/pkg": {"version": "1.0.0"}})
    lockfile.entries[1] = lockfile.entries["node_modules/pkg"]  # type: ignore[index]

    with pytest.raises(GraphBuildError) as exc_info:
        build_dependency_graph(lockfile)

    assert exc_info.value.code == "invalid_lockfile_entry"


def test_invalid_dependency_names_are_reported_without_path_lookup() -> None:
    lockfile = _lockfile(
        {
            "": {"dependencies": {"../outside": "^1.0.0"}},
        }
    )

    result = build_dependency_graph(lockfile)

    assert not result.graph.has_edge("", "node_modules/outside")
    assert result.diagnostics[0].code == "invalid_dependency_name"
