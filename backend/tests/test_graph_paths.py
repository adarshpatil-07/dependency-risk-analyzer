from __future__ import annotations

import networkx as nx
import pytest

from app.graph import PathSearchBudgetExceeded, find_dependency_paths


def test_dependency_paths_return_deterministic_shortest_paths_first() -> None:
    graph = nx.DiGraph()
    graph.add_edges_from(
        [
            ("", "node_modules/b"),
            ("node_modules/b", "node_modules/shared"),
            ("", "node_modules/a"),
            ("node_modules/a", "node_modules/shared"),
        ]
    )
    before = (list(graph.nodes), list(graph.edges))

    paths = find_dependency_paths(graph, "node_modules/shared")

    assert paths == (
        ("", "node_modules/a", "node_modules/shared"),
        ("", "node_modules/b", "node_modules/shared"),
    )
    assert find_dependency_paths(graph, "node_modules/shared") == paths
    assert (list(graph.nodes), list(graph.edges)) == before


def test_dependency_paths_are_simple_when_the_graph_contains_cycles() -> None:
    graph = nx.DiGraph()
    graph.add_edges_from(
        [
            ("", "node_modules/a"),
            ("node_modules/a", ""),
            ("node_modules/a", "node_modules/b"),
            ("node_modules/b", "node_modules/a"),
            ("node_modules/b", "node_modules/target"),
            ("", "node_modules/target"),
        ]
    )

    paths = find_dependency_paths(graph, "node_modules/target")

    assert paths == (
        ("", "node_modules/target"),
        ("", "node_modules/a", "node_modules/b", "node_modules/target"),
    )
    assert all(len(path) == len(set(path)) for path in paths)


def test_dependency_paths_apply_the_documented_five_path_cap() -> None:
    graph = nx.DiGraph()
    for index in range(7):
        branch = f"node_modules/branch-{index}"
        graph.add_edge("", branch)
        graph.add_edge(branch, "node_modules/target")

    paths = find_dependency_paths(graph, "node_modules/target", max_paths=5)

    assert len(paths) == 5
    assert all(path[0] == "" and path[-1] == "node_modules/target" for path in paths)


def test_missing_or_unreachable_path_endpoints_return_no_evidence() -> None:
    graph = nx.DiGraph()
    graph.add_edge("", "node_modules/installed")
    graph.add_node("node_modules/orphan")

    assert find_dependency_paths(graph, "node_modules/missing") == ()
    assert find_dependency_paths(graph, "node_modules/orphan") == ()


@pytest.mark.parametrize("max_paths", [0, 6])
def test_path_limit_outside_documented_bounds_is_rejected(max_paths: int) -> None:
    with pytest.raises(ValueError, match="max_paths"):
        find_dependency_paths(nx.DiGraph(), "node_modules/pkg", max_paths=max_paths)


def test_path_search_budget_exhaustion_is_explicit_and_deterministic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph = nx.DiGraph()
    graph.add_edges_from(
        [
            ("", "node_modules/a"),
            ("", "node_modules/b"),
            ("node_modules/a", "node_modules/target"),
            ("node_modules/b", "node_modules/target"),
        ]
    )
    monkeypatch.setattr("app.graph.paths.MAX_PATH_SEARCH_WORK", 12)

    with pytest.raises(PathSearchBudgetExceeded) as first_error:
        find_dependency_paths(graph, "node_modules/target")
    with pytest.raises(PathSearchBudgetExceeded) as second_error:
        find_dependency_paths(graph, "node_modules/target")

    assert first_error.value.work_budget == 12
    assert first_error.value.partial_paths == (
        ("", "node_modules/a", "node_modules/target"),
    )
    assert second_error.value.partial_paths == first_error.value.partial_paths
