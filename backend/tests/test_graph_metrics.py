from __future__ import annotations

from copy import deepcopy
from random import Random

import networkx as nx

from app.graph import compute_graph_metrics

ROOT = ""


def _graph(edges: list[tuple[str, str]]) -> nx.DiGraph:
    graph = nx.DiGraph()
    nodes = {ROOT}
    for source, target in edges:
        nodes.add(source)
        nodes.add(target)
    for node in sorted(nodes):
        graph.add_node(
            node,
            package_name="application" if node == ROOT else node.rsplit("/", 1)[-1],
            version="1.0.0" if node != ROOT else None,
            is_root=node == ROOT,
        )
    graph.add_edges_from(edges)
    return graph


def test_empty_graph_has_no_rooted_metrics() -> None:
    metrics = compute_graph_metrics(nx.DiGraph())

    assert metrics.root_found is False
    assert metrics.node_metrics == {}
    assert metrics.shortest_depths == {}
    assert metrics.max_dependency_depth is None
    assert metrics.longest_dependency_chain == ()
    assert metrics.longest_chain_length == 0
    assert metrics.unreachable_installations == ()


def test_graph_without_root_reports_all_nodes_as_unreachable() -> None:
    graph = nx.DiGraph()
    graph.add_edge("node_modules/a", "node_modules/b")

    metrics = compute_graph_metrics(graph)

    assert metrics.root_found is False
    assert metrics.shortest_depths == {}
    assert metrics.max_dependency_depth is None
    assert metrics.unreachable_installations == (
        "node_modules/a",
        "node_modules/b",
    )
    assert metrics.node_metrics["node_modules/a"].exclusive_reach is None


def test_root_only_graph_has_zero_depth_and_no_dependencies() -> None:
    graph = _graph([])

    metrics = compute_graph_metrics(graph)

    assert metrics.node_metrics[ROOT].direct_dependency_count == 0
    assert metrics.node_metrics[ROOT].direct_dependent_count == 0
    assert metrics.node_metrics[ROOT].transitive_dependency_count == 0
    assert metrics.node_metrics[ROOT].transitive_dependent_count == 0
    assert metrics.node_metrics[ROOT].shortest_dependency_depth == 0
    assert metrics.node_metrics[ROOT].exclusive_reach == 0
    assert metrics.max_dependency_depth == 0
    assert metrics.longest_dependency_chain == ((ROOT,),)
    assert metrics.longest_chain_length == 0


def test_chain_counts_depth_and_longest_dependency_chain() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/a"),
            ("node_modules/a", "node_modules/b"),
            ("node_modules/b", "node_modules/c"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.node_metrics[ROOT].direct_dependency_count == 1
    assert metrics.node_metrics["node_modules/a"].direct_dependent_count == 0
    assert metrics.node_metrics[ROOT].transitive_dependency_count == 3
    assert metrics.node_metrics["node_modules/c"].transitive_dependent_count == 2
    assert metrics.shortest_depths == {
        ROOT: 0,
        "node_modules/a": 1,
        "node_modules/b": 2,
        "node_modules/c": 3,
    }
    assert metrics.max_dependency_depth == 3
    assert metrics.longest_dependency_chain == (
        (ROOT,),
        ("node_modules/a",),
        ("node_modules/b",),
        ("node_modules/c",),
    )
    assert metrics.longest_chain_length == 3


def test_dependent_counts_exclude_the_project_root() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/a"),
            ("node_modules/a", "node_modules/b"),
            ("node_modules/b", "node_modules/c"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.node_metrics["node_modules/a"].direct_dependent_count == 0
    assert metrics.node_metrics["node_modules/a"].transitive_dependent_count == 0
    assert metrics.node_metrics["node_modules/b"].direct_dependent_count == 1
    assert metrics.node_metrics["node_modules/b"].transitive_dependent_count == 1
    assert metrics.node_metrics["node_modules/c"].direct_dependent_count == 1
    assert metrics.node_metrics["node_modules/c"].transitive_dependent_count == 2


def test_shared_dependency_counts_only_package_dependents() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/a"),
            (ROOT, "node_modules/b"),
            ("node_modules/a", "node_modules/shared"),
            ("node_modules/b", "node_modules/shared"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.node_metrics["node_modules/shared"].direct_dependent_count == 2
    assert metrics.node_metrics["node_modules/shared"].transitive_dependent_count == 2


def test_multiple_paths_use_shortest_depth_and_deterministic_longest_chain() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/b"),
            ("node_modules/b", "node_modules/shared"),
            (ROOT, "node_modules/a"),
            ("node_modules/a", "node_modules/shared"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.shortest_depths["node_modules/shared"] == 2
    assert metrics.longest_chain_length == 2
    assert metrics.longest_dependency_chain == (
        (ROOT,),
        ("node_modules/a",),
        ("node_modules/shared",),
    )
    assert metrics.node_metrics["node_modules/shared"].via_direct == (
        "node_modules/a",
        "node_modules/b",
    )


def test_scc_condensation_handles_cycles_and_self_loops() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/a"),
            ("node_modules/a", "node_modules/b"),
            ("node_modules/b", "node_modules/a"),
            ("node_modules/b", "node_modules/c"),
            ("node_modules/orphan", "node_modules/orphan"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.cycle_components == (
        ("node_modules/a", "node_modules/b"),
        ("node_modules/orphan",),
    )
    assert metrics.node_metrics["node_modules/a"].transitive_dependency_count == 2
    assert metrics.node_metrics["node_modules/b"].transitive_dependency_count == 2
    assert metrics.node_metrics["node_modules/a"].direct_dependent_count == 1
    assert metrics.node_metrics["node_modules/a"].transitive_dependent_count == 1
    assert metrics.node_metrics["node_modules/b"].transitive_dependent_count == 1
    assert metrics.node_metrics["node_modules/c"].direct_dependent_count == 1
    assert metrics.node_metrics["node_modules/c"].transitive_dependent_count == 2
    assert metrics.node_metrics["node_modules/orphan"].direct_dependency_count == 0
    assert metrics.node_metrics["node_modules/orphan"].direct_dependent_count == 0
    assert metrics.shortest_depths["node_modules/b"] == 2
    assert metrics.shortest_depths["node_modules/c"] == 3
    assert metrics.longest_dependency_chain == (
        (ROOT,),
        ("node_modules/a", "node_modules/b"),
        ("node_modules/c",),
    )
    assert metrics.longest_chain_length == 2
    assert metrics.node_metrics["node_modules/orphan"].shortest_dependency_depth is None


def test_dominators_exclusive_reach_and_direct_attribution() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/gate"),
            ("node_modules/gate", "node_modules/leaf"),
            (ROOT, "node_modules/other"),
            ("node_modules/other", "node_modules/leaf"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.immediate_dominators == {
        ROOT: ROOT,
        "node_modules/gate": ROOT,
        "node_modules/leaf": ROOT,
        "node_modules/other": ROOT,
    }
    assert metrics.node_metrics[ROOT].exclusive_reach == 3
    assert metrics.node_metrics["node_modules/gate"].exclusive_reach == 0
    assert metrics.node_metrics["node_modules/leaf"].exclusive_reach == 0
    assert metrics.node_metrics["node_modules/leaf"].via_direct == (
        "node_modules/gate",
        "node_modules/other",
    )


def test_dominator_subtree_sizes_match_removal_reachability() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/a"),
            (ROOT, "node_modules/b"),
            ("node_modules/a", "node_modules/c"),
            ("node_modules/b", "node_modules/c"),
            ("node_modules/c", "node_modules/d"),
            ("node_modules/d", "node_modules/c"),
        ]
    )
    metrics = compute_graph_metrics(graph)
    reachable = {ROOT, *nx.descendants(graph, ROOT)}

    for node in reachable:
        without_node = graph.copy()
        if node in without_node:
            without_node.remove_node(node)
        still_reachable = (
            {ROOT, *nx.descendants(without_node, ROOT)}
            if ROOT in without_node
            else set()
        )
        expected = len((reachable - {ROOT, node}) - still_reachable)
        assert metrics.node_metrics[node].exclusive_reach == expected


def _seeded_rooted_graph(seed: int) -> nx.DiGraph:
    random = Random(seed)  # noqa: S311
    graph = nx.DiGraph()
    nodes = [
        ROOT,
        "node_modules/a",
        "node_modules/b",
        "node_modules/shared",
        "node_modules/cycle-a",
        "node_modules/cycle-b",
        "node_modules/tail",
    ]
    graph.add_nodes_from(nodes)
    graph.add_edges_from(
        [
            (ROOT, "node_modules/a"),
            (ROOT, "node_modules/b"),
            ("node_modules/a", "node_modules/shared"),
            ("node_modules/b", "node_modules/shared"),
            ("node_modules/shared", "node_modules/cycle-a"),
            ("node_modules/cycle-a", "node_modules/cycle-b"),
            ("node_modules/cycle-b", "node_modules/cycle-a"),
            ("node_modules/cycle-b", "node_modules/tail"),
        ]
    )
    for index in range(4 + random.randrange(3)):
        node = f"node_modules/generated-{index}"
        parent = random.choice(nodes)
        graph.add_edge(parent, node)
        nodes.append(node)
    for source in nodes:
        for target in nodes:
            if source != target and random.random() < 0.12:
                graph.add_edge(source, target)
    return graph


def test_seeded_rooted_graph_dominators_match_brute_force_reachability() -> None:
    for seed in (17, 103, 2029, 9001, 42):
        graph = _seeded_rooted_graph(seed)
        reachable = {ROOT, *nx.descendants(graph, ROOT)}
        assert reachable == set(graph.nodes)

        metrics = compute_graph_metrics(graph)

        for node in sorted(reachable):
            without_node = graph.copy()
            without_node.remove_node(node)
            still_reachable = (
                {ROOT, *nx.descendants(without_node, ROOT)}
                if ROOT in without_node
                else set()
            )
            expected = len((reachable - {node}) - still_reachable)
            assert metrics.node_metrics[node].exclusive_reach == expected


def test_disconnected_nodes_keep_local_counts_but_have_no_root_depth() -> None:
    graph = _graph(
        [
            (ROOT, "node_modules/installed"),
            ("node_modules/island", "node_modules/island-dep"),
        ]
    )

    metrics = compute_graph_metrics(graph)

    assert metrics.unreachable_installations == (
        "node_modules/island",
        "node_modules/island-dep",
    )
    assert metrics.node_metrics["node_modules/island"].shortest_dependency_depth is None
    assert metrics.node_metrics["node_modules/island"].exclusive_reach is None
    assert metrics.node_metrics["node_modules/island"].transitive_dependency_count == 1
    assert metrics.node_metrics[
        "node_modules/island-dep"
    ].transitive_dependent_count == 1


def test_metrics_are_deterministic_and_do_not_mutate_graph() -> None:
    edges = [
        (ROOT, "node_modules/b"),
        (ROOT, "node_modules/a"),
        ("node_modules/a", "node_modules/c"),
        ("node_modules/b", "node_modules/c"),
    ]
    first_graph = _graph(edges)
    second_graph = _graph(list(reversed(edges)))
    before = (
        deepcopy(list(first_graph.nodes(data=True))),
        deepcopy(list(first_graph.edges(data=True))),
    )

    first = compute_graph_metrics(first_graph)
    second = compute_graph_metrics(second_graph)

    assert first == second
    assert (
        list(first_graph.nodes(data=True)),
        list(first_graph.edges(data=True)),
    ) == before


def test_metrics_scale_to_a_five_thousand_node_chain() -> None:
    graph = nx.DiGraph()
    graph.add_node(ROOT)
    previous = ROOT
    for index in range(4_999):
        node = f"node_modules/pkg-{index:04d}"
        graph.add_edge(previous, node)
        previous = node

    metrics = compute_graph_metrics(graph)

    assert len(metrics.node_metrics) == 5_000
    assert metrics.max_dependency_depth == 4_999
    assert metrics.longest_chain_length == 4_999
    assert metrics.node_metrics[ROOT].exclusive_reach == 4_999
