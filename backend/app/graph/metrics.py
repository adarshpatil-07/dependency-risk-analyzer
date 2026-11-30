"""Deterministic structural metrics for installation-instance dependency graphs."""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx  # type: ignore[import-untyped]

from app.graph.models import ROOT_NODE_ID


@dataclass(frozen=True)
class NodeStructuralMetrics:
    """Direct, transitive, rooted-depth, and dominator metrics for one install."""

    direct_dependency_count: int
    direct_dependent_count: int
    transitive_dependency_count: int
    transitive_dependent_count: int
    shortest_dependency_depth: int | None
    exclusive_reach: int | None
    via_direct: tuple[str, ...]


@dataclass(frozen=True)
class GraphStructuralMetrics:
    """Deterministic graph-wide structural metrics and installation-path evidence."""

    root_id: str
    root_found: bool
    node_metrics: dict[str, NodeStructuralMetrics]
    strongly_connected_components: tuple[tuple[str, ...], ...]
    cycle_components: tuple[tuple[str, ...], ...]
    shortest_depths: dict[str, int]
    max_dependency_depth: int | None
    longest_dependency_chain: tuple[tuple[str, ...], ...]
    longest_chain_length: int
    unreachable_installations: tuple[str, ...]
    immediate_dominators: dict[str, str]


def _component_path(
    component_id: int,
    predecessors: dict[int, int],
) -> tuple[int, ...]:
    path = [component_id]
    while component_id in predecessors:
        component_id = predecessors[component_id]
        path.append(component_id)
    path.reverse()
    return tuple(path)


def compute_graph_metrics(
    graph: nx.DiGraph,
    *,
    root_id: str = ROOT_NODE_ID,
) -> GraphStructuralMetrics:
    """Calculate dependency metrics without modifying the directed graph.

    Transitive counts use bitsets over SCC condensation, so nodes in the same
    cycle reach one another and are counted once. The longest chain is measured
    in edges between condensed SCCs; each chain step retains its member paths.
    """
    if not graph.is_directed() or graph.is_multigraph():
        raise ValueError("Structural metrics require a directed simple graph.")

    nodes = tuple(graph.nodes)
    if any(not isinstance(node, str) for node in nodes):
        raise ValueError("Dependency graph node IDs must be installation paths.")
    ordered_nodes = tuple(sorted(nodes))
    components = tuple(
        sorted(
            tuple(sorted(component))
            for component in nx.strongly_connected_components(graph)
        )
    )
    component_of = {
        node: component_id
        for component_id, component in enumerate(components)
        for node in component
    }

    if components:
        condensed = nx.condensation(
            graph,
            scc=[set(component) for component in components],
        )
    else:
        condensed = nx.DiGraph()

    topological_order = tuple(
        nx.lexicographical_topological_sort(
            condensed,
            key=lambda component_id: components[component_id],
        )
    )
    component_masks = [0] * len(components)
    node_bits = {node: 1 << index for index, node in enumerate(ordered_nodes)}
    for component_id, component in enumerate(components):
        for node in component:
            component_masks[component_id] |= node_bits[node]

    dependency_masks = list(component_masks)
    dependent_masks = [0] * len(components)
    for component_id in reversed(topological_order):
        for dependency_id in sorted(condensed.successors(component_id)):
            dependency_masks[component_id] |= dependency_masks[dependency_id]
    for component_id in topological_order:
        for dependent_dependency_id in sorted(
            condensed.successors(component_id)
        ):
            dependent_masks[dependent_dependency_id] |= (
                dependent_masks[component_id] | component_masks[component_id]
            )

    root_found = root_id in graph
    shortest_depths = (
        dict(nx.single_source_shortest_path_length(graph, root_id))
        if root_found
        else {}
    )
    unreachable = tuple(
        node for node in ordered_nodes if node not in shortest_depths
    )
    immediate_dominators = (
        dict(nx.immediate_dominators(graph, root_id)) if root_found else {}
    )
    if root_found:
        immediate_dominators[root_id] = root_id

    dominator_tree = nx.DiGraph()
    dominator_tree.add_nodes_from(sorted(immediate_dominators))
    for node, dominator in sorted(immediate_dominators.items()):
        if node != root_id:
            dominator_tree.add_edge(dominator, node)
    subtree_sizes = {node: 1 for node in immediate_dominators}
    for node in reversed(tuple(nx.topological_sort(dominator_tree))):
        for child in dominator_tree.successors(node):
            subtree_sizes[node] += subtree_sizes[child]

    direct_dependencies = (
        tuple(sorted(graph.successors(root_id))) if root_found else ()
    )
    direct_bits = {node: 1 << index for index, node in enumerate(direct_dependencies)}
    via_direct_masks = [0] * len(components)
    for node, bit in direct_bits.items():
        via_direct_masks[component_of[node]] |= bit
    for component_id in topological_order:
        for dependency_id in sorted(condensed.successors(component_id)):
            via_direct_masks[dependency_id] |= via_direct_masks[component_id]

    node_metrics: dict[str, NodeStructuralMetrics] = {}
    root_bit = node_bits.get(root_id, 0)
    for node in ordered_nodes:
        component_id = component_of[node]
        node_bit = node_bits[node]
        dependency_mask = dependency_masks[component_id]
        dependent_mask = (
            dependent_masks[component_id] | component_masks[component_id]
        )
        via_mask = via_direct_masks[component_id]
        attributed_direct: list[str] = []
        while via_mask:
            bit = via_mask & -via_mask
            attributed_direct.append(direct_dependencies[bit.bit_length() - 1])
            via_mask ^= bit

        node_metrics[node] = NodeStructuralMetrics(
            direct_dependency_count=sum(
                dependency != node for dependency in graph.successors(node)
            ),
            direct_dependent_count=sum(
                dependent != node and dependent != root_id
                for dependent in graph.predecessors(node)
            ),
            transitive_dependency_count=(dependency_mask & ~node_bit).bit_count(),
            transitive_dependent_count=(
                dependent_mask & ~node_bit & ~root_bit
            ).bit_count(),
            shortest_dependency_depth=shortest_depths.get(node),
            exclusive_reach=(
                subtree_sizes[node] - 1
                if node in subtree_sizes
                else None
            ),
            via_direct=tuple(attributed_direct) if node != root_id else (),
        )

    cycle_components = tuple(
        component
        for component in components
        if len(component) > 1 or graph.has_edge(component[0], component[0])
    )

    longest_chain: tuple[tuple[str, ...], ...] = ()
    if root_found:
        root_component = component_of[root_id]
        best_lengths: dict[int, int] = {root_component: 0}
        predecessors: dict[int, int] = {}
        for component_id in topological_order:
            if component_id not in best_lengths:
                continue
            for dependency_id in sorted(condensed.successors(component_id)):
                candidate_length = best_lengths[component_id] + 1
                previous = predecessors.get(dependency_id)
                if (
                    dependency_id not in best_lengths
                    or candidate_length > best_lengths[dependency_id]
                    or (
                        candidate_length == best_lengths[dependency_id]
                        and previous is not None
                        and tuple(
                            components[index]
                            for index in _component_path(
                                component_id,
                                predecessors,
                            )
                        )
                        < tuple(
                            components[index]
                            for index in _component_path(previous, predecessors)
                        )
                    )
                ):
                    best_lengths[dependency_id] = candidate_length
                    predecessors[dependency_id] = component_id

        longest_length = max(best_lengths.values())
        longest_component_path = min(
            (
                component_id
                for component_id, length in best_lengths.items()
                if length == longest_length
            ),
            key=lambda component_id: tuple(
                components[index]
                for index in _component_path(component_id, predecessors)
            ),
        )
        longest_chain = tuple(
            components[component_id]
            for component_id in _component_path(
                longest_component_path,
                predecessors,
            )
        )

    return GraphStructuralMetrics(
        root_id=root_id,
        root_found=root_found,
        node_metrics=node_metrics,
        strongly_connected_components=components,
        cycle_components=cycle_components,
        shortest_depths={
            node: shortest_depths[node] for node in sorted(shortest_depths)
        },
        max_dependency_depth=(
            max(shortest_depths.values()) if shortest_depths else None
        ),
        longest_dependency_chain=longest_chain,
        longest_chain_length=max(len(longest_chain) - 1, 0),
        unreachable_installations=unreachable,
        immediate_dominators={
            node: immediate_dominators[node]
            for node in sorted(immediate_dominators)
        },
    )
