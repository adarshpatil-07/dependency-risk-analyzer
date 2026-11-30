"""Budgeted, deterministic path evidence for installation-instance graphs."""

from __future__ import annotations

from collections import deque

import networkx as nx  # type: ignore[import-untyped]

from app.graph.models import ROOT_NODE_ID

MAX_EVIDENCE_PATHS = 5
MAX_PATH_SEARCH_WORK = 20_000


class PathSearchBudgetExceeded(RuntimeError):
    """Raised when bounded path search cannot establish a complete result."""

    def __init__(
        self,
        work_budget: int,
        partial_paths: tuple[tuple[str, ...], ...],
    ) -> None:
        super().__init__(
            f"Dependency path search exhausted its {work_budget}-unit work budget."
        )
        self.work_budget = work_budget
        self.partial_paths = partial_paths


def _reconstruct_path(
    state_id: int,
    states: list[tuple[str, int | None, int]],
) -> tuple[str, ...]:
    path: list[str] = []
    while True:
        node_id, parent_id, _ = states[state_id]
        path.append(node_id)
        if parent_id is None:
            return tuple(reversed(path))
        state_id = parent_id


def find_dependency_paths(
    graph: nx.DiGraph,
    target_id: str,
    *,
    root_id: str = ROOT_NODE_ID,
    max_paths: int = MAX_EVIDENCE_PATHS,
) -> tuple[tuple[str, ...], ...]:
    """Return shortest simple paths in stable order under a fixed work budget.

    The breadth-first search charges one unit per path-state expansion and one
    per outgoing-edge inspection, including the first sorted adjacency snapshot.
    It returns at most five paths. If work runs out before the requested count
    is found or the search is exhausted, ``PathSearchBudgetExceeded`` is raised;
    any paths already found are available as ``partial_paths`` and are not
    presented as a complete result.
    """
    if not graph.is_directed() or graph.is_multigraph():
        raise ValueError("Path evidence requires a directed simple graph.")
    if max_paths < 1 or max_paths > MAX_EVIDENCE_PATHS:
        raise ValueError(f"max_paths must be between 1 and {MAX_EVIDENCE_PATHS}.")
    if any(not isinstance(node, str) for node in graph):
        raise ValueError("Dependency graph node IDs must be installation paths.")
    if root_id not in graph or target_id not in graph:
        return ()
    if root_id == target_id:
        return ((root_id,),)

    node_bits = {
        node_id: 1 << index for index, node_id in enumerate(graph.nodes)
    }
    states: list[tuple[str, int | None, int]] = [
        (root_id, None, node_bits[root_id])
    ]
    pending: deque[int] = deque([0])
    sorted_successors: dict[str, tuple[str, ...]] = {}
    found: list[tuple[str, ...]] = []
    work = 0

    def spend() -> None:
        nonlocal work
        if work >= MAX_PATH_SEARCH_WORK:
            raise PathSearchBudgetExceeded(
                MAX_PATH_SEARCH_WORK,
                tuple(found),
            )
        work += 1

    while pending:
        spend()
        state_id = pending.popleft()
        node_id, _, visited_nodes = states[state_id]

        if node_id == target_id:
            found.append(_reconstruct_path(state_id, states))
            if len(found) == max_paths:
                return tuple(found)
            continue

        successors = sorted_successors.get(node_id)
        if successors is None:
            adjacent: list[str] = []
            for successor in graph.successors(node_id):
                spend()
                adjacent.append(successor)
            successors = tuple(sorted(adjacent))
            sorted_successors[node_id] = successors

        for successor in successors:
            spend()
            successor_bit = node_bits[successor]
            if visited_nodes & successor_bit:
                continue
            states.append(
                (
                    successor,
                    state_id,
                    visited_nodes | successor_bit,
                )
            )
            pending.append(len(states) - 1)

    return tuple(found)
