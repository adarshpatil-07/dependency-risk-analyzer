from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

import networkx as nx  # type: ignore[import-untyped]

from app.parsing.lockfile import LockfilePackageEntry

ROOT_NODE_ID = ""

DependencyKind = Literal["prod", "dev", "optional", "peer", "peer_optional"]


class GraphBuildError(ValueError):
    """Raised when a parsed lockfile model violates graph-building invariants."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        install_path: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.install_path = install_path


@dataclass(frozen=True)
class GraphDiagnostic:
    """A dependency relationship or link target that could not be resolved."""

    code: str
    install_path: str
    message: str
    dependency_name: str | None = None
    dependency_type: DependencyKind | None = None
    spec: str | None = None
    candidates: tuple[str, ...] = ()


@dataclass(frozen=True)
class DependencyGraphResult:
    """Graph plus deterministic diagnostics for incomplete lockfile relations."""

    graph: nx.DiGraph
    diagnostics: tuple[GraphDiagnostic, ...]


@dataclass(frozen=True, order=True)
class Declaration:
    dependency_type: DependencyKind
    dependency_name: str
    spec: str


@dataclass(frozen=True)
class NodeContext:
    install_entry: LockfilePackageEntry
    dependency_entry: LockfilePackageEntry | None
    resolution_base_path: str
    link_target_path: str | None
