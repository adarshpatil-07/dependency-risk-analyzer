from __future__ import annotations

import asyncio
import hashlib
import logging
from collections import Counter, defaultdict, deque
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from app.core.config import settings
from app.db.database import (
    AnalysisDatabase,
    AnalysisResultStatus,
    AnalysisResultTooLarge,
)
from app.graph.builder import build_dependency_graph
from app.graph.findings import build_structural_findings
from app.graph.metrics import GraphStructuralMetrics, compute_graph_metrics
from app.graph.models import ROOT_NODE_ID, GraphDiagnostic
from app.graph.resolution import edge_attributes
from app.osv.client import OsvClient
from app.osv.models import OsvInstanceResult, OsvScanResult
from app.osv.scanner import scan_osv
from app.parsing.consistency import ConsistencyResult
from app.parsing.lockfile import LockfileModel
from app.parsing.package_json import ProjectManifest
from app.schemas.analysis import (
    AnalysisAdvisorySummary,
    AnalysisCounts,
    AnalysisDepthMetrics,
    AnalysisQualitySummary,
    AnalysisReportResponse,
    AnalysisStructuralSummary,
    AnalysisSummary,
    AnalysisTarget,
    ChokepointSummary,
    FindingRecord,
    PackageScope,
    PackageSource,
    ReportEdge,
    ReportNode,
    SeverityBucket,
)
from app.schemas.common import ErrorDetail

logger = logging.getLogger(__name__)

_SCOPES: tuple[PackageScope, ...] = ("prod", "optional", "dev")
_SOURCES: tuple[PackageSource, ...] = (
    "registry",
    "registry_other",
    "git",
    "tarball",
    "file",
    "link",
    "alias",
    "unknown",
)
_SEVERITY_BUCKETS: tuple[SeverityBucket, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "unknown",
)
_MAX_REPORT_NODES = 1000


def _apply_options(
    graph: nx.DiGraph,
    *,
    include_dev: bool,
    include_optional: bool,
) -> nx.DiGraph:
    """Filter excluded edge kinds and their now-unreachable installations."""
    filtered = graph.copy()
    for source, target, attributes in tuple(filtered.edges(data=True)):
        relationships = attributes.get("relationships", ())
        kept = {
            relationship
            for relationship in relationships
            if (include_dev or relationship[0] != "dev")
            and (
                include_optional
                or relationship[0] not in {"optional", "peer_optional"}
            )
        }
        if len(kept) == len(relationships):
            continue
        if not kept:
            filtered.remove_edge(source, target)
            continue
        filtered.edges[source, target].update(
            edge_attributes(kept, filtered, target),
        )

    reachable = {ROOT_NODE_ID, *nx.descendants(filtered, ROOT_NODE_ID)}
    filtered.remove_nodes_from(set(filtered.nodes) - reachable)
    return filtered


def _node_scopes(graph: nx.DiGraph) -> dict[str, PackageScope]:
    scopes: dict[str, set[PackageScope]] = defaultdict(set)
    pending: list[tuple[str, PackageScope]] = []
    for _, dependency_id, attributes in graph.out_edges(
        ROOT_NODE_ID,
        data=True,
    ):
        for kind in attributes["kinds"]:
            scope: PackageScope
            if kind == "dev":
                scope = "dev"
            elif kind in {"optional", "peer_optional"}:
                scope = "optional"
            else:
                scope = "prod"
            pending.append((dependency_id, scope))

    while pending:
        node_id, inherited_scope = pending.pop()
        if inherited_scope in scopes[node_id]:
            continue
        scopes[node_id].add(inherited_scope)
        for dependency_id, attributes in graph[node_id].items():
            for kind in attributes["kinds"]:
                dependency_scope = inherited_scope
                if inherited_scope == "prod" and kind in {
                    "optional",
                    "peer_optional",
                }:
                    dependency_scope = "optional"
                pending.append((dependency_id, dependency_scope))

    priority = {"prod": 0, "optional": 1, "dev": 2}
    return {
        node_id: min(node_scopes, key=priority.__getitem__)
        for node_id, node_scopes in scopes.items()
    }


def _instance_scope(
    node_id: str,
    scopes: dict[str, PackageScope],
) -> PackageScope:
    if node_id == ROOT_NODE_ID:
        return "root"
    return scopes[node_id]


def _report_nodes(
    graph: nx.DiGraph,
    metrics: GraphStructuralMetrics,
    scan: OsvScanResult,
    node_ids: set[str] | None = None,
) -> list[ReportNode]:
    scopes = _node_scopes(graph)
    osv_by_path: dict[str, OsvInstanceResult] = {
        instance.install_path: instance for instance in scan.instances
    }
    report_nodes: list[ReportNode] = []
    for node_id in sorted(graph.nodes if node_ids is None else node_ids):
        attributes = graph.nodes[node_id]
        node_metrics = metrics.node_metrics[node_id]
        depth = node_metrics.shortest_dependency_depth
        exclusive_reach = node_metrics.exclusive_reach
        if depth is None or exclusive_reach is None:
            raise RuntimeError("Reachable graph node is missing structural metrics.")
        instance = osv_by_path[node_id]
        package_name = attributes.get("package_name")
        version = attributes.get("version")
        report_nodes.append(
            ReportNode(
                id=node_id,
                name=(
                    package_name
                    if isinstance(package_name, str) and package_name
                    else None
                ),
                version=version if isinstance(version, str) and version else None,
                install_path=node_id,
                is_root=node_id == ROOT_NODE_ID,
                depth=depth,
                scope=_instance_scope(node_id, scopes),
                source=attributes["source"],
                osv_status=instance.status,
                advisory_ids=list(instance.advisory_ids),
                dependent_count=node_metrics.direct_dependent_count,
                exclusive_reach=exclusive_reach,
            ),
        )
    return report_nodes


def _report_edges(
    graph: nx.DiGraph,
    node_ids: set[str] | None = None,
) -> list[ReportEdge]:
    return [
        ReportEdge(
            source=source,
            target=target,
            kinds=list(attributes["kinds"]),
            range=attributes["range"],
        )
        for source, target, attributes in sorted(
            graph.edges(data=True),
            key=lambda edge: (edge[0], edge[1]),
        )
        if node_ids is None or (source in node_ids and target in node_ids)
    ]


def _report_node_selection(
    graph: nx.DiGraph,
    metrics: GraphStructuralMetrics,
    scan: OsvScanResult,
) -> set[str]:
    """Keep the response within the hard cap while prioritizing useful paths."""
    if len(graph) <= _MAX_REPORT_NODES:
        return set(graph.nodes)

    parent: dict[str, str | None] = {ROOT_NODE_ID: None}
    pending = deque([ROOT_NODE_ID])
    while pending:
        source = pending.popleft()
        for target in sorted(graph.successors(source)):
            if target not in parent:
                parent[target] = source
                pending.append(target)

    def path_to(target: str) -> list[str]:
        path = [target]
        while path[-1] != ROOT_NODE_ID:
            previous = parent.get(path[-1])
            if previous is None:
                return []
            path.append(previous)
        path.reverse()
        return path

    def add_path(selected: set[str], target: str) -> None:
        path = path_to(target)
        if path and len(selected | set(path)) <= _MAX_REPORT_NODES:
            selected.update(path)

    selected = {ROOT_NODE_ID}
    direct_ids = sorted(graph.successors(ROOT_NODE_ID))
    for node_id in direct_ids:
        add_path(selected, node_id)

    severity_rank = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "unknown": 4,
    }
    advisory_severity = {
        advisory.id: severity_rank[advisory.severity.bucket]
        for advisory in scan.advisories
    }
    affected = [
        instance
        for instance in scan.instances
        if instance.advisory_ids and instance.install_path in graph
    ]
    affected.sort(
        key=lambda instance: (
            min(
                advisory_severity.get(advisory_id, 4)
                for advisory_id in instance.advisory_ids
            ),
            -(metrics.node_metrics[instance.install_path].exclusive_reach or 0),
            metrics.node_metrics[instance.install_path].shortest_dependency_depth
            or 0,
            instance.install_path,
        ),
    )
    for instance in affected:
        add_path(selected, instance.install_path)

    chokepoints = sorted(
        direct_ids,
        key=lambda node_id: (
            -(metrics.node_metrics[node_id].exclusive_reach or 0),
            node_id,
        ),
    )
    for node_id in chokepoints:
        add_path(selected, node_id)

    remaining = sorted(
        (node_id for node_id in graph if node_id not in selected),
        key=lambda node_id: (
            metrics.node_metrics[node_id].shortest_dependency_depth or 0,
            -(metrics.node_metrics[node_id].exclusive_reach or 0),
            node_id,
        ),
    )
    for node_id in remaining:
        add_path(selected, node_id)
        if len(selected) == _MAX_REPORT_NODES:
            break
    return selected


def _scoped_diagnostics(
    diagnostics: tuple[GraphDiagnostic, ...],
    graph: nx.DiGraph,
    *,
    include_dev: bool,
    include_optional: bool,
) -> tuple[GraphDiagnostic, ...]:
    return tuple(
        item
        for item in diagnostics
        if item.install_path in graph
        and (include_dev or item.dependency_type != "dev")
        and (
            include_optional
            or item.dependency_type not in {"optional", "peer_optional"}
        )
    )


def _diagnostic_findings(
    diagnostics: tuple[GraphDiagnostic, ...],
) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    for diagnostic in diagnostics:
        identity = "\0".join(
            (
                diagnostic.code,
                diagnostic.install_path,
                diagnostic.dependency_type or "",
                diagnostic.dependency_name or "",
                diagnostic.spec or "",
                "\0".join(diagnostic.candidates),
            ),
        )
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]
        findings.append(
            FindingRecord(
                id=f"graph_diagnostic:{digest}",
                kind="data_quality",
                rule_id=diagnostic.code,
                confidence="meta",
                title="Dependency graph resolution diagnostic",
                description=diagnostic.message,
                package_ids=[diagnostic.install_path],
                evidence={
                    "install_path": diagnostic.install_path,
                    "dependency_name": diagnostic.dependency_name,
                    "dependency_type": diagnostic.dependency_type,
                    "spec": diagnostic.spec,
                    "candidate_paths": list(diagnostic.candidates),
                },
                source="lockfile_dependency_graph",
            ),
        )
    return findings


def _build_summary(
    *,
    manifest: ProjectManifest,
    graph: nx.DiGraph,
    metrics: GraphStructuralMetrics,
    scan: OsvScanResult,
    consistency: ConsistencyResult,
    diagnostic_count: int,
    lockfile_warning_count: int,
    checked_at: datetime,
    truncated: bool = False,
    deadline_exceeded: bool = False,
) -> AnalysisSummary:
    package_nodes = sorted(node for node in graph.nodes if node != ROOT_NODE_ID)
    scopes = _node_scopes(graph)
    counts_by_scope = Counter(scopes[node] for node in package_nodes)
    counts_by_source = Counter(
        graph.nodes[node]["source"] for node in package_nodes
    )
    direct_ids = set(graph.successors(ROOT_NODE_ID))
    name_versions: dict[str, set[str]] = defaultdict(set)
    for node in package_nodes:
        attributes = graph.nodes[node]
        name = attributes.get("package_name")
        version = attributes.get("version")
        if isinstance(name, str) and name and isinstance(version, str) and version:
            name_versions[name].add(version)

    advisories_by_bucket: Counter[SeverityBucket] = Counter(
        advisory.severity.bucket for advisory in scan.advisories
    )
    affected_identities: set[tuple[str, str]] = set()
    for instance in scan.instances:
        if instance.install_path not in graph or not instance.advisory_ids:
            continue
        package_name = graph.nodes[instance.install_path].get("package_name")
        version = graph.nodes[instance.install_path].get("version")
        if (
            isinstance(package_name, str)
            and package_name
            and isinstance(version, str)
            and version
        ):
            affected_identities.add((package_name, version))
    affected_packages = len(affected_identities)
    unchecked = sum(
        1
        for instance in scan.instances
        if instance.install_path != ROOT_NODE_ID and instance.status != "ok"
    )
    errors = sum(1 for query in scan.queries if query.status == "error")
    skipped = sum(
        1
        for instance in scan.instances
        if instance.install_path != ROOT_NODE_ID and instance.status == "skipped"
    )
    partial = bool(
        diagnostic_count
        or errors
        or skipped
        or manifest.warnings
        or lockfile_warning_count
        or truncated
        or deadline_exceeded
    )

    notes: list[str] = []
    if diagnostic_count:
        notes.append(
            f"{diagnostic_count} dependency relationship(s) could not be resolved.",
        )
    if skipped:
        notes.append(f"{skipped} installation(s) were not checked by OSV.")
    if errors:
        notes.append(f"{errors} OSV query(s) failed; advisory coverage is incomplete.")
    if manifest.warnings:
        notes.append(f"{len(manifest.warnings)} package.json warning(s) were reported.")
    if lockfile_warning_count:
        notes.append(
            f"{lockfile_warning_count} package-lock.json warning(s) were reported.",
        )
    if truncated:
        notes.append(
            f"The report graph was limited to {_MAX_REPORT_NODES} nodes; "
            "summary metrics cover the full analyzed graph.",
        )
    if deadline_exceeded:
        notes.append("The analysis time limit was reached; coverage may be incomplete.")
    consistency_warning_count = sum(
        1 for finding in consistency.findings if finding.severity == "warning"
    )
    if consistency_warning_count:
        notes.append(
            f"{consistency_warning_count} manifest/lockfile consistency warning(s) "
            "were reported.",
        )
    chokepoints: list[tuple[int, str]] = []
    for node in sorted(direct_ids):
        exclusive_reach = metrics.node_metrics[node].exclusive_reach
        if exclusive_reach is not None and exclusive_reach > 0:
            chokepoints.append((exclusive_reach, node))
    chokepoints.sort(
        key=lambda item: (
            -item[0],
            graph.nodes[item[1]]["package_name"],
            item[1],
        ),
    )
    max_depth = metrics.max_dependency_depth
    if max_depth is None:
        raise RuntimeError("A rooted dependency graph is missing its maximum depth.")

    return AnalysisSummary(
        target=AnalysisTarget(
            kind="project",
            name=manifest.name
            or graph.nodes[ROOT_NODE_ID].get("package_name")
            or None,
            version=manifest.version
            or graph.nodes[ROOT_NODE_ID].get("version")
            or None,
        ),
        resolution_mode="lockfile",
        generated_at=checked_at,
        osv_checked_at=checked_at,
        counts=AnalysisCounts(
            nodes=len(package_nodes),
            direct=len(direct_ids),
            transitive=len(package_nodes) - len(direct_ids),
            by_scope={scope: counts_by_scope[scope] for scope in _SCOPES},
            by_source={source: counts_by_source[source] for source in _SOURCES},
        ),
        depth=AnalysisDepthMetrics(
            max=max_depth,
            longest_chain=metrics.longest_chain_length,
        ),
        advisories=AnalysisAdvisorySummary(
            packages_affected=affected_packages,
            total=len(scan.advisories),
            by_bucket={
                bucket: advisories_by_bucket[bucket]
                for bucket in _SEVERITY_BUCKETS
            },
            malicious=sum(1 for advisory in scan.advisories if advisory.malicious),
        ),
        structural=AnalysisStructuralSummary(
            duplicate_names=sum(
                1 for versions in name_versions.values() if len(versions) > 1
            ),
            cycles=len(metrics.cycle_components),
            top_chokepoints=[
                ChokepointSummary(id=node, exclusive_reach=int(reach or 0))
                for reach, node in chokepoints[:5]
            ],
        ),
        quality=AnalysisQualitySummary(
            partial=partial,
            truncated=truncated,
            limits_hit=(
                (["max_report_nodes"] if truncated else [])
                + (["analysis_timeout"] if deadline_exceeded else [])
            ),
            osv_unchecked=unchecked,
            notes=notes,
        ),
    )


def _persisted_metadata(
    *,
    metrics: GraphStructuralMetrics,
    diagnostics: tuple[Any, ...],
    scan: OsvScanResult,
    options: dict[str, bool],
    consistency: ConsistencyResult,
) -> dict[str, Any]:
    return {
        "metrics": asdict(metrics),
        "graph_diagnostics": [asdict(item) for item in diagnostics],
        "osv_queries": [asdict(query) for query in scan.queries],
        "osv_instances": [asdict(instance) for instance in scan.instances],
        "consistency_findings": [
            finding.model_dump(mode="json") for finding in consistency.findings
        ],
        "options": options,
    }


def _consistency_findings(
    consistency: ConsistencyResult,
) -> list[FindingRecord]:
    return [
        FindingRecord(
            id=(
                f"manifest_lockfile:{finding.code}:"
                f"{finding.section or 'project'}:{finding.package_name or 'root'}"
            ),
            kind="data_quality",
            rule_id=finding.code,
            confidence="meta",
            title="Manifest and lockfile consistency observation",
            description=finding.message,
            evidence={
                "severity": finding.severity,
                "package_name": finding.package_name,
                "section": finding.section,
            },
            source="package_json_lockfile_consistency",
        )
        for finding in consistency.findings
        if finding.severity != "error"
    ]


async def run_analysis_job(
    *,
    analysis_id: str,
    manifest: ProjectManifest,
    lockfile: LockfileModel,
    consistency: ConsistencyResult,
    include_dev: bool,
    include_optional: bool,
    database: AnalysisDatabase,
    semaphore: asyncio.Semaphore,
    deadline: float | None = None,
) -> None:
    """Run the lockfile analysis and atomically persist its completed snapshot."""
    loop = asyncio.get_running_loop()
    job_deadline = deadline or (loop.time() + settings.analysis_timeout_s)
    acquired = False
    try:
        remaining = job_deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError
        await asyncio.wait_for(semaphore.acquire(), timeout=remaining)
        acquired = True
        while not database.try_start_analysis(
            analysis_id,
            phase="resolving",
            max_running=settings.max_running_analyses,
        ):
            remaining = job_deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError
            await asyncio.sleep(min(0.05, remaining))

        built = build_dependency_graph(lockfile)
        graph = _apply_options(
            built.graph,
            include_dev=include_dev,
            include_optional=include_optional,
        )
        metrics = compute_graph_metrics(graph)
        findings = build_structural_findings(graph, metrics=metrics)
        findings = (*findings, *_consistency_findings(consistency))
        scoped_diagnostics = _scoped_diagnostics(
            built.diagnostics,
            graph,
            include_dev=include_dev,
            include_optional=include_optional,
        )
        findings = (*findings, *_diagnostic_findings(scoped_diagnostics))

        database.set_phase(analysis_id, "advisories")
        async with OsvClient() as client:
            scan = await scan_osv(graph, client, deadline=job_deadline)

        database.set_phase(analysis_id, "analyzing")
        checked_at = datetime.now(UTC)
        selected_nodes = _report_node_selection(graph, metrics, scan)
        truncated = len(selected_nodes) < len(graph)
        report_nodes = _report_nodes(graph, metrics, scan, selected_nodes)
        incomplete_diagnostics = tuple(
            item
            for item in scoped_diagnostics
            if item.code
            not in {
                "optional_dependency_missing",
                "peer_dependency_not_installed",
            }
        )
        deadline_exceeded = (
            loop.time() >= job_deadline
            or any(
                query.error_code == "analysis_timeout"
                for query in scan.queries
            )
        )
        report = AnalysisReportResponse(
            analysis_id=analysis_id,
            summary=_build_summary(
                manifest=manifest,
                graph=graph,
                metrics=metrics,
                scan=scan,
                consistency=consistency,
                diagnostic_count=len(incomplete_diagnostics),
                lockfile_warning_count=len(lockfile.warnings),
                checked_at=checked_at,
                truncated=truncated,
                deadline_exceeded=deadline_exceeded,
            ),
            nodes=report_nodes,
            edges=_report_edges(graph, selected_nodes),
            advisories=list(scan.advisories),
            findings=list(findings),
        )
        final_status: AnalysisResultStatus = (
            "partial" if report.summary.quality.partial else "done"
        )
        database.complete_analysis(
            analysis_id=analysis_id,
            status=final_status,
            report=report,
            metadata=_persisted_metadata(
                metrics=metrics,
                diagnostics=scoped_diagnostics,
                scan=scan,
                options={
                    "include_dev": include_dev,
                    "include_optional": include_optional,
                },
                consistency=consistency,
            ),
        )
    except asyncio.CancelledError:
        _persist_job_failure(
            database,
            analysis_id,
            ErrorDetail(
                code="analysis_cancelled",
                message="The analysis was interrupted before completion.",
            ),
        )
        raise
    except TimeoutError:
        _persist_job_failure(
            database,
            analysis_id,
            ErrorDetail(
                code="analysis_timeout",
                message=(
                    "The analysis exceeded its time limit before resolution "
                    "completed."
                ),
            ),
        )
    except Exception as error:
        logger.error(
            "Analysis %s failed during processing (%s).",
            analysis_id,
            type(error).__name__,
        )
        failure = (
            ErrorDetail(
                code="analysis_result_too_large",
                message="The serialized analysis result exceeded the 15 MiB limit.",
            )
            if isinstance(error, AnalysisResultTooLarge)
            else ErrorDetail(
                code="analysis_failed",
                message="The analysis could not be completed.",
            )
        )
        _persist_job_failure(database, analysis_id, failure)
    finally:
        if acquired:
            semaphore.release()


def _persist_job_failure(
    database: AnalysisDatabase,
    analysis_id: str,
    error: ErrorDetail,
) -> None:
    try:
        database.fail_analysis(analysis_id, error)
    except Exception as persistence_error:
        logger.error(
            "Could not persist failure for analysis %s (%s).",
            analysis_id,
            type(persistence_error).__name__,
        )
