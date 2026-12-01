from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlparse

import networkx as nx  # type: ignore[import-untyped]

from app.core.config import settings
from app.osv.client import OsvClient, OsvClientError
from app.osv.models import (
    OsvInstanceResult,
    OsvPackageIdentity,
    OsvQueryResult,
    OsvScanResult,
)
from app.osv.normalization import (
    normalize_vulnerabilities,
)
from app.osv.severity import severity_sort_key
from app.osv.versions import is_valid_resolved_version
from app.parsing.specs import validate_package_name
from app.schemas.analysis import (
    AdvisoryRecord,
    AdvisoryReference,
    AdvisorySeverity,
)


def _skip_reason(
    node_id: str,
    attributes: dict[str, Any],
) -> str | None:
    if node_id == "" or attributes.get("is_root") is True:
        return "project_root"

    package_name = attributes.get("package_name")
    if not isinstance(package_name, str) or not package_name:
        return "missing_package_name"
    if not validate_package_name(package_name):
        return "invalid_package_name"

    version = attributes.get("version")
    if version is None or version == "":
        return "missing_resolved_version"
    if not isinstance(version, str) or not is_valid_resolved_version(version):
        return "invalid_resolved_version"

    source = attributes.get("source")
    if source == "registry":
        return None
    if source == "alias":
        if attributes.get("is_aliased") is True and _uses_official_npm_registry(
            attributes.get("package_resolved")
        ):
            return None
        return "alias_identity_unresolved"
    skip_reasons = {
        "git": "git_dependency",
        "file": "file_dependency",
        "link": "local_link_dependency",
        "tarball": "tarball_dependency",
        "registry_other": "non_npm_registry",
        "unknown": "unknown_source",
    }
    if isinstance(source, str):
        return skip_reasons.get(source, "unsupported_source")
    return "unknown_source"


def _uses_official_npm_registry(resolved: Any) -> bool:
    if not isinstance(resolved, str):
        return False
    try:
        parsed = urlparse(resolved)
        return (
            parsed.scheme == "https"
            and parsed.hostname == "registry.npmjs.org"
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
        )
    except ValueError:
        return False


async def scan_osv(
    graph: nx.DiGraph,
    client: OsvClient,
    *,
    concurrency: int = settings.osv_concurrency,
    deadline: float | None = None,
) -> OsvScanResult:
    """Query each eligible npm identity once and map results to all instances."""
    if not isinstance(graph, nx.DiGraph):
        raise TypeError("OSV scanning requires a NetworkX DiGraph.")
    if isinstance(graph, nx.MultiDiGraph):
        raise TypeError("OSV scanning does not support a MultiDiGraph.")
    if concurrency < 1 or concurrency > 12:
        raise ValueError("OSV concurrency must be between one and twelve.")

    instance_metadata: dict[str, tuple[str | None, str | None]] = {}
    eligible_paths: dict[OsvPackageIdentity, list[str]] = {}
    skipped_instances: list[OsvInstanceResult] = []

    for raw_node_id, raw_attributes in graph.nodes(data=True):
        if not isinstance(raw_node_id, str) or not isinstance(raw_attributes, dict):
            raise ValueError("Graph nodes must have string IDs and attribute maps.")
        attributes = dict(raw_attributes)
        package_name = attributes.get("package_name")
        version = attributes.get("version")
        package_name_value = package_name if isinstance(package_name, str) else None
        version_value = version if isinstance(version, str) else None
        instance_metadata[raw_node_id] = (package_name_value, version_value)

        reason = _skip_reason(raw_node_id, attributes)
        if reason is not None:
            skipped_instances.append(
                OsvInstanceResult(
                    install_path=raw_node_id,
                    package_name=package_name_value,
                    version=version_value,
                    status="skipped",
                    skip_reason=reason,
                )
            )
            continue

        if not isinstance(package_name, str) or not isinstance(version, str):
            raise RuntimeError("Eligible OSV identity metadata was not validated.")
        identity = OsvPackageIdentity(
            ecosystem="npm",
            package_name=package_name,
            version=version,
        )
        eligible_paths.setdefault(identity, []).append(raw_node_id)

    identities = sorted(eligible_paths)
    query_results: dict[OsvPackageIdentity, OsvQueryResult] = {}
    advisory_records: dict[str, AdvisoryRecord] = {}
    advisory_package_names: dict[str, set[str]] = {}
    advisory_severity_conflicts: set[str] = set()
    next_identity = iter(identities)

    async def worker() -> None:
        while True:
            try:
                identity = next(next_identity)
            except StopIteration:
                return

            install_paths = tuple(sorted(eligible_paths[identity]))
            query_advisories: dict[str, AdvisoryRecord] = {}
            vulnerability_records_returned = 0
            withdrawn_records_excluded = 0
            error_code: str | None = None
            if deadline is not None and asyncio.get_running_loop().time() >= deadline:
                error_code = "analysis_timeout"
            else:
                try:
                    async with asyncio.timeout_at(deadline):
                        async for page in client.query_pages(identity):
                            vulnerability_records_returned += len(page)
                            normalized, malformed_count, withdrawn_count = (
                                normalize_vulnerabilities(
                                    page,
                                    package_name=identity.package_name,
                                    installed_version=identity.version,
                                )
                            )
                            withdrawn_records_excluded += withdrawn_count
                            if malformed_count:
                                error_code = error_code or "malformed_vulnerability"
                            for advisory in normalized:
                                existing_query_advisory = query_advisories.get(
                                    advisory.id,
                                )
                                query_advisories[advisory.id] = (
                                    advisory
                                    if existing_query_advisory is None
                                    else _merge_scan_advisories(
                                        existing_query_advisory,
                                        advisory,
                                    )
                                )
                except TimeoutError:
                    error_code = error_code or (
                        "analysis_timeout"
                        if deadline is not None
                        and asyncio.get_running_loop().time() >= deadline
                        else "timeout"
                    )
                except OsvClientError as error:
                    error_code = error_code or error.code

            for advisory in query_advisories.values():
                package_names = advisory_package_names.setdefault(advisory.id, set())
                existing = advisory_records.get(advisory.id)
                if (
                    existing is not None
                    and identity.package_name not in package_names
                    and existing.severity != advisory.severity
                ):
                    advisory_severity_conflicts.add(advisory.id)
                package_names.add(identity.package_name)
                merged = (
                    advisory
                    if existing is None
                    else _merge_scan_advisories(existing, advisory)
                )
                if len(package_names) > 1:
                    updates: dict[str, Any] = {
                        "fixed_versions": [],
                        "earliest_fix_above_installed": None,
                    }
                    if advisory.id in advisory_severity_conflicts:
                        updates["severity"] = AdvisorySeverity(bucket="unknown")
                    merged = merged.model_copy(update=updates)
                advisory_records[advisory.id] = merged

            query_results[identity] = OsvQueryResult(
                identity=identity,
                install_paths=install_paths,
                status="error" if error_code is not None else "ok",
                advisory_ids=tuple(sorted(query_advisories)),
                vulnerability_records_returned=vulnerability_records_returned,
                withdrawn_records_excluded=withdrawn_records_excluded,
                error_code=error_code,
            )

    async with asyncio.TaskGroup() as task_group:
        for _ in range(min(concurrency, len(identities))):
            task_group.create_task(worker())

    ordered_queries = tuple(query_results[identity] for identity in identities)
    query_by_path = {
        install_path: result
        for result in ordered_queries
        for install_path in result.install_paths
    }
    instance_results = skipped_instances.copy()
    for install_path, query_result in query_by_path.items():
        package_name, version = instance_metadata[install_path]
        instance_results.append(
            OsvInstanceResult(
                install_path=install_path,
                package_name=package_name,
                version=version,
                status=query_result.status,
                advisory_ids=query_result.advisory_ids,
            )
        )
    instance_results.sort(key=lambda instance: instance.install_path)

    return OsvScanResult(
        queries=ordered_queries,
        instances=tuple(instance_results),
        advisories=tuple(
            advisory_records[advisory_id] for advisory_id in sorted(advisory_records)
        ),
    )


def _merge_scan_advisories(
    existing: AdvisoryRecord,
    incoming: AdvisoryRecord,
) -> AdvisoryRecord:
    aliases = sorted(set(existing.aliases + incoming.aliases) - {existing.id})
    references = {
        (reference.type, reference.url)
        for reference in existing.references + incoming.references
    }
    fixed_versions = sorted(set(existing.fixed_versions + incoming.fixed_versions))
    earliest_values = {
        existing.earliest_fix_above_installed,
        incoming.earliest_fix_above_installed,
    }
    earliest = (
        next(iter(earliest_values))
        if len(earliest_values) == 1 and None not in earliest_values
        else None
    )
    selected_severity = max(
        (existing.severity, incoming.severity),
        key=severity_sort_key,
    )
    summaries = sorted(
        summary for summary in (existing.summary, incoming.summary) if summary
    )
    details = sorted(
        detail for detail in (existing.details_text, incoming.details_text) if detail
    )
    published = [
        timestamp
        for timestamp in (existing.published, incoming.published)
        if timestamp is not None
    ]
    modified = [
        timestamp
        for timestamp in (existing.modified, incoming.modified)
        if timestamp is not None
    ]
    return AdvisoryRecord(
        id=existing.id,
        aliases=aliases,
        summary=summaries[0] if summaries else None,
        details_text=details[0] if details else None,
        severity=selected_severity,
        fixed_versions=fixed_versions,
        earliest_fix_above_installed=earliest,
        references=[
            AdvisoryReference(type=reference_type, url=url)
            for reference_type, url in sorted(references)
        ],
        published=min(published) if published else None,
        modified=max(modified) if modified else None,
        malicious=existing.malicious or incoming.malicious,
    )
