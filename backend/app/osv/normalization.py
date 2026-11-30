from __future__ import annotations

from datetime import datetime
from typing import Any

from app.osv.fixes import extract_fixed_versions
from app.osv.severity import normalize_severity, severity_sort_key
from app.osv.versions import compare_semver, version_sort_key
from app.schemas.analysis import (
    AdvisoryRecord,
    AdvisoryReference,
)


def normalize_vulnerabilities(
    vulnerabilities: tuple[Any, ...],
    *,
    package_name: str,
    installed_version: str,
) -> tuple[list[AdvisoryRecord], int, int]:
    """Normalize valid records, returning malformed and withdrawn record counts."""
    by_id: dict[str, list[AdvisoryRecord]] = {}
    malformed_count = 0
    withdrawn_count = 0

    for raw_record in vulnerabilities:
        if not isinstance(raw_record, dict):
            malformed_count += 1
            continue
        normalized, malformed, withdrawn = _normalize_record(
            raw_record,
            package_name=package_name,
            installed_version=installed_version,
        )
        malformed_count += malformed
        withdrawn_count += withdrawn
        if normalized is not None:
            by_id.setdefault(normalized.id, []).append(normalized)

    records = [
        _merge_duplicate_records(record_group, installed_version)
        for record_group in by_id.values()
    ]
    records.sort(key=lambda advisory: advisory.id)
    return records, malformed_count, withdrawn_count


def _normalize_record(
    raw: dict[str, Any],
    *,
    package_name: str,
    installed_version: str,
) -> tuple[AdvisoryRecord | None, int, int]:
    malformed_count = 0
    withdrawn_count = 0

    record_id = raw.get("id")
    if not isinstance(record_id, str) or not record_id.strip():
        return None, 1, 0

    withdrawn = raw.get("withdrawn")
    if withdrawn is not None:
        withdrawn_at, withdrawn_malformed = _timestamp(withdrawn)
        if withdrawn_malformed:
            malformed_count += 1
        elif withdrawn_at is not None:
            return None, 0, 1

    aliases_value = raw.get("aliases", [])
    aliases: set[str] = set()
    if isinstance(aliases_value, list):
        for alias in aliases_value:
            if isinstance(alias, str) and alias.strip():
                aliases.add(alias)
            else:
                malformed_count += 1
    elif aliases_value is not None:
        malformed_count += 1

    summary = raw.get("summary")
    details = raw.get("details")
    if summary is not None and not isinstance(summary, str):
        malformed_count += 1
        summary = None
    if details is not None and not isinstance(details, str):
        malformed_count += 1
        details = None

    severity, severity_malformed = normalize_severity(
        raw,
        package_name=package_name,
    )
    malformed_count += severity_malformed
    references, references_malformed = _normalize_references(raw.get("references", []))
    malformed_count += references_malformed
    fixed_versions, earliest_fix, affected_malformed = extract_fixed_versions(
        raw.get("affected", []),
        package_name=package_name,
        installed_version=installed_version,
    )
    malformed_count += affected_malformed

    published, published_malformed = _timestamp(raw.get("published"))
    modified, modified_malformed = _timestamp(raw.get("modified"))
    malformed_count += published_malformed + modified_malformed

    malicious = record_id.startswith("MAL-") or any(
        alias.startswith("MAL-") for alias in aliases
    )
    advisory = AdvisoryRecord(
        id=record_id,
        aliases=sorted(aliases - {record_id}),
        summary=summary,
        details_text=details,
        severity=severity,
        fixed_versions=fixed_versions,
        earliest_fix_above_installed=earliest_fix,
        references=references,
        published=published,
        modified=modified,
        malicious=malicious,
    )
    return advisory, malformed_count, withdrawn_count


def _normalize_references(
    raw_references: Any,
) -> tuple[list[AdvisoryReference], int]:
    if raw_references is None:
        return [], 0
    if not isinstance(raw_references, list):
        return [], 1

    references: set[tuple[str, str]] = set()
    malformed_count = 0
    for reference in raw_references:
        if not isinstance(reference, dict):
            malformed_count += 1
            continue
        reference_type = reference.get("type")
        url = reference.get("url")
        if (
            isinstance(reference_type, str)
            and reference_type.strip()
            and isinstance(url, str)
            and url.strip()
        ):
            references.add((reference_type, url))
        else:
            malformed_count += 1
    return [
        AdvisoryReference(type=reference_type, url=url)
        for reference_type, url in sorted(references)
    ], malformed_count


def _timestamp(value: Any) -> tuple[datetime | None, int]:
    if value is None:
        return None, 0
    if not isinstance(value, str):
        return None, 1
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None, 1
    if parsed.tzinfo is None:
        return None, 1
    return parsed, 0


def _merge_duplicate_records(
    records: list[AdvisoryRecord],
    installed_version: str,
) -> AdvisoryRecord:
    first = records[0]
    aliases = sorted(
        {alias for record in records for alias in record.aliases} - {first.id}
    )
    references = sorted(
        {
            (reference.type, reference.url)
            for record in records
            for reference in record.references
        }
    )
    fixes = {fixed for record in records for fixed in record.fixed_versions}
    earliest_fixes = {record.earliest_fix_above_installed for record in records}
    earliest = (
        next(iter(earliest_fixes))
        if len(earliest_fixes) == 1 and None not in earliest_fixes
        else None
    )
    if earliest is None and len(records) == 1:
        applicable_fixes = [
            version
            for version in fixes
            if compare_semver(version, installed_version) == 1
        ]
        if applicable_fixes:
            earliest = min(applicable_fixes, key=version_sort_key)

    selected_severity = max(
        (record.severity for record in records),
        key=severity_sort_key,
    )
    summaries = sorted(record.summary for record in records if record.summary)
    details = sorted(record.details_text for record in records if record.details_text)
    published_values = [record.published for record in records if record.published]
    modified_values = [record.modified for record in records if record.modified]
    return AdvisoryRecord(
        id=first.id,
        aliases=aliases,
        summary=summaries[0] if summaries else None,
        details_text=details[0] if details else None,
        severity=selected_severity,
        fixed_versions=sorted(fixes, key=version_sort_key),
        earliest_fix_above_installed=earliest,
        references=[
            AdvisoryReference(type=reference_type, url=url)
            for reference_type, url in references
        ],
        published=min(published_values) if published_values else None,
        modified=max(modified_values) if modified_values else None,
        malicious=any(record.malicious for record in records),
    )
