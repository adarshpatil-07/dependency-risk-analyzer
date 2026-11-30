from __future__ import annotations

from typing import Any

from app.osv.versions import (
    compare_semver,
    is_valid_resolved_version,
    version_sort_key,
)


def extract_fixed_versions(
    raw_affected: Any,
    *,
    package_name: str,
    installed_version: str,
) -> tuple[list[str], str | None, int]:
    if raw_affected is None:
        return [], None, 0
    if not isinstance(raw_affected, list):
        return [], None, 1

    fixed_versions: set[str] = set()
    semver_fixed_versions: set[str] = set()
    malformed_count = 0
    for affected in raw_affected:
        if not isinstance(affected, dict):
            malformed_count += 1
            continue
        package = affected.get("package")
        if not isinstance(package, dict):
            malformed_count += 1
            continue
        ecosystem = package.get("ecosystem")
        affected_name = package.get("name")
        if (
            not isinstance(ecosystem, str)
            or not ecosystem.strip()
            or not isinstance(affected_name, str)
            or not affected_name.strip()
        ):
            malformed_count += 1
            continue
        if ecosystem != "npm" or affected_name != package_name:
            continue

        ranges = affected.get("ranges", [])
        if ranges is None:
            continue
        if not isinstance(ranges, list):
            malformed_count += 1
            continue
        for affected_range in ranges:
            if not isinstance(affected_range, dict):
                malformed_count += 1
                continue
            range_type = affected_range.get("type")
            events = affected_range.get("events", [])
            if events is None:
                continue
            if not isinstance(events, list):
                malformed_count += 1
                continue
            for event in events:
                if not isinstance(event, dict):
                    malformed_count += 1
                    continue
                fixed_version = event.get("fixed")
                if fixed_version is None:
                    continue
                if not isinstance(fixed_version, str) or not fixed_version:
                    malformed_count += 1
                    continue
                fixed_versions.add(fixed_version)
                if range_type == "SEMVER" and is_valid_resolved_version(fixed_version):
                    semver_fixed_versions.add(fixed_version)

    ordered_fixes = sorted(
        fixed_versions,
        key=lambda version: (
            0 if is_valid_resolved_version(version) else 1,
            version_sort_key(version),
        ),
    )
    fixes_above_installed = [
        fixed
        for fixed in semver_fixed_versions
        if compare_semver(fixed, installed_version) == 1
    ]
    earliest = (
        min(fixes_above_installed, key=version_sort_key)
        if fixes_above_installed
        else None
    )
    return ordered_fixes, earliest, malformed_count
