from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.parsing.lockfile import LockfileModel
from app.parsing.package_json import ManifestSection, ProjectManifest
from app.parsing.specs import classify_spec

ConsistencySeverity = Literal["error", "warning", "info"]

_SEVERITY_ORDER: dict[ConsistencySeverity, int] = {
    "error": 0,
    "warning": 1,
    "info": 2,
}


class ConsistencyFinding(BaseModel):
    """Single consistency observation between package.json and package-lock.json."""

    severity: ConsistencySeverity
    code: str
    message: str
    package_name: str | None = None
    section: ManifestSection | None = None


class ConsistencyResult(BaseModel):
    """Aggregated result of manifest vs lockfile consistency checks."""

    is_consistent: bool
    findings: list[ConsistencyFinding] = Field(default_factory=list)
    error_count: int = 0
    warning_count: int = 0
    info_count: int = 0


def _check_root_metadata(
    manifest: ProjectManifest,
    lockfile: LockfileModel,
    findings: list[ConsistencyFinding],
) -> None:
    if manifest.name and lockfile.name and manifest.name != lockfile.name:
        findings.append(
            ConsistencyFinding(
                severity="warning",
                code="root_name_mismatch",
                message=(
                    f"Manifest name '{manifest.name}' differs from lockfile "
                    f"name '{lockfile.name}'."
                ),
            )
        )
    if manifest.version and lockfile.version and manifest.version != lockfile.version:
        findings.append(
            ConsistencyFinding(
                severity="warning",
                code="root_version_mismatch",
                message=(
                    f"Manifest version '{manifest.version}' differs from lockfile "
                    f"version '{lockfile.version}'."
                ),
            )
        )


def _check_section_maps(
    manifest_map: dict[str, str],
    lockfile_map: dict[str, str],
    section: ManifestSection,
    findings: list[ConsistencyFinding],
) -> None:
    for pkg_name in sorted(manifest_map):
        manifest_spec = manifest_map[pkg_name]
        if pkg_name not in lockfile_map:
            severity: ConsistencySeverity = (
                "warning" if section == "optional" else "error"
            )
            findings.append(
                ConsistencyFinding(
                    severity=severity,
                    code="missing_dependency_in_lockfile",
                    message=(
                        f"'{pkg_name}' ({section}) is declared in package.json "
                        "but missing from lockfile root."
                    ),
                    package_name=pkg_name,
                    section=section,
                )
            )
        elif lockfile_map[pkg_name] != manifest_spec:
            findings.append(
                ConsistencyFinding(
                    severity="error",
                    code="spec_mismatch",
                    message=(
                        f"'{pkg_name}' ({section}) spec '{manifest_spec}' in "
                        f"package.json does not match '{lockfile_map[pkg_name]}' "
                        "in lockfile."
                    ),
                    package_name=pkg_name,
                    section=section,
                )
            )

    for pkg_name in sorted(lockfile_map):
        if pkg_name not in manifest_map:
            findings.append(
                ConsistencyFinding(
                    severity="warning",
                    code="extra_dependency_in_lockfile",
                    message=(
                        f"'{pkg_name}' ({section}) is present in lockfile root "
                        "but not declared in package.json."
                    ),
                    package_name=pkg_name,
                    section=section,
                )
            )


def _check_installed_entries(
    manifest: ProjectManifest,
    lockfile: LockfileModel,
    findings: list[ConsistencyFinding],
) -> None:
    non_root_entries = [
        entry for entry in lockfile.entries.values() if not entry.is_root
    ]
    installed_names = {entry.package_name for entry in non_root_entries}
    installed_paths = set(lockfile.entries.keys())
    linked_names = {entry.package_name for entry in non_root_entries if entry.link}

    for dep in manifest.declared:
        if dep.section == "peer":
            findings.append(
                ConsistencyFinding(
                    severity="info",
                    code="peer_dependency_declared",
                    message=(
                        f"Peer dependency '{dep.name}' may be provided by a "
                        "consumer or peer meta configuration."
                    ),
                    package_name=dep.name,
                    section=dep.section,
                )
            )
            continue

        has_entry = (
            dep.name in installed_names
            or f"node_modules/{dep.name}" in installed_paths
        )

        if dep.spec_kind in {"workspace", "link", "file"} or dep.name in linked_names:
            findings.append(
                ConsistencyFinding(
                    severity="info",
                    code="workspace_or_link_dependency",
                    message=(
                        f"'{dep.name}' ({dep.section}) uses a workspace, link, "
                        "or file reference."
                    ),
                    package_name=dep.name,
                    section=dep.section,
                )
            )
            continue

        if not has_entry:
            if dep.section == "optional" or classify_spec(dep.spec) == "alias":
                findings.append(
                    ConsistencyFinding(
                        severity="info",
                        code="optional_or_alias_entry_absent",
                        message=(
                            f"'{dep.name}' ({dep.section}) has no direct "
                            "installed entry under that name in lockfile."
                        ),
                        package_name=dep.name,
                        section=dep.section,
                    )
                )
            else:
                findings.append(
                    ConsistencyFinding(
                        severity="error",
                        code="missing_lockfile_entry",
                        message=(
                            f"'{dep.name}' ({dep.section}) is declared in "
                            "package.json but has no matching entry in "
                            "lockfile 'packages'."
                        ),
                        package_name=dep.name,
                        section=dep.section,
                    )
                )


def check_manifest_lockfile_consistency(
    manifest: ProjectManifest,
    lockfile: LockfileModel,
) -> ConsistencyResult:
    """Compare package.json and package-lock.json and classify differences."""
    findings: list[ConsistencyFinding] = []
    root = lockfile.root_entry

    _check_root_metadata(manifest, lockfile, findings)
    _check_section_maps(manifest.dependencies, root.dependencies, "prod", findings)
    _check_section_maps(
        manifest.dev_dependencies,
        root.dev_dependencies,
        "dev",
        findings,
    )
    _check_section_maps(
        manifest.optional_dependencies,
        root.optional_dependencies,
        "optional",
        findings,
    )
    _check_installed_entries(manifest, lockfile, findings)

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER[f.severity],
            f.code,
            f.package_name or "",
            f.section or "",
        )
    )

    error_count = sum(1 for f in findings if f.severity == "error")
    warning_count = sum(1 for f in findings if f.severity == "warning")
    info_count = sum(1 for f in findings if f.severity == "info")

    return ConsistencyResult(
        is_consistent=error_count == 0,
        findings=findings,
        error_count=error_count,
        warning_count=warning_count,
        info_count=info_count,
    )
