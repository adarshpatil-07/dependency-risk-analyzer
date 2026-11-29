from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from app.api.errors import AppError
from app.parsing.limits import DEFAULT_LIMITS, ParsingLimits, parse_bounded_json
from app.parsing.specs import classify_resolved_source, validate_package_name
from app.schemas.analysis import PackageSource


class LockfilePackageEntry(BaseModel):
    """Normalized package descriptor preserving its exact installation path."""

    install_path: str
    package_name: str
    is_root: bool = False
    version: str | None = None
    resolved: str | None = None
    has_integrity: bool = False
    link: bool = False
    dev: bool = False
    optional: bool = False
    dev_optional: bool = False
    in_bundle: bool = False
    has_install_script: bool = False
    peer: bool = False
    is_aliased: bool = False
    source: PackageSource = "unknown"
    dependencies: dict[str, str] = Field(default_factory=dict)
    dev_dependencies: dict[str, str] = Field(default_factory=dict)
    optional_dependencies: dict[str, str] = Field(default_factory=dict)
    peer_dependencies: dict[str, str] = Field(default_factory=dict)
    peer_dependencies_meta: dict[str, dict[str, Any]] = Field(default_factory=dict)
    incomplete_metadata: bool = False
    metadata_notes: list[str] = Field(default_factory=list)


class LockfileModel(BaseModel):
    """Normalized representation of a package-lock.json (v2 or v3)."""

    lockfile_version: int
    name: str | None = None
    version: str | None = None
    entries: dict[str, LockfilePackageEntry] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)

    @property
    def root_entry(self) -> LockfilePackageEntry:
        return self.entries[""]


def _extract_package_name_from_path(install_path: str) -> str:
    """Derive npm package name from the final node_modules segment."""
    if install_path == "":
        return ""
    marker = "node_modules/"
    idx = install_path.rfind(marker)
    if idx != -1:
        return install_path[idx + len(marker) :]
    return install_path


def _read_optional_str(
    descriptor: dict[str, Any],
    field_name: str,
    install_path: str,
) -> str | None:
    if field_name not in descriptor or descriptor[field_name] is None:
        return None
    value = descriptor[field_name]
    if not isinstance(value, str):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                f"Lockfile entry '{install_path}' has non-string '{field_name}'."
            ),
            details={"install_path": install_path, "field": field_name},
        )
    return value


def _read_bool_flag(
    descriptor: dict[str, Any],
    field_name: str,
    install_path: str,
) -> bool:
    if field_name not in descriptor or descriptor[field_name] is None:
        return False
    value = descriptor[field_name]
    if not isinstance(value, bool):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                f"Lockfile entry '{install_path}' has non-boolean '{field_name}'."
            ),
            details={"install_path": install_path, "field": field_name},
        )
    return value


def _read_str_map(
    descriptor: dict[str, Any],
    field_name: str,
    install_path: str,
) -> dict[str, str]:
    if field_name not in descriptor or descriptor[field_name] is None:
        return {}
    raw_map = descriptor[field_name]
    if not isinstance(raw_map, dict):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                f"Lockfile entry '{install_path}' field '{field_name}' "
                "must be an object."
            ),
            details={"install_path": install_path, "field": field_name},
        )
    result: dict[str, str] = {}
    for key in sorted(raw_map):
        val = raw_map[key]
        if not isinstance(val, str):
            raise AppError(
                code="unsupported_lockfile",
                http_status=422,
                message=(
                    f"Lockfile entry '{install_path}' '{field_name}.{key}' "
                    "must be a string."
                ),
                details={
                    "install_path": install_path,
                    "field": f"{field_name}.{key}",
                },
            )
        result[key] = val
    return result


def _read_peer_meta(
    descriptor: dict[str, Any],
    install_path: str,
) -> dict[str, dict[str, Any]]:
    raw_meta = descriptor.get("peerDependenciesMeta")
    if raw_meta is None:
        return {}
    if not isinstance(raw_meta, dict):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                f"Lockfile entry '{install_path}' field 'peerDependenciesMeta' "
                "must be an object."
            ),
            details={"install_path": install_path, "field": "peerDependenciesMeta"},
        )
    result: dict[str, dict[str, Any]] = {}
    for key in sorted(raw_meta):
        val = raw_meta[key]
        if not isinstance(val, dict):
            raise AppError(
                code="unsupported_lockfile",
                http_status=422,
                message=(
                    f"Lockfile entry '{install_path}' "
                    f"'peerDependenciesMeta.{key}' must be an object."
                ),
                details={
                    "install_path": install_path,
                    "field": f"peerDependenciesMeta.{key}",
                },
            )
        result[key] = dict(val)
    return result


def _parse_entry(
    install_path: str,
    descriptor: dict[str, Any],
    root_name: str | None,
    limits: ParsingLimits,
) -> LockfilePackageEntry:
    is_root = install_path == ""
    explicit_name = _read_optional_str(descriptor, "name", install_path)
    path_name = root_name or "" if is_root else _extract_package_name_from_path(
        install_path
    )
    package_name = explicit_name if explicit_name is not None else path_name
    is_aliased = (
        not is_root
        and explicit_name is not None
        and explicit_name != path_name
    )

    version = _read_optional_str(descriptor, "version", install_path)
    resolved = _read_optional_str(descriptor, "resolved", install_path)
    integrity = _read_optional_str(descriptor, "integrity", install_path)

    is_link = _read_bool_flag(descriptor, "link", install_path)
    is_dev = _read_bool_flag(descriptor, "dev", install_path)
    is_optional = _read_bool_flag(descriptor, "optional", install_path)
    is_dev_optional = _read_bool_flag(descriptor, "devOptional", install_path)
    in_bundle = _read_bool_flag(descriptor, "inBundle", install_path)
    has_install_script = _read_bool_flag(descriptor, "hasInstallScript", install_path)
    is_peer = _read_bool_flag(descriptor, "peer", install_path)

    notes: list[str] = []
    if not is_root and not is_link and version is None:
        notes.append(f"Lockfile entry '{install_path}' is missing 'version'.")
    if version is not None and len(version) > limits.max_version_length:
        notes.append(
            f"Lockfile entry '{install_path}' version exceeds "
            f"{limits.max_version_length} characters."
        )
    if (
        not is_root
        and package_name
        and not validate_package_name(
            package_name,
            max_length=limits.max_package_name_length,
        )
    ):
        notes.append(
            f"Lockfile entry '{install_path}' has invalid package name "
            f"'{package_name}'."
        )

    source = classify_resolved_source(
        resolved,
        is_link=is_link,
        has_alias_name=is_aliased,
    )

    return LockfilePackageEntry(
        install_path=install_path,
        package_name=package_name,
        is_root=is_root,
        version=version,
        resolved=resolved,
        has_integrity=bool(integrity),
        link=is_link,
        dev=is_dev,
        optional=is_optional,
        dev_optional=is_dev_optional,
        in_bundle=in_bundle,
        has_install_script=has_install_script,
        peer=is_peer,
        is_aliased=is_aliased,
        source=source,
        dependencies=_read_str_map(descriptor, "dependencies", install_path),
        dev_dependencies=_read_str_map(descriptor, "devDependencies", install_path),
        optional_dependencies=_read_str_map(
            descriptor,
            "optionalDependencies",
            install_path,
        ),
        peer_dependencies=_read_str_map(descriptor, "peerDependencies", install_path),
        peer_dependencies_meta=_read_peer_meta(descriptor, install_path),
        incomplete_metadata=bool(notes),
        metadata_notes=notes,
    )


def parse_lockfile(
    raw: bytes | str,
    limits: ParsingLimits = DEFAULT_LIMITS,
) -> LockfileModel:
    """Safely parse and validate a package-lock.json (v2 or v3)."""
    data = parse_bounded_json(
        raw,
        max_bytes=limits.max_lockfile_bytes,
        max_depth=limits.max_json_depth,
        label="package-lock.json",
    )

    lockfile_version = data.get("lockfileVersion")
    if isinstance(lockfile_version, bool) or not isinstance(lockfile_version, int):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message="package-lock.json is missing a valid integer 'lockfileVersion'.",
        )

    if lockfile_version == 1:
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                "Unsupported lockfileVersion 1. "
                "Regenerate with npm >= 7: npm install --package-lock-only."
            ),
            details={"lockfile_version": 1},
        )

    if lockfile_version not in (2, 3):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                f"Unsupported lockfileVersion {lockfile_version}. "
                "Only lockfileVersion 2 and 3 are supported."
            ),
            details={"lockfile_version": lockfile_version},
        )

    packages_raw = data.get("packages")
    if not isinstance(packages_raw, dict):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                "package-lock.json is missing the 'packages' object. "
                "Regenerate with npm >= 7: npm install --package-lock-only."
            ),
            details={"lockfile_version": lockfile_version},
        )

    if len(packages_raw) > limits.max_lockfile_packages:
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message=(
                f"Lockfile contains {len(packages_raw)} package entries, "
                f"exceeding the limit of {limits.max_lockfile_packages}."
            ),
            details={
                "count": len(packages_raw),
                "limit": limits.max_lockfile_packages,
            },
        )

    if "" not in packages_raw:
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message="Lockfile 'packages' map is missing the root '' entry.",
        )

    root_name = data.get("name")
    if root_name is not None and not isinstance(root_name, str):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message="package-lock.json top-level 'name' must be a string.",
        )

    root_version = data.get("version")
    if root_version is not None and not isinstance(root_version, str):
        raise AppError(
            code="unsupported_lockfile",
            http_status=422,
            message="package-lock.json top-level 'version' must be a string.",
        )

    entries: dict[str, LockfilePackageEntry] = {}
    warnings: list[str] = []

    for install_path in sorted(packages_raw):
        if len(install_path) > limits.max_lockfile_path_length:
            raise AppError(
                code="unsupported_lockfile",
                http_status=422,
                message=(
                    "Lockfile package path exceeds maximum length of "
                    f"{limits.max_lockfile_path_length} characters."
                ),
                details={"max_length": limits.max_lockfile_path_length},
            )

        descriptor = packages_raw[install_path]
        if not isinstance(descriptor, dict):
            raise AppError(
                code="unsupported_lockfile",
                http_status=422,
                message=(
                    f"Lockfile entry '{install_path}' must be a JSON object."
                ),
                details={"install_path": install_path},
            )

        entry = _parse_entry(install_path, descriptor, root_name, limits)
        entries[install_path] = entry
        warnings.extend(entry.metadata_notes)

    return LockfileModel(
        lockfile_version=lockfile_version,
        name=root_name or entries[""].package_name or None,
        version=root_version or entries[""].version,
        entries=entries,
        warnings=warnings,
    )
