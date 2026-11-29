from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.api.errors import AppError
from app.parsing.limits import DEFAULT_LIMITS, ParsingLimits, parse_bounded_json
from app.parsing.specs import SpecKind, classify_spec, validate_package_name

ManifestSection = Literal["prod", "dev", "optional", "peer"]

_SECTION_KEYS: tuple[tuple[str, ManifestSection], ...] = (
    ("dependencies", "prod"),
    ("devDependencies", "dev"),
    ("optionalDependencies", "optional"),
    ("peerDependencies", "peer"),
)


class DeclaredDependency(BaseModel):
    """Normalized dependency declaration from package.json."""

    name: str
    spec: str
    spec_kind: SpecKind
    section: ManifestSection
    name_valid: bool = True
    validation_issue: str | None = None


class ProjectManifest(BaseModel):
    """Normalized representation of an uploaded package.json."""

    name: str | None = None
    version: str | None = None
    dependencies: dict[str, str] = Field(default_factory=dict)
    dev_dependencies: dict[str, str] = Field(default_factory=dict)
    optional_dependencies: dict[str, str] = Field(default_factory=dict)
    peer_dependencies: dict[str, str] = Field(default_factory=dict)
    peer_dependencies_meta: dict[str, dict[str, Any]] = Field(default_factory=dict)
    bundled_dependencies: list[str] = Field(default_factory=list)
    declared: list[DeclaredDependency] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _read_optional_string(
    raw: dict[str, Any],
    field_name: str,
) -> str | None:
    if field_name not in raw or raw[field_name] is None:
        return None
    value = raw[field_name]
    if not isinstance(value, str):
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message=f"package.json field '{field_name}' must be a string.",
            details={"field": field_name},
        )
    return value


def _read_dependency_map(
    raw: dict[str, Any],
    field_name: str,
) -> dict[str, str]:
    if field_name not in raw or raw[field_name] is None:
        return {}
    section = raw[field_name]
    if not isinstance(section, dict):
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message=f"package.json field '{field_name}' must be an object.",
            details={"field": field_name},
        )

    cleaned: dict[str, str] = {}
    for key in sorted(section):
        val = section[key]
        if not isinstance(val, str):
            raise AppError(
                code="invalid_upload",
                http_status=400,
                message=(
                    f"package.json '{field_name}.{key}' must be a string "
                    "version specification."
                ),
                details={"field": f"{field_name}.{key}"},
            )
        cleaned[key] = val
    return cleaned


def _read_peer_meta(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    value = raw.get("peerDependenciesMeta")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message="package.json field 'peerDependenciesMeta' must be an object.",
            details={"field": "peerDependenciesMeta"},
        )
    result: dict[str, dict[str, Any]] = {}
    for key in sorted(value):
        entry = value[key]
        if not isinstance(entry, dict):
            raise AppError(
                code="invalid_upload",
                http_status=400,
                message=f"package.json 'peerDependenciesMeta.{key}' must be an object.",
                details={"field": f"peerDependenciesMeta.{key}"},
            )
        result[key] = dict(entry)
    return result


def _read_bundled_deps(raw: dict[str, Any]) -> list[str]:
    value = raw.get("bundledDependencies")
    if value is None:
        value = raw.get("bundleDependencies")
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message="package.json bundledDependencies must be an array of strings.",
            details={"field": "bundledDependencies"},
        )
    return sorted(set(value))


def parse_manifest(
    raw: bytes | str,
    limits: ParsingLimits = DEFAULT_LIMITS,
) -> ProjectManifest:
    """Safely parse and validate a package.json manifest."""
    data = parse_bounded_json(
        raw,
        max_bytes=limits.max_package_json_bytes,
        max_depth=limits.max_json_depth,
        label="package.json",
    )

    name = _read_optional_string(data, "name")
    version = _read_optional_string(data, "version")

    warnings: list[str] = []
    if name is not None and not validate_package_name(
        name,
        max_length=limits.max_package_name_length,
    ):
        warnings.append(f"Root manifest name '{name}' is not a valid npm package name.")

    section_maps: dict[ManifestSection, dict[str, str]] = {}
    total_direct = 0
    for json_key, section_name in _SECTION_KEYS:
        dep_map = _read_dependency_map(data, json_key)
        section_maps[section_name] = dep_map
        total_direct += len(dep_map)

    if total_direct > limits.max_direct_dependencies:
        raise AppError(
            code="invalid_upload",
            http_status=422,
            message=(
                f"package.json declares {total_direct} direct dependencies, "
                f"exceeding the limit of {limits.max_direct_dependencies}."
            ),
            details={
                "count": total_direct,
                "limit": limits.max_direct_dependencies,
            },
        )

    declared: list[DeclaredDependency] = []
    for _, section_name in _SECTION_KEYS:
        for dep_name, spec in section_maps[section_name].items():
            name_valid = validate_package_name(
                dep_name,
                max_length=limits.max_package_name_length,
            )
            spec_kind = classify_spec(spec, max_length=limits.max_spec_length)
            issue: str | None = None
            if not name_valid:
                issue = f"Invalid package name '{dep_name}' in {section_name}."
                warnings.append(issue)
            elif spec_kind == "invalid":
                issue = (
                    f"Specification for '{dep_name}' exceeds maximum length "
                    f"of {limits.max_spec_length}."
                )
                warnings.append(issue)

            declared.append(
                DeclaredDependency(
                    name=dep_name,
                    spec=spec,
                    spec_kind=spec_kind,
                    section=section_name,
                    name_valid=name_valid,
                    validation_issue=issue,
                )
            )

    return ProjectManifest(
        name=name,
        version=version,
        dependencies=section_maps["prod"],
        dev_dependencies=section_maps["dev"],
        optional_dependencies=section_maps["optional"],
        peer_dependencies=section_maps["peer"],
        peer_dependencies_meta=_read_peer_meta(data),
        bundled_dependencies=_read_bundled_deps(data),
        declared=declared,
        warnings=warnings,
    )
