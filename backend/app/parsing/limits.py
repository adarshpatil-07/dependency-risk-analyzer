from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from app.api.errors import AppError
from app.core.config import settings


@dataclass(frozen=True)
class ParsingLimits:
    """Resource and safety bounds applied during manifest and lockfile parsing."""

    max_package_json_bytes: int = settings.max_package_json_bytes
    max_lockfile_bytes: int = settings.max_lockfile_bytes
    max_lockfile_packages: int = settings.max_lockfile_packages
    max_direct_dependencies: int = settings.max_direct_dependencies
    max_package_name_length: int = settings.max_package_name_length
    max_spec_length: int = settings.max_spec_length
    max_version_length: int = settings.max_version_length
    max_lockfile_path_length: int = settings.max_lockfile_path_length
    max_json_depth: int = settings.max_json_depth


DEFAULT_LIMITS = ParsingLimits()


def _check_json_depth(root: Any, max_depth: int) -> None:
    """Iteratively verify JSON nesting depth without Python recursion."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise AppError(
                code="invalid_upload",
                http_status=400,
                message=f"JSON nesting depth exceeds the maximum limit of {max_depth}.",
                details={"max_depth": max_depth},
            )
        if isinstance(node, dict):
            for value in node.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def parse_bounded_json(
    raw: bytes | str,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
) -> dict[str, Any]:
    """Safely decode and parse a size-capped, depth-bounded JSON object."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(raw_bytes) > max_bytes:
        raise AppError(
            code="payload_too_large",
            http_status=413,
            message=f"{label} exceeds the maximum allowed size of {max_bytes} bytes.",
            details={
                "file": label,
                "size_bytes": len(raw_bytes),
                "max_bytes": max_bytes,
            },
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message=f"{label} must be valid UTF-8 encoded text.",
            details={"file": label},
        ) from exc

    try:
        parsed: Any = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message=f"{label} is not valid JSON.",
            details={"file": label},
        ) from exc

    if not isinstance(parsed, dict):
        raise AppError(
            code="invalid_upload",
            http_status=400,
            message=f"{label} root must be a JSON object.",
            details={"file": label},
        )

    _check_json_depth(parsed, max_depth)
    return parsed
