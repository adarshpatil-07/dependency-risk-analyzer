from __future__ import annotations

import re
from typing import Any

_SEMVER_PATTERN = re.compile(
    r"^[v=]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def is_valid_resolved_version(version: str) -> bool:
    """Accept an exact SemVer value, not a range, tag, or unavailable version."""
    if len(version) > 128:
        return False
    match = _SEMVER_PATTERN.fullmatch(version)
    if match is None:
        return False
    prerelease = match.group(4)
    if prerelease is not None:
        for identifier in prerelease.split("."):
            if identifier.isdigit() and len(identifier) > 1 and identifier[0] == "0":
                return False
    return True


def compare_semver(left: str, right: str) -> int | None:
    """Compare two valid SemVer values; return None if either is not SemVer."""
    left_match = _SEMVER_PATTERN.fullmatch(left)
    right_match = _SEMVER_PATTERN.fullmatch(right)
    if left_match is None or right_match is None:
        return None

    left_core = tuple(int(left_match.group(index)) for index in (1, 2, 3))
    right_core = tuple(int(right_match.group(index)) for index in (1, 2, 3))
    if left_core != right_core:
        return 1 if left_core > right_core else -1

    left_pre = left_match.group(4)
    right_pre = right_match.group(4)
    if left_pre is None or right_pre is None:
        if left_pre == right_pre:
            return 0
        return 1 if left_pre is None else -1

    left_parts = left_pre.split(".")
    right_parts = right_pre.split(".")
    for left_part, right_part in zip(left_parts, right_parts, strict=False):
        if left_part == right_part:
            continue
        left_numeric = left_part.isdigit()
        right_numeric = right_part.isdigit()
        if left_numeric and right_numeric:
            return 1 if int(left_part) > int(right_part) else -1
        if left_numeric != right_numeric:
            return -1 if left_numeric else 1
        return 1 if left_part > right_part else -1
    if len(left_parts) == len(right_parts):
        return 0
    return 1 if len(left_parts) > len(right_parts) else -1


def version_sort_key(version: str) -> tuple[Any, ...]:
    match = _SEMVER_PATTERN.fullmatch(version)
    if match is None:
        return (1, 0, 0, 0, (), version)
    prerelease = match.group(4)
    prerelease_key = (
        (1, ()) if prerelease is None else (0, _prerelease_sort_key(prerelease))
    )
    return (
        0,
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        prerelease_key,
        version,
    )


def _prerelease_sort_key(value: str) -> tuple[tuple[int, Any], ...]:
    result: list[tuple[int, Any]] = []
    for identifier in value.split("."):
        if identifier.isdigit():
            result.append((0, int(identifier)))
        else:
            result.append((1, identifier))
    return tuple(result)
