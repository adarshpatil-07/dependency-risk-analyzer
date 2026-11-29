from __future__ import annotations

import re
from typing import Literal
from urllib.parse import urlparse

from app.schemas.analysis import PackageSource

SpecKind = Literal[
    "registry_range",
    "dist_tag",
    "alias",
    "git",
    "tarball",
    "file",
    "link",
    "workspace",
    "invalid",
]

_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9._~-]+$")
_DIST_TAG_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
_GITHUB_SHORTHAND_PATTERN = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#[A-Za-z0-9_./-]+)?$"
)
_GIT_HOST_PREFIXES = ("git+", "git://", "github:", "gitlab:", "bitbucket:")


def validate_package_name(name: str, *, max_length: int = 214) -> bool:
    """Return True if `name` is a safe, valid-looking npm package name."""
    if not name or len(name) > max_length:
        return False
    if any(ch.isspace() for ch in name):
        return False
    if any(token in name for token in ("..", "?", "#", "\\")):
        return False

    if name.startswith("@"):
        parts = name.split("/")
        if len(parts) != 2:
            return False
        scope, pkg = parts
        scope_body = scope[1:]
        if not scope_body or not pkg:
            return False
        return bool(
            _SEGMENT_PATTERN.match(scope_body) and _SEGMENT_PATTERN.match(pkg)
        )

    if "/" in name:
        return False
    if name in {".", ".."}:
        return False
    return bool(_SEGMENT_PATTERN.match(name))


def classify_spec(spec: str, *, max_length: int = 256) -> SpecKind:
    """Classify a declared dependency specification string without resolving it."""
    if len(spec) > max_length:
        return "invalid"

    stripped = spec.strip()
    if stripped == "":
        return "registry_range"

    lower = stripped.lower()
    if lower.startswith("npm:"):
        return "alias"
    if lower.startswith("workspace:"):
        return "workspace"
    if lower.startswith("file:"):
        return "file"
    if lower.startswith("link:"):
        return "link"
    if lower.startswith(_GIT_HOST_PREFIXES) or _GITHUB_SHORTHAND_PATTERN.match(
        stripped
    ):
        return "git"
    if lower.startswith(("http://", "https://")):
        return "tarball"

    if stripped.startswith(("^", "~", ">", "<", "=", "*")) or "||" in stripped:
        return "registry_range"
    if " - " in stripped or any(ch.isdigit() for ch in stripped):
        return "registry_range"
    if _DIST_TAG_PATTERN.match(stripped):
        return "dist_tag"

    return "registry_range"


def classify_resolved_source(
    resolved: str | None,
    *,
    is_link: bool = False,
    has_alias_name: bool = False,
) -> PackageSource:
    """Classify a lockfile descriptor's source from string metadata only."""
    if is_link:
        return "link"
    if has_alias_name:
        return "alias"
    if not resolved:
        return "unknown"

    lower = resolved.lower()
    if lower.startswith("file:"):
        return "file"
    if lower.startswith(_GIT_HOST_PREFIXES) or lower.endswith(".git"):
        return "git"

    parsed = urlparse(resolved)
    if parsed.scheme in {"http", "https"}:
        host = (parsed.hostname or "").lower()
        if host == "registry.npmjs.org":
            return "registry"
        # npm registry API convention: path contains "/-/" segment
        if "/-/" in parsed.path:
            return "registry_other"
        if parsed.path.lower().endswith((".tgz", ".tar.gz")):
            return "tarball"
        return "registry_other"

    return "unknown"
