from __future__ import annotations

import math
import re
from typing import Any

from app.schemas.analysis import AdvisorySeverity, SeverityBucket

_NUMERIC_SCORE_PATTERN = re.compile(r"^(?:10(?:\.0+)?|[0-9](?:\.\d+)?)$")
_SEVERITY_BUCKETS: dict[str, SeverityBucket] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
_CVSS_PRIORITY = {"CVSS_V4": 4, "CVSS_V3": 3, "CVSS_V2": 2}
_CVSS_V3_BASE_VALUES = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"N", "L", "H"},
    "I": {"N", "L", "H"},
    "A": {"N", "L", "H"},
}
_CVSS_V3_OPTIONAL_VALUES = {
    "E": {"X", "U", "P", "F", "H"},
    "RL": {"X", "U", "O", "T", "W"},
    "RC": {"X", "U", "R", "C"},
    "CR": {"X", "L", "M", "H"},
    "IR": {"X", "L", "M", "H"},
    "AR": {"X", "L", "M", "H"},
    "MAV": {"X", "N", "A", "L", "P"},
    "MAC": {"X", "L", "H"},
    "MPR": {"X", "N", "L", "H"},
    "MUI": {"X", "N", "R"},
    "MS": {"X", "U", "C"},
    "MC": {"X", "N", "L", "H"},
    "MI": {"X", "N", "L", "H"},
    "MA": {"X", "N", "L", "H"},
}


def normalize_severity(
    raw: dict[str, Any],
    *,
    package_name: str | None = None,
) -> tuple[AdvisorySeverity, int]:
    entries = raw.get("severity", [])
    database_severity = _database_severity_label(raw)
    malformed_count = 0
    top_level_database_specific = raw.get("database_specific")
    if (
        top_level_database_specific is not None
        and not isinstance(top_level_database_specific, dict)
    ):
        malformed_count += 1

    if package_name is not None:
        affected = raw.get("affected")
        if isinstance(affected, list):
            package_entries: list[Any] = []
            package_labels: set[str] = set()
            has_package_severity = False
            for item in affected:
                if not isinstance(item, dict):
                    continue
                package = item.get("package")
                if (
                    not isinstance(package, dict)
                    or package.get("ecosystem") != "npm"
                    or package.get("name") != package_name
                ):
                    continue

                if "severity" in item and item["severity"] is not None:
                    has_package_severity = True
                    specific_entries = item["severity"]
                    if isinstance(specific_entries, list):
                        package_entries.extend(specific_entries)
                    else:
                        package_entries.append(specific_entries)

                database_specific = item.get("database_specific")
                if isinstance(database_specific, dict):
                    if "severity" in database_specific:
                        has_package_severity = True
                        specific_label = database_specific["severity"]
                        if isinstance(specific_label, str):
                            package_labels.add(specific_label)
                        else:
                            malformed_count += 1
                elif database_specific is not None:
                    has_package_severity = True
                    malformed_count += 1

            if has_package_severity:
                entries = package_entries
                database_severity = (
                    next(iter(package_labels)) if len(package_labels) == 1 else None
                )

    severity, severity_malformed = _normalize_severity_entries(
        entries,
        database_severity,
    )
    return severity, malformed_count + severity_malformed


def _normalize_severity_entries(
    entries: Any,
    database_severity: str | None,
) -> tuple[AdvisorySeverity, int]:
    malformed_count = 0
    vector_candidates: list[tuple[int, str, str]] = []
    numeric_candidates: list[tuple[float, str, str]] = []

    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict):
                malformed_count += 1
                continue
            severity_type = entry.get("type")
            raw_score = entry.get("score")
            if not isinstance(severity_type, str) or not isinstance(raw_score, str):
                if raw_score is not None or severity_type is not None:
                    malformed_count += 1
                continue
            numeric_score = _parse_numeric_score(raw_score)
            if severity_type in _CVSS_PRIORITY:
                if _is_cvss_vector(severity_type, raw_score):
                    vector_candidates.append(
                        (_CVSS_PRIORITY[severity_type], severity_type, raw_score)
                    )
                else:
                    malformed_count += 1
            elif numeric_score is not None:
                numeric_candidates.append((numeric_score, severity_type, raw_score))
    elif entries is not None:
        malformed_count += 1

    selected_vector = (
        max(vector_candidates, key=lambda candidate: (candidate[0], candidate[2]))
        if vector_candidates
        else None
    )
    vector = selected_vector[2] if selected_vector is not None else None

    if numeric_candidates:
        score, source, score_text = max(
            numeric_candidates,
            key=lambda candidate: (
                candidate[0],
                _CVSS_PRIORITY.get(candidate[1], 0),
            ),
        )
        return (
            AdvisorySeverity(
                bucket=_score_bucket(score),
                score=score,
                source=source,
                vector=(score_text if score_text.startswith("CVSS:") else vector),
            ),
            malformed_count,
        )

    if database_severity is not None:
        bucket = _SEVERITY_BUCKETS.get(database_severity.strip().upper())
        if bucket is not None:
            return (
                AdvisorySeverity(
                    bucket=bucket,
                    source="database_label",
                    vector=vector,
                ),
                malformed_count,
            )

    if selected_vector is not None:
        return (
            AdvisorySeverity(
                bucket="unknown",
                source=selected_vector[1],
                vector=selected_vector[2],
            ),
            malformed_count,
        )
    return AdvisorySeverity(bucket="unknown"), malformed_count


def _is_cvss_vector(severity_type: str, vector: str) -> bool:
    if severity_type == "CVSS_V3":
        prefix = vector.split("/", 1)[0]
        if prefix not in {"CVSS:3.0", "CVSS:3.1"} or "/" not in vector:
            return False
        metrics: dict[str, str] = {}
        for component in vector.split("/")[1:]:
            key, separator, value = component.partition(":")
            allowed = _CVSS_V3_BASE_VALUES.get(key) or _CVSS_V3_OPTIONAL_VALUES.get(
                key
            )
            if not separator or allowed is None or value not in allowed:
                return False
            if key in metrics:
                return False
            metrics[key] = value
        return _CVSS_V3_BASE_VALUES.keys() <= metrics.keys()
    if severity_type == "CVSS_V4":
        return vector.startswith("CVSS:4.0/") and len(vector) > len("CVSS:4.0/")
    if severity_type == "CVSS_V2":
        return (
            vector.startswith("CVSS:2.0/") and len(vector) > len("CVSS:2.0/")
        ) or vector.startswith("AV:")
    return False


def severity_sort_key(severity: AdvisorySeverity) -> tuple[float, bool, str, str]:
    return (
        severity.score if severity.score is not None else -1.0,
        severity.bucket != "unknown",
        severity.source or "",
        severity.vector or "",
    )


def _database_severity_label(raw: dict[str, Any]) -> str | None:
    database_specific = raw.get("database_specific")
    if isinstance(database_specific, dict):
        severity = database_specific.get("severity")
        if isinstance(severity, str):
            return severity
    return None


def _parse_numeric_score(value: str) -> float | None:
    if not _NUMERIC_SCORE_PATTERN.fullmatch(value):
        return None
    score = float(value)
    return score if math.isfinite(score) and 0 <= score <= 10 else None


def _score_bucket(score: float) -> SeverityBucket:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"
