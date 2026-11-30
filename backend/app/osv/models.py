from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from app.schemas.analysis import AdvisoryRecord, OsvStatus

OsvEcosystem = Literal["npm"]


@dataclass(frozen=True, order=True)
class OsvPackageIdentity:
    ecosystem: OsvEcosystem
    package_name: str
    version: str


@dataclass(frozen=True)
class OsvInstanceResult:
    """OSV status and advisory references for one installed package instance."""

    install_path: str
    package_name: str | None
    version: str | None
    status: OsvStatus
    advisory_ids: tuple[str, ...] = ()
    skip_reason: str | None = None


@dataclass(frozen=True)
class OsvQueryResult:
    """Outcome for one unique ecosystem/package/version query."""

    identity: OsvPackageIdentity
    install_paths: tuple[str, ...]
    status: Literal["ok", "error"]
    advisory_ids: tuple[str, ...] = ()
    vulnerability_records_returned: int = 0
    withdrawn_records_excluded: int = 0
    error_code: str | None = None


@dataclass(frozen=True)
class OsvScanResult:
    """Deterministic query outcomes and normalized advisories for a graph."""

    queries: tuple[OsvQueryResult, ...]
    instances: tuple[OsvInstanceResult, ...]
    advisories: tuple[AdvisoryRecord, ...]

    @property
    def unique_package_versions_queried(self) -> int:
        return len(self.queries)

    @property
    def installation_instances_covered(self) -> int:
        return sum(len(query.install_paths) for query in self.queries)

    @property
    def vulnerability_records_returned(self) -> int:
        return sum(query.vulnerability_records_returned for query in self.queries)
