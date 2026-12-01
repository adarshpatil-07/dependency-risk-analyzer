from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.common import ErrorDetail

AnalysisStatusKind = Literal[
    "queued",
    "running",
    "done",
    "partial",
    "failed",
    "expired",
]
AnalysisPhase = Literal["parsing", "resolving", "advisories", "enriching", "analyzing"]
ResolutionMode = Literal["lockfile", "simulated"]
SeverityBucket = Literal["critical", "high", "medium", "low", "unknown"]
FindingKind = Literal[
    "advisory",
    "structural",
    "maintenance",
    "heuristic",
    "data_quality",
]
FindingConfidence = Literal[
    "confirmed",
    "measured",
    "registry_fact",
    "heuristic",
    "meta",
]
PackageScope = Literal["root", "prod", "optional", "dev"]
PackageSource = Literal[
    "registry",
    "registry_other",
    "git",
    "tarball",
    "file",
    "link",
    "alias",
    "unknown",
]
EdgeDependencyKind = Literal["prod", "dev", "optional", "peer", "peer_optional"]
OsvStatus = Literal["ok", "skipped", "error", "pending"]


class AnalysisSubmissionRequest(BaseModel):
    """Request payload for submitting a project dependency analysis."""

    package_json: str = Field(
        ...,
        min_length=2,
        description="Raw UTF-8 contents of package.json.",
    )
    package_lock_json: str = Field(
        ...,
        min_length=2,
        description="Raw UTF-8 contents of package-lock.json (v2 or v3).",
    )
    include_dev: bool = Field(
        default=True,
        description="Whether root devDependencies should be included in the graph.",
    )
    include_optional: bool = Field(
        default=True,
        description="Whether optionalDependencies should be included in the graph.",
    )


class AnalysisAcceptedResponse(BaseModel):
    """Response returned when an analysis submission is accepted."""

    analysis_id: str = Field(..., min_length=1)
    status: AnalysisStatusKind
    reused: bool = False


class AnalysisProgress(BaseModel):
    """Progress counter for an in-flight analysis."""

    done: int = Field(..., ge=0)
    total: int = Field(..., ge=0)


class AnalysisTarget(BaseModel):
    """Identifies the analyzed project or package."""

    kind: Literal["project", "package"]
    name: str | None = Field(default=None, min_length=1)
    version: str | None = None


class AnalysisCounts(BaseModel):
    """Node and dependency counts broken down by scope and source."""

    nodes: int = Field(..., ge=0)
    direct: int = Field(..., ge=0)
    transitive: int = Field(..., ge=0)
    by_scope: dict[PackageScope, int]
    by_source: dict[PackageSource, int]


class AnalysisDepthMetrics(BaseModel):
    """Depth metrics computed from the dependency graph."""

    max: int = Field(..., ge=0)
    longest_chain: int = Field(..., ge=0)


class AnalysisAdvisorySummary(BaseModel):
    """Aggregated advisory counts for the analyzed dependency graph."""

    packages_affected: int = Field(
        ...,
        ge=0,
        description=(
            "Distinct package name@version identities with at least one advisory; "
            "multiple installation paths of the same identity count once."
        ),
    )
    total: int = Field(..., ge=0)
    by_bucket: dict[SeverityBucket, int]
    malicious: int = Field(..., ge=0)


class ChokepointSummary(BaseModel):
    """Direct dependency ranked by exclusive reach."""

    id: str = Field(..., min_length=1)
    exclusive_reach: int = Field(..., ge=0)


class AnalysisStructuralSummary(BaseModel):
    """Summary of structural observations in the dependency graph."""

    duplicate_names: int = Field(..., ge=0)
    cycles: int = Field(..., ge=0)
    top_chokepoints: list[ChokepointSummary]


class AnalysisQualitySummary(BaseModel):
    """Data-quality and completeness indicators for the analysis."""

    partial: bool
    truncated: bool
    limits_hit: list[str]
    osv_unchecked: int = Field(..., ge=0)
    notes: list[str]


class AnalysisSummary(BaseModel):
    """High-level summary included in status and report responses."""

    target: AnalysisTarget
    resolution_mode: ResolutionMode
    generated_at: datetime
    osv_checked_at: datetime | None = None
    counts: AnalysisCounts
    depth: AnalysisDepthMetrics
    advisories: AnalysisAdvisorySummary
    structural: AnalysisStructuralSummary
    quality: AnalysisQualitySummary


class AnalysisStatusResponse(BaseModel):
    """Status and optional summary for a submitted analysis job."""

    id: str = Field(..., min_length=1)
    status: AnalysisStatusKind
    phase: AnalysisPhase | None = None
    progress: AnalysisProgress | None = None
    created_at: datetime
    expires_at: datetime
    summary: AnalysisSummary | None = None
    error: ErrorDetail | None = None


class AdvisorySeverity(BaseModel):
    """Normalized severity metadata for a vulnerability advisory."""

    bucket: SeverityBucket
    score: float | None = Field(default=None, ge=0.0, le=10.0)
    source: str | None = None
    vector: str | None = None


class AdvisoryReference(BaseModel):
    """External reference link attached to an advisory."""

    type: str = Field(..., min_length=1)
    url: str = Field(..., min_length=1)


class AdvisoryRecord(BaseModel):
    """Normalized vulnerability advisory record."""

    id: str = Field(..., min_length=1)
    aliases: list[str] = Field(default_factory=list)
    summary: str | None = None
    details_text: str | None = None
    severity: AdvisorySeverity
    fixed_versions: list[str] = Field(default_factory=list)
    earliest_fix_above_installed: str | None = None
    references: list[AdvisoryReference] = Field(default_factory=list)
    published: datetime | None = None
    modified: datetime | None = None
    malicious: bool = False


class FindingRecord(BaseModel):
    """Explainable finding produced by the analysis pipeline."""

    id: str = Field(..., min_length=1)
    kind: FindingKind
    rule_id: str = Field(..., min_length=1)
    confidence: FindingConfidence
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    package_ids: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    source: str = Field(..., min_length=1)


class ReportNode(BaseModel):
    """Package node included in an analysis report."""

    id: str = Field(..., min_length=0)
    name: str | None = Field(default=None, min_length=1)
    version: str | None = Field(default=None, min_length=1)
    install_path: str | None = None
    is_root: bool = False
    depth: int = Field(..., ge=0)
    scope: PackageScope
    source: PackageSource
    osv_status: OsvStatus
    advisory_ids: list[str] = Field(default_factory=list)
    dependent_count: int = Field(..., ge=0)
    exclusive_reach: int = Field(..., ge=0)


class ReportEdge(BaseModel):
    """Directed dependency edge between two nodes in an analysis report."""

    source: str = Field(..., min_length=0)
    target: str = Field(..., min_length=1)
    kinds: list[EdgeDependencyKind] = Field(..., min_length=1)
    range: str


class AnalysisReportResponse(BaseModel):
    """Full structured analysis report contract."""

    analysis_id: str = Field(..., min_length=1)
    summary: AnalysisSummary
    nodes: list[ReportNode]
    edges: list[ReportEdge]
    advisories: list[AdvisoryRecord]
    findings: list[FindingRecord]
