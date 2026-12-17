"""Enrichment workflow provider request, evidence, hypothesis, and result contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.enums import (
    EnrichmentStatus,
    OracleAssertionType,
    ReachabilityVerdict,
)


class ReproHypothesis(BaseModel):
    """Structured reproduction hint produced by an enrichment provider for Stage 1 synthesis."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_route: str
    preconditions: list[str] = Field(default_factory=list)
    candidate_payload: str = ""
    expected_assertion_type: OracleAssertionType = OracleAssertionType.HTTP_STATUS
    expected_value: str = "500"
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)


class EvidenceSourceRef(BaseModel):
    """Provenance citation linking enrichment claims to CAS-stored raw advisory/research snapshots."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_name: str
    reference_uri: str
    artifact_ref: str = ""
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EnrichmentRequest(BaseModel):
    """Read-only context snapshot passed into an unprivileged EnrichmentProvider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vulnerability: dict[str, Any]
    service: dict[str, Any] | None = None
    endpoints: list[dict[str, Any]] = Field(default_factory=list)
    deployments: list[dict[str, Any]] = Field(default_factory=list)
    threat_models: list[dict[str, Any]] = Field(default_factory=list)
    raw_payload_ref: str | None = None


class RepoDependencyMatch(BaseModel):
    """Manifest-level proof that a repository declares a target dependency."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo_id: str
    service_id: str | None = None
    manifest_path: str
    package_name: str
    ecosystem: str = "unknown"
    version_spec: str = ""
    is_dev_only: bool = False


class CodeUsageLocation(BaseModel):
    """File-and-line proof of whether a dependency or vulnerable symbol is imported/called."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo_id: str
    file_path: str
    line_number: int = Field(ge=1)
    symbol: str
    usage_kind: str = "import"  # import | call | reference
    in_test_code: bool = False
    snippet: str = ""


class EnrichmentResult(BaseModel):
    """Typed proposal emitted by an EnrichmentProvider (never directly mutates graph state)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider_id: str
    status: EnrichmentStatus
    cve_id: str | None = None
    cwe_id: str | None = None
    cwe_severity: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    in_kev: bool = False
    affected_package: str | None = None
    affected_ecosystem: str | None = None
    affected_versions: list[str] = Field(default_factory=list)
    patched_versions: list[str] = Field(default_factory=list)
    affected_symbols: list[str] = Field(default_factory=list)
    reachability_verdict: ReachabilityVerdict = ReachabilityVerdict.UNKNOWN
    in_use: bool | None = None
    affected_repos: list[RepoDependencyMatch] = Field(default_factory=list)
    usage_locations: list[CodeUsageLocation] = Field(default_factory=list)
    repro_hypotheses: list[ReproHypothesis] = Field(default_factory=list)
    evidence_sources: list[EvidenceSourceRef] = Field(default_factory=list)
    raw_evidence: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    notes: str = ""


class EnrichmentOutcome(BaseModel):
    """Deterministic validation result emitted by EnrichmentWorkflow."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vulnerability_node_id: str
    final_status: EnrichmentStatus
    reachability_verdict: ReachabilityVerdict
    in_use: bool | None = None
    affected_repos: list[RepoDependencyMatch] = Field(default_factory=list)
    usage_locations: list[CodeUsageLocation] = Field(default_factory=list)
    providers_executed: list[str]
    stored_artifact_refs: list[str]
    repro_hypotheses: list[ReproHypothesis]
    reasoning_trace_id: str
    ready_for_repro: bool
