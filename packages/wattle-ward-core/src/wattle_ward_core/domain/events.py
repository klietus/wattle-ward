"""Immutable state-change events and Section 2 Canonical Vulnerability read projection."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import uuid6
from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.enums import (
    ControlType,
    DataSensitivity,
    EnforcementState,
    EnrichmentStatus,
    ExposureTier,
    LowerEnvValidationStatus,
    MutatorPrincipal,
    NodeType,
    ReproStatus,
    TrustRing,
    VulnerabilitySourceType,
)


class StateChangeEvent(BaseModel):
    """Append-only event emitted whenever a Symbolic Graph node or edge changes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid6.uuid7()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    node_id: str
    node_type: NodeType
    mutator: MutatorPrincipal
    operation: str  # create | update | edge_upsert
    changed_fields: list[str] = Field(default_factory=list)
    old_state: dict[str, Any] = Field(default_factory=dict)
    new_state: dict[str, Any] = Field(default_factory=dict)
    state_version_hash: str
    correlation_id: str = Field(default_factory=lambda: str(uuid6.uuid7()))
    hop_count: int = 0
    published: bool = False


class CanonicalVulnerabilityRecord(BaseModel):
    """Deterministic Section 2 read projection assembled directly from the Symbolic Graph."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: str
    canonical_id: str
    external_id: str | None = None
    source_type: VulnerabilitySourceType
    cve_id: str | None = None
    cwe_id: str | None = None
    affected_service: str
    commit_sha: str
    target_snapshot_id: str
    codeowners_entry: list[str] = Field(default_factory=list)
    git_velocity_owner: str | None = None
    routing_issue_queue_ref: str | None = None
    exposure_tier: ExposureTier
    trust_ring: TrustRing
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    enrichment_status: EnrichmentStatus
    repro_status: ReproStatus
    priority_score: float
    repro_script_ref: str | None = None
    oracle_spec_hash: str | None = None
    trace_artifact_ref: str | None = None
    control_id: str | None = None
    mitigation_type: ControlType | None = None
    mitigation_artifact_ref: str | None = None
    lower_env_validation: LowerEnvValidationStatus | None = None
    false_positive_score: float | None = None
    rollback_spec_ref: str | None = None
    enforcement_state: EnforcementState | None = None
    shadow_telemetry_digest: dict[str, Any] = Field(default_factory=dict)
    hitl_attestation_token_hash: str | None = None
    rollout_timestamp: datetime | None = None
    health_check_status: str | None = None
    active_error_budget_consumption: float | None = None
    evidence_bundle_hash: str | None = None
