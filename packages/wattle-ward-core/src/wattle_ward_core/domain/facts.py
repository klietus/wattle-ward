"""Fact-based contracts emitted by watchers onto the ordered FIFO FactQueue."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

import uuid6
from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    DataSensitivity,
    EnrichmentStatus,
    EnvironmentKind,
    ExposureTier,
    FactType,
    NodeType,
    ProjectState,
    PRStatus,
    ReachabilityVerdict,
    ReproStatus,
    RolloutState,
    TicketState,
    TrustRing,
    VulnerabilitySourceType,
)


class EnvironmentFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["environment_observed"] = "environment_observed"
    name: str
    environment_kind: EnvironmentKind = EnvironmentKind.PRODUCTION
    application_id: str | None = None
    tier: TrustRing = TrustRing.RING_2
    exposure_tier: ExposureTier = ExposureTier.INTERNAL_VPC
    compliance_domains: list[str] = Field(default_factory=list)
    active_status: bool = True
    cloud_account_ref: str | None = None
    base_url: str | None = None
    egress_allowlist: list[str] = Field(default_factory=list)
    auth_profile_ref: str | None = None
    regression_health_path: str | None = None
    repro_target_eligible: bool = False


class ApplicationFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["application_observed"] = "application_observed"
    name: str
    project_id: str | None = None
    owner_team: str = ""
    tier: TrustRing = TrustRing.RING_2
    compliance_scope: list[str] = Field(default_factory=list)
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    default_staging_env_id: str | None = None
    service_ids: list[str] = Field(default_factory=list)
    active_status: bool = True


class ProjectFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["project_observed"] = "project_observed"
    name: str
    state: ProjectState = ProjectState.ACTIVE
    owner_team: str = "unassigned"
    repo_urls: list[str] = Field(default_factory=list)
    compliance_scope: list[str] = Field(default_factory=list)
    trust_ring: TrustRing = TrustRing.RING_2
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    invariants: list[str] = Field(default_factory=list)
    owns_service_ids: list[str] = Field(default_factory=list)


class ServiceFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["service_observed"] = "service_observed"
    name: str = ""
    repo_url: str = ""
    commit_sha: str = ""
    codeowners: list[str] = Field(default_factory=list)
    git_velocity_owner: str | None = None
    routing_issue_queue_ref: str | None = None
    trust_ring: TrustRing = TrustRing.RING_2
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    deprecated: bool = False
    application_id: str | None = None
    environment_id: str | None = None
    partial_update: bool = False


class EndpointFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["endpoint_observed"] = "endpoint_observed"
    service_id: str
    method: str = "GET"
    path: str
    protocol: str = "http"
    ingress: ExposureTier = ExposureTier.INTERNAL_VPC
    auth_scheme: str = "unknown"
    api_version: str = "v1"
    commit_sha: str = ""


class DeploymentFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["deployment_observed"] = "deployment_observed"
    service_id: str
    environment_id: str
    rollout_state: RolloutState = RolloutState.PENDING
    image_digest: str = ""
    commit_sha: str = ""
    version_tag: str = ""
    replica_count: int = 1
    feature_flags: dict[str, bool] = Field(default_factory=dict)
    endpoint_ids: list[str] = Field(default_factory=list)
    bundled_pr_ids: list[str] = Field(default_factory=list)


class PullRequestFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["pr_observed"] = "pr_observed"
    repo: str
    pr_number: int
    title: str = ""
    status: PRStatus = PRStatus.OPEN
    commit_sha: str = ""
    author: str = ""
    candidate_image_digest: str | None = None
    remediates_vuln_ids: list[str] = Field(default_factory=list)
    advances_project_ids: list[str] = Field(default_factory=list)


class DocsInvariantFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["docs_invariant_observed"] = "docs_invariant_observed"
    doc_kind: Literal["adr", "threat_model"] = "threat_model"
    title: str
    adr_id: str = ""
    status: str = "accepted"
    repo_path: str = ""
    spec_hash: str = ""
    service_ids: list[str] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list)
    invariants: list[str] = Field(default_factory=list)
    assumed_controls: list[str] = Field(default_factory=list)
    commit_sha: str = ""


class TicketFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["ticket_observed"] = "ticket_observed"
    ticket_key: str
    title: str = ""
    state: TicketState = TicketState.ACTIVE
    epic_ref: str | None = None
    owner_team: str = ""
    project_id: str | None = None
    service_id: str | None = None
    deprecation_deadline: datetime | None = None
    feature_flag_key: str | None = None
    feature_flags: dict[str, bool] = Field(default_factory=dict)
    tracks_node_ids: list[str] = Field(default_factory=list)


class ControlTelemetryFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["control_telemetry_observed"] = "control_telemetry_observed"
    control_id: str
    health_check_status: str = "healthy"
    error_5xx_delta_pct: float = 0.0
    p99_latency_delta_ms: float = 0.0
    active_error_budget_consumption: float | None = None
    shadow_telemetry_digest: dict[str, Any] = Field(default_factory=dict)


class VulnerabilityFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["vulnerability_observed"] = "vulnerability_observed"
    source_type: VulnerabilitySourceType = VulnerabilitySourceType.CVE
    external_id: str | None = None
    cve_id: str | None = None
    cwe_id: str | None = None
    cwe_severity: float = 5.0
    affected_service: str = ""
    endpoint_id: str | None = None
    commit_sha: str = ""
    target_snapshot_id: str = ""
    exposure_tier: ExposureTier = ExposureTier.INTERNAL_VPC
    trust_ring: TrustRing = TrustRing.RING_2
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    affected_package: str | None = None
    affected_version: str | None = None
    affected_repos: list[str] = Field(default_factory=list)
    dependency_in_use: bool | None = None
    enrichment_status: EnrichmentStatus = EnrichmentStatus.PENDING
    reachability_verdict: ReachabilityVerdict = ReachabilityVerdict.UNKNOWN
    repro_status: ReproStatus = ReproStatus.UNVERIFIED


class AgentTaskReportedFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["agent_task_reported"] = "agent_task_reported"
    task_id: str
    run_id: str
    task_kind: AgentTaskKind
    agent_id: str
    report_status: str
    result_artifact_ref: str
    error_message: str = ""


class DerivedFactPayload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_kind: Literal["derived_fact"] = "derived_fact"
    derived_kind: str
    emitted_by_rule_id: str
    emitted_by_pack_id: str
    attributes: dict[str, Any] = Field(default_factory=dict)


FactPayload = Annotated[
    EnvironmentFactPayload
    | ApplicationFactPayload
    | ProjectFactPayload
    | ServiceFactPayload
    | EndpointFactPayload
    | DeploymentFactPayload
    | PullRequestFactPayload
    | DocsInvariantFactPayload
    | TicketFactPayload
    | ControlTelemetryFactPayload
    | VulnerabilityFactPayload
    | AgentTaskReportedFactPayload
    | DerivedFactPayload,
    Field(discriminator="fact_kind"),
]


class FactEnvelope(BaseModel):
    """Canonical immutable fact contract placed onto the causal FIFO FactQueue."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_id: str = Field(default_factory=lambda: f"fact-{uuid6.uuid7()}")
    schema_version: int = 1
    fact_type: FactType
    source_watcher: str
    external_delivery_id: str
    ordering_key: str
    subject_node_id: str
    subject_node_type: NodeType
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    enqueued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: FactPayload
    derivation_depth: int = Field(default=0, ge=0)
    parent_fact_id: str | None = None
    fact_hash: str = ""

    def compute_fact_hash(self) -> str:
        return sha256_canonical(
            {
                "fact_type": self.fact_type.value,
                "subject_node_id": self.subject_node_id,
                "subject_node_type": self.subject_node_type.value,
                "payload": self.payload.model_dump(mode="json"),
            }
        )

    def with_computed_hash(self) -> FactEnvelope:
        return self.model_copy(update={"fact_hash": self.compute_fact_hash()})


class FactChangeDelta(BaseModel):
    """Exact before/after diff captured when a FactEnvelope updates the Symbolic Graph."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subject_node_id: str
    subject_node_type: NodeType
    operation: Literal["create", "update", "observe"]
    changed_fields: list[str] = Field(default_factory=list)
    old_state: dict[str, Any] = Field(default_factory=dict)
    new_state: dict[str, Any] = Field(default_factory=dict)


FactUpcaster = Callable[[dict[str, Any]], dict[str, Any]]
_FACT_UPCASTERS: dict[tuple[FactType, int], FactUpcaster] = {}


def register_fact_upcaster(fact_type: FactType, from_version: int, upcaster: FactUpcaster) -> None:
    _FACT_UPCASTERS[(fact_type, from_version)] = upcaster


def clear_fact_upcasters() -> None:
    _FACT_UPCASTERS.clear()


def parse_fact(raw: dict[str, Any] | str | bytes) -> FactEnvelope:
    """Apply sequential schema upcasters and validate a raw dict/JSON into a typed FactEnvelope."""
    decoded: dict[str, Any] = json.loads(raw) if isinstance(raw, (str, bytes)) else dict(raw)
    payload = dict(decoded)
    ft = FactType(payload["fact_type"])
    ver = int(payload.get("schema_version", 1))
    while (ft, ver) in _FACT_UPCASTERS:
        payload = _FACT_UPCASTERS[(ft, ver)](payload)
        ver = int(payload.get("schema_version", ver + 1))
        payload["schema_version"] = ver
    env = FactEnvelope.model_validate(payload)
    return env if env.fact_hash else env.with_computed_hash()
