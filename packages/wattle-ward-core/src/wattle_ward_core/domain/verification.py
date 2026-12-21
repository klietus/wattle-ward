"""Verification, oracle, evidence bundle, mitigation, remediation, and regression gate models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import ControlType, OracleAssertionType, ValidationStatus


class OracleSpec(BaseModel):
    """Deterministic pass/fail validation contract for Stage 2 and Naked Repro Gate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    assertion_type: OracleAssertionType
    expected_value: str

    def spec_hash(self) -> str:
        return sha256_canonical(self)


class ReportResultPayload(BaseModel):
    """Strict output tool payload emitted by Stage 1 SynthesisAgent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repro_script: str
    oracle_spec: OracleSpec
    execution_trace: str  # base64 encoded trace telemetry


class ReportValidationPayload(BaseModel):
    """Deterministic Stage 2 validation runner output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: ValidationStatus
    stdout: str
    stderr: str
    exit_code: int
    oracle_matched: bool


class ShadowTelemetryDigest(BaseModel):
    """Shadow-mode observation metrics compiled into an EvidenceBundle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    observation_window_hours: int = Field(ge=1)
    evaluated_requests: int = Field(ge=0)
    simulated_drops: int = Field(ge=0)
    false_positive_probability: float = Field(ge=0.0, le=1.0)
    p99_latency_delta_ms: float = Field(ge=0.0)


class EvidenceBundle(BaseModel):
    """Content-addressed, immutable evidence manifest required for HITL enforcement."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle_id: str = ""
    vulnerability_id: str
    target_service: str
    commit_sha: str
    reproduction_oracle_hash: str
    mitigation_artifact_hash: str
    rollback_spec_hash: str
    shadow_telemetry_digest: ShadowTelemetryDigest
    stage2_trace_ref: str = ""

    def with_computed_bundle_id(self) -> EvidenceBundle:
        payload = self.model_dump(mode="python", exclude={"bundle_id"})
        return self.model_copy(update={"bundle_id": sha256_canonical(payload)})


class MitigationProposal(BaseModel):
    """Declarative candidate mitigation and matching rollback_spec emitted by DefenseAgent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    control_type: ControlType
    mitigation_artifact: str
    rollback_spec: str
    target_cwe_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReplayResult(BaseModel):
    """Historical anonymized production traffic replay evaluation result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    corpus_id: str
    evaluated_requests: int = Field(ge=1)
    false_positives: int = Field(ge=0)
    false_positive_rate: float = Field(ge=0.0, le=1.0)
    p99_latency_delta_ms: float = Field(ge=0.0)


class RemediationPatchProposal(BaseModel):
    """Minimal-churn source patch emitted by RemediationAgent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_files: list[str]
    unified_diff: str
    summary: str
    line_churn: int = Field(ge=0)


class RemediationValidationResult(BaseModel):
    """Deterministic validation result for a candidate source code patch."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vulnerability_node_id: str
    canonical_id: str
    patch_artifact_ref: str
    repro_defeated: bool
    regression_suite_passed: bool
    ready_for_appsec_pr: bool
    target_files: list[str]
    line_churn: int
    validated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class OracleRegressionCheck(BaseModel):
    """Result of executing a single historical OracleNode against a release candidate image."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    oracle_node_id: str
    vulnerability_id: str
    repro_defeated: bool
    validation: ReportValidationPayload


class RegressionGateReport(BaseModel):
    """CI/CD Canonical Security Corpus gate outcome for a release candidate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    service_id: str
    candidate_image_digest: str
    passed: bool
    checks: list[OracleRegressionCheck] = Field(default_factory=list)
    retired_control_ids: list[str] = Field(default_factory=list)
    executed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RulesOfEngagement(BaseModel):
    """Deterministic scope guardrails emitted by Wattle Ward for offensive Stage 1 sidecars."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_url: str
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_playbooks: list[str] = Field(default_factory=lambda: ["web_app_exploit", "api_exploit"])
    prohibited_capabilities: list[str] = Field(
        default_factory=lambda: [
            "c2",
            "lateral_movement",
            "persistence",
            "credential_dumping",
            "active_directory_pivoting",
        ]
    )
    max_duration_s: int = Field(default=180, ge=5, le=1800)
    single_target_only: bool = True
    production_target_blocked: bool = True


class BypassCheckRound(BaseModel):
    """Record of one bounded Purple-Team adversarial WAF/control bypass hardening round."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    round_number: int = Field(ge=1)
    bypass_found: bool
    bypass_oracle_id: str | None = None
    bypass_repro_ref: str | None = None
    hardened_mitigation_ref: str | None = None
    notes: str = ""
