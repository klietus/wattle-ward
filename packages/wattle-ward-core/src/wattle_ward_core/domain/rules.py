"""Declarative symbolic rule DSL, flat-storage rule packs, dry-run reports, and governance models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

import uuid6
from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_canonical
from wattle_ward_core.domain.enums import (
    EdgeType,
    FactType,
    NodeType,
    RuleActionType,
    RulePackState,
)

PredicateOp = Literal[
    "eq",
    "ne",
    "in",
    "not_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "contains",
    "startswith",
    "not_empty",
    "exists",
    "regex",
]


class FieldPredicate(BaseModel):
    """Pure leaf predicate evaluating a dot-path field against a literal value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    field: str
    op: PredicateOp
    value: Any = None


class NeighborQueryPredicate(BaseModel):
    """Bounded graph neighborhood predicate evaluated against the live Symbolic Graph."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    from_field: str = "subject.node_id"
    edge_type: EdgeType | None = None
    direction: Literal["out", "in", "both"] = "both"
    node_type: NodeType | None = None
    max_depth: int = Field(default=2, ge=1, le=3)
    where: list[FieldPredicate] = Field(default_factory=list)
    min_matches: int = Field(default=1, ge=1)


class PredicateGroup(BaseModel):
    """Boolean combinator tree (`all` / `any` / `not`) over field and graph predicates."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    all: list[FieldPredicate | NeighborQueryPredicate] = Field(default_factory=list)
    any: list[FieldPredicate | NeighborQueryPredicate] = Field(default_factory=list)
    not_: list[FieldPredicate | NeighborQueryPredicate] = Field(default_factory=list, alias="not")


class RuleWhen(BaseModel):
    """Trigger specification and predicate guard for a SymbolicRule."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    fact_types: list[FactType] = Field(min_length=1)
    changed_fields: list[str] = Field(default_factory=list)
    predicates: PredicateGroup = Field(default_factory=PredicateGroup)


class RuleAction(BaseModel):
    """Typed, finite action emitted when a SymbolicRule fires."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: RuleActionType
    target: Literal["subject", "linked_open_vulnerabilities", "linked_prs"] = "subject"
    # For SET_NODE_FIELDS
    fields: dict[str, Any] = Field(default_factory=dict)
    # For UPSERT_EDGE
    edge_type: EdgeType | None = None
    edge_target_field: str | None = None
    edge_properties: dict[str, Any] = Field(default_factory=dict)
    # For ADJUST_PRIORITY_SCORE
    delta: float = 0.0
    floor: float | None = None
    ceiling: float | None = Field(default=100.0)
    reason: str = ""
    # For EMIT_DERIVED_FACT
    derived_kind: str = ""
    derived_attributes: dict[str, Any] = Field(default_factory=dict)
    # For DISPATCH_WORKFLOW
    workflow: str = ""


class SymbolicRule(BaseModel):
    """Single deterministic rule inside a versioned RulePackManifest."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1)
    stratum: int = Field(default=0, ge=0, le=10)
    priority: int = Field(default=100, ge=0, le=10000)
    enabled: bool = True
    description: str = ""
    when: RuleWhen
    then: list[RuleAction] = Field(min_length=1)


class RulePackManifest(BaseModel):
    """Immutable, versioned, content-addressed collection of symbolic rules."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str = Field(min_length=1)
    version: int = Field(default=1, ge=1)
    schema_version: int = 1
    description: str = ""
    owner_team: str = "appsec"
    tags: list[str] = Field(default_factory=list)
    parent_version: int | None = None
    rules: list[SymbolicRule] = Field(default_factory=list)
    content_hash: str = ""

    def compute_content_hash(self) -> str:
        canonical_payload = {
            "pack_id": self.pack_id,
            "version": self.version,
            "schema_version": self.schema_version,
            "rules": [r.model_dump(mode="json", by_alias=True) for r in self.rules],
        }
        return sha256_canonical(canonical_payload)

    def with_computed_hash(self) -> RulePackManifest:
        return self.model_copy(update={"content_hash": self.compute_content_hash()})


class RulePackTransitionRecord(BaseModel):
    """Immutable audit entry appended whenever a rule pack pointer changes state."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    from_version: int | None = None
    to_version: int | None = None
    action: Literal["propose", "validate", "shadow", "promote", "rollback"]
    actor: str
    reason: str = ""
    attestation_token_hash: str | None = None


class RulePackPointer(BaseModel):
    """Flat-storage pointer tracking active, shadow, and previous-active rollback versions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str
    active_version: int | None = None
    active_content_hash: str | None = None
    shadow_version: int | None = None
    shadow_content_hash: str | None = None
    previous_active_version: int | None = None
    previous_active_content_hash: str | None = None
    latest_version: int = 0
    version_states: dict[str, RulePackState] = Field(default_factory=dict)
    etag: str = ""
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str = "system"
    last_attestation_token_hash: str | None = None
    history: list[RulePackTransitionRecord] = Field(default_factory=list)


class RuleLintDiagnostic(BaseModel):
    """Static lint or Mutation Matrix diagnostic returned by RuleDesignerService."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    severity: Literal["error", "warning"]
    rule_id: str | None = None
    field: str = ""
    message: str
    suggestion: str = ""


class RuleMatchRecord(BaseModel):
    """Single rule firing recorded during reconciliation or dry-run evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str
    pack_version: int
    pack_hash: str
    rule_id: str
    stratum: int
    fact_id: str
    subject_node_id: str
    actions_count: int


class EffectiveNodeDiff(BaseModel):
    """Exact before/after field diff projected by dry-run evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: str
    node_type: NodeType
    changed_fields: list[str]
    before: dict[str, Any]
    after: dict[str, Any]


class EffectivePriorityDelta(BaseModel):
    """Projected priority score change on a VulnerabilityNode during dry-run evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vulnerability_id: str
    old_score: float
    new_score: float
    delta: float
    reasons: list[str] = Field(default_factory=list)


class EffectiveWorkflowTrigger(BaseModel):
    """Projected workflow dispatch emitted by a rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    workflow: str
    target_node_id: str
    rule_id: str
    pack_id: str


class BaselineComparisonDiff(BaseModel):
    """Exact delta between currently active rule packs and active + proposed rule pack."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    active_pack_version: int | None = None
    newly_affected_node_ids: list[str] = Field(default_factory=list)
    removed_effect_node_ids: list[str] = Field(default_factory=list)
    changed_node_ids: list[str] = Field(default_factory=list)
    new_workflow_triggers: list[EffectiveWorkflowTrigger] = Field(default_factory=list)
    removed_workflow_triggers: list[EffectiveWorkflowTrigger] = Field(default_factory=list)


class RuleDryRunReport(BaseModel):
    """Side-effect-free live-graph dry-run evaluation report for engineers & MCP agents."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str
    candidate_version: int
    candidate_content_hash: str
    evaluation_mode: str
    facts_evaluated: int
    rules_fired: list[RuleMatchRecord] = Field(default_factory=list)
    effective_node_diffs: list[EffectiveNodeDiff] = Field(default_factory=list)
    effective_edges_added: list[dict[str, Any]] = Field(default_factory=list)
    effective_priority_deltas: list[EffectivePriorityDelta] = Field(default_factory=list)
    effective_workflows_triggered: list[EffectiveWorkflowTrigger] = Field(default_factory=list)
    effective_derived_facts: list[dict[str, Any]] = Field(default_factory=list)
    baseline_diff_vs_active: BaselineComparisonDiff | None = None
    lint_diagnostics: list[RuleLintDiagnostic] = Field(default_factory=list)
    mutation_matrix_violations: list[str] = Field(default_factory=list)
    safe_to_propose: bool
    evaluation_duration_ms: float = 0.0
    side_effects_committed: Literal[False] = False
    deterministic_proof_ref: str = ""

    def with_computed_proof(self) -> RuleDryRunReport:
        payload = self.model_dump(
            mode="json", exclude={"evaluation_duration_ms", "deterministic_proof_ref"}
        )
        return self.model_copy(update={"deterministic_proof_ref": sha256_canonical(payload)})


class RuleValidationReport(BaseModel):
    """Static + dry-run replay validation report required before promotion."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str
    version: int
    content_hash: str
    passed: bool
    lint_diagnostics: list[RuleLintDiagnostic] = Field(default_factory=list)
    dry_run_report: RuleDryRunReport | None = None
    validated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    report_hash: str = ""

    def with_computed_hash(self) -> RuleValidationReport:
        payload = self.model_dump(mode="json", exclude={"validated_at", "report_hash"})
        return self.model_copy(update={"report_hash": sha256_canonical(payload)})


class RulePackProposal(BaseModel):
    """Persisted candidate rule pack proposal awaiting validation, shadow eval, and HITL promotion."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    proposal_id: str = Field(default_factory=lambda: f"rprop-{uuid6.uuid7().hex[:12]}")
    pack_id: str
    version: int
    content_hash: str
    state: RulePackState = RulePackState.PROPOSED
    proposed_by: str
    rationale: str = ""
    manifest: RulePackManifest
    validation_report: RuleValidationReport | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RulePackShadowDiff(BaseModel):
    """Divergence record emitted when a shadowed rule pack disagrees with the active pack."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str
    active_version: int | None
    shadow_version: int
    fact_id: str
    subject_node_id: str
    active_rules_fired: list[str]
    shadow_rules_fired: list[str]
    diverged: bool
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RulePromotionSubject(BaseModel):
    """Cryptographically signed payload binding a rule pack promotion to exact hashes & nonce."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    proposal_id: str
    pack_id: str
    version: int
    content_hash: str
    validation_report_hash: str
    challenge_nonce: str


class RulePromotionChallenge(BaseModel):
    """Short-lived single-use Ed25519 signing challenge for authenticated rule pack promotion."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    challenge_nonce: str
    subject: RulePromotionSubject
    issued_at: int
    expires_at: int
    signing_payload_b64: str


class RulePromotionAttestationToken(BaseModel):
    """Signed Ed25519 HITL attestation token required to promote a rule pack to ACTIVE."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    token_type: Literal["RULE_PACK_PROMOTION_AUTHORIZATION"] = "RULE_PACK_PROMOTION_AUTHORIZATION"
    issued_at: int
    expires_at: int
    subject: RulePromotionSubject
    signer_identity: str
    key_id: str = "default"
    signature: str

    def signing_payload(self) -> dict[str, Any]:
        return {
            "token_type": self.token_type,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "subject": self.subject.model_dump(mode="python"),
        }

    def canonical_signing_bytes(self) -> bytes:
        return canonical_json_bytes(self.signing_payload())


class RulePackRollbackReceipt(BaseModel):
    """Immutable receipt returned by <100ms zero-auth emergency rule pack rollback."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack_id: str
    reverted_from_version: int | None
    restored_to_version: int | None
    restored_content_hash: str | None
    reason: str
    trigger_source: str
    executed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_ms: float
    within_slo: bool
