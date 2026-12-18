"""Deterministic Node Mutation Matrix and finite state machine enforcement."""

from __future__ import annotations

from dataclasses import dataclass

from wattle_ward_core.domain.canonical import VOLATILE_NODE_FIELDS
from wattle_ward_core.domain.enums import (
    EnforcementState,
    EnrichmentStatus,
    MutatorPrincipal,
    NodeType,
    ProjectState,
    PRStatus,
    ReproStatus,
    RolloutState,
    TicketState,
)
from wattle_ward_core.domain.errors import (
    IllegalStateTransitionError,
    UnauthorizedMutationError,
)
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode


@dataclass(frozen=True)
class NodeMutationRule:
    """Authoritative writer principals and optional field-level write restrictions."""

    allowed_mutators: frozenset[MutatorPrincipal]
    field_restrictions: dict[MutatorPrincipal, frozenset[str]]


CONTROL_STATE_TRANSITIONS: dict[EnforcementState, frozenset[EnforcementState]] = {
    EnforcementState.DRAFT: frozenset({EnforcementState.SHADOW, EnforcementState.ROLLED_BACK}),
    EnforcementState.SHADOW: frozenset({EnforcementState.ENFORCED, EnforcementState.ROLLED_BACK}),
    EnforcementState.ENFORCED: frozenset(
        {EnforcementState.QUEUED_FOR_RETIREMENT, EnforcementState.ROLLED_BACK}
    ),
    EnforcementState.QUEUED_FOR_RETIREMENT: frozenset(
        {EnforcementState.RETIRED, EnforcementState.ENFORCED, EnforcementState.ROLLED_BACK}
    ),
    EnforcementState.RETIRED: frozenset(),
    # Rolled-back controls MUST re-enter draft -> shadow -> enforced with a new HITL signature.
    EnforcementState.ROLLED_BACK: frozenset({EnforcementState.DRAFT}),
}

VULN_REPRO_TRANSITIONS: dict[ReproStatus, frozenset[ReproStatus]] = {
    ReproStatus.UNVERIFIED: frozenset(
        {ReproStatus.CONFIRMED, ReproStatus.NON_REPRODUCIBLE, ReproStatus.FLAKY}
    ),
    ReproStatus.FLAKY: frozenset(
        {ReproStatus.CONFIRMED, ReproStatus.NON_REPRODUCIBLE, ReproStatus.UNVERIFIED}
    ),
    ReproStatus.NON_REPRODUCIBLE: frozenset({ReproStatus.UNVERIFIED, ReproStatus.CONFIRMED}),
    ReproStatus.CONFIRMED: frozenset({ReproStatus.RESOLVED}),
    ReproStatus.RESOLVED: frozenset({ReproStatus.CONFIRMED}),
}

VULN_ENRICHMENT_TRANSITIONS: dict[EnrichmentStatus, frozenset[EnrichmentStatus]] = {
    EnrichmentStatus.PENDING: frozenset(
        {
            EnrichmentStatus.IN_PROGRESS,
            EnrichmentStatus.VALIDATED,
            EnrichmentStatus.NOT_APPLICABLE,
            EnrichmentStatus.FAILED,
        }
    ),
    EnrichmentStatus.IN_PROGRESS: frozenset(
        {EnrichmentStatus.VALIDATED, EnrichmentStatus.NOT_APPLICABLE, EnrichmentStatus.FAILED}
    ),
    EnrichmentStatus.FAILED: frozenset({EnrichmentStatus.PENDING, EnrichmentStatus.IN_PROGRESS}),
    EnrichmentStatus.NOT_APPLICABLE: frozenset(
        {EnrichmentStatus.PENDING, EnrichmentStatus.VALIDATED}
    ),
    EnrichmentStatus.VALIDATED: frozenset({EnrichmentStatus.PENDING}),
}

DEPLOYMENT_STATE_TRANSITIONS: dict[RolloutState, frozenset[RolloutState]] = {
    RolloutState.PENDING: frozenset({RolloutState.CANARY, RolloutState.PROD_100}),
    RolloutState.CANARY: frozenset({RolloutState.PROD_100, RolloutState.ROLLED_BACK}),
    RolloutState.PROD_100: frozenset({RolloutState.ROLLED_BACK}),
    RolloutState.ROLLED_BACK: frozenset({RolloutState.PENDING, RolloutState.CANARY}),
}

PR_STATE_TRANSITIONS: dict[PRStatus, frozenset[PRStatus]] = {
    PRStatus.OPEN: frozenset({PRStatus.MERGED, PRStatus.CLOSED}),
    PRStatus.CLOSED: frozenset({PRStatus.OPEN}),
    PRStatus.MERGED: frozenset(),
}

PROJECT_STATE_TRANSITIONS: dict[ProjectState, frozenset[ProjectState]] = {
    ProjectState.ACTIVE: frozenset({ProjectState.COMPLETED, ProjectState.DEPRECATED}),
    ProjectState.COMPLETED: frozenset({ProjectState.DEPRECATED}),
    ProjectState.DEPRECATED: frozenset(),
}

TICKET_STATE_TRANSITIONS: dict[TicketState, frozenset[TicketState]] = {
    TicketState.ACTIVE: frozenset(
        {TicketState.IN_PROGRESS, TicketState.COMPLETED, TicketState.DEPRECATED}
    ),
    TicketState.IN_PROGRESS: frozenset({TicketState.COMPLETED, TicketState.DEPRECATED}),
    TicketState.COMPLETED: frozenset({TicketState.DEPRECATED}),
    TicketState.DEPRECATED: frozenset(),
}

MUTATION_MATRIX: dict[NodeType, NodeMutationRule] = {
    NodeType.ENVIRONMENT: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.INFRA_WATCHER,
                MutatorPrincipal.DEPLOYMENT_WATCHER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={},
    ),
    NodeType.APPLICATION: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.INFRA_WATCHER,
                MutatorPrincipal.JIRA_WATCHER,
                MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={},
    ),
    NodeType.PROJECT: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.JIRA_WATCHER,
                MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={},
    ),
    NodeType.SERVICE: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.DEPLOYMENT_WATCHER,
                MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                MutatorPrincipal.INFRA_WATCHER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={},
    ),
    NodeType.ENDPOINT: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.DEPLOYMENT_WATCHER,
                MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={},
    ),
    NodeType.PR: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.GITHUB_WATCHER,
                MutatorPrincipal.SYMBOLIC_RECONCILER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={
            MutatorPrincipal.SYMBOLIC_RECONCILER: frozenset(
                {
                    "origin_type",
                    "inherited_compliance_scope",
                    "inherited_trust_ring",
                    "inherited_invariants",
                    "inherited_oracle_hashes",
                    "extensions",
                }
            ),
        },
    ),
    NodeType.DEPLOYMENT: NodeMutationRule(
        allowed_mutators=frozenset(
            {MutatorPrincipal.DEPLOYMENT_WATCHER, MutatorPrincipal.SYSTEM_ADMIN}
        ),
        field_restrictions={},
    ),
    NodeType.VULNERABILITY: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.INTAKE_AGENT,
                MutatorPrincipal.ENRICHMENT_PIPELINE,
                MutatorPrincipal.ORACLE_RUNNER,
                MutatorPrincipal.NAKED_REPRO_GATE,
                MutatorPrincipal.BLAST_RADIUS_SCORER,
                MutatorPrincipal.SYMBOLIC_RECONCILER,
                MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={
            MutatorPrincipal.INTAKE_AGENT: frozenset(
                {
                    "external_id",
                    "source_type",
                    "cve_id",
                    "cwe_id",
                    "cwe_severity",
                    "affected_service",
                    "commit_sha",
                    "target_snapshot_id",
                    "dedup_fingerprint",
                    "exposure_tier",
                    "trust_ring",
                    "data_sensitivity",
                    "affected_package",
                    "affected_version",
                    "extensions",
                }
            ),
            MutatorPrincipal.ENRICHMENT_PIPELINE: frozenset(
                {
                    "enrichment_status",
                    "enrichment_artifact_refs",
                    "reachability_verdict",
                    "repro_hypotheses",
                    "cve_id",
                    "cwe_id",
                    "cwe_severity",
                    "target_snapshot_id",
                    "affected_package",
                    "affected_repos",
                    "dependency_in_use",
                    "extensions",
                }
            ),
            MutatorPrincipal.ORACLE_RUNNER: frozenset(
                {
                    "repro_status",
                    "repro_script_ref",
                    "oracle_spec_hash",
                    "trace_artifact_ref",
                    "exposure_alert_open",
                }
            ),
            MutatorPrincipal.NAKED_REPRO_GATE: frozenset(
                {
                    "repro_status",
                    "trace_artifact_ref",
                    "exposure_alert_open",
                }
            ),
            MutatorPrincipal.BLAST_RADIUS_SCORER: frozenset(
                {
                    "priority_score",
                    "exposure_tier",
                    "trust_ring",
                    "data_sensitivity",
                }
            ),
            MutatorPrincipal.SYMBOLIC_RECONCILER: frozenset(
                {
                    "priority_score",
                    "exposure_tier",
                    "trust_ring",
                    "data_sensitivity",
                    "exposure_alert_open",
                    "extensions",
                }
            ),
            MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER: frozenset({"exposure_alert_open"}),
        },
    ),
    NodeType.ORACLE: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.ORACLE_RUNNER,
                MutatorPrincipal.NAKED_REPRO_GATE,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={},
    ),
    NodeType.CONTROL: NodeMutationRule(
        allowed_mutators=frozenset(
            {
                MutatorPrincipal.POLICY_WATCHER,
                MutatorPrincipal.MITIGATION_ENGINE,
                MutatorPrincipal.HITL_ATTESTATION_GATE,
                MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
                MutatorPrincipal.GITHUB_WATCHER,
                MutatorPrincipal.NAKED_REPRO_GATE,
                MutatorPrincipal.SYSTEM_ADMIN,
            }
        ),
        field_restrictions={
            MutatorPrincipal.GITHUB_WATCHER: frozenset({"enforcement_state"}),
            MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER: frozenset(
                {
                    "enforcement_state",
                    "health_check_status",
                    "active_error_budget_consumption",
                }
            ),
            MutatorPrincipal.HITL_ATTESTATION_GATE: frozenset(
                {
                    "enforcement_state",
                    "hitl_attestation_token_hash",
                    "rollout_timestamp",
                }
            ),
            MutatorPrincipal.NAKED_REPRO_GATE: frozenset({"enforcement_state"}),
        },
    ),
    NodeType.THREAT_MODEL: NodeMutationRule(
        allowed_mutators=frozenset(
            {MutatorPrincipal.DOCS_AS_CODE_WATCHER, MutatorPrincipal.SYSTEM_ADMIN}
        ),
        field_restrictions={},
    ),
    NodeType.ADR: NodeMutationRule(
        allowed_mutators=frozenset(
            {MutatorPrincipal.DOCS_AS_CODE_WATCHER, MutatorPrincipal.SYSTEM_ADMIN}
        ),
        field_restrictions={},
    ),
    NodeType.TICKET: NodeMutationRule(
        allowed_mutators=frozenset({MutatorPrincipal.JIRA_WATCHER, MutatorPrincipal.SYSTEM_ADMIN}),
        field_restrictions={},
    ),
}


class MutationPolicy:
    """Enforces the Deterministic Node Mutation Matrix before any persistence write."""

    def validate(
        self,
        *,
        mutator: MutatorPrincipal,
        existing: BaseNode | None,
        candidate: BaseNode,
    ) -> list[str]:
        rule = MUTATION_MATRIX[candidate.node_type]
        if mutator not in rule.allowed_mutators:
            raise UnauthorizedMutationError(
                f"Principal '{mutator.value}' is not authorized to mutate '{candidate.node_type.value}'"
            )

        if existing is not None and existing.node_type != candidate.node_type:
            raise UnauthorizedMutationError(
                f"Cannot change node_type of '{candidate.node_id}' from "
                f"'{existing.node_type.value}' to '{candidate.node_type.value}'"
            )

        changed_fields = self._diff_fields(existing, candidate)

        if existing is None:
            # On creation, non-oracle principals may never pre-confirm a vulnerability
            # or pre-enforce a control.
            if (
                isinstance(candidate, VulnerabilityNode)
                and mutator not in {MutatorPrincipal.ORACLE_RUNNER, MutatorPrincipal.SYSTEM_ADMIN}
                and candidate.repro_status != ReproStatus.UNVERIFIED
            ):
                raise UnauthorizedMutationError(
                    f"Principal '{mutator.value}' cannot create VulnerabilityNode with "
                    f"repro_status='{candidate.repro_status.value}'"
                )
            if (
                isinstance(candidate, ControlNode)
                and mutator
                not in {MutatorPrincipal.HITL_ATTESTATION_GATE, MutatorPrincipal.SYSTEM_ADMIN}
                and candidate.enforcement_state == EnforcementState.ENFORCED
            ):
                raise UnauthorizedMutationError(
                    f"Principal '{mutator.value}' cannot create ControlNode directly in 'enforced' state"
                )
        else:
            allowed_fields = rule.field_restrictions.get(mutator)
            if allowed_fields is not None:
                forbidden = sorted(set(changed_fields) - allowed_fields)
                if forbidden:
                    raise UnauthorizedMutationError(
                        f"Principal '{mutator.value}' cannot mutate fields {forbidden} on "
                        f"'{candidate.node_type.value}'"
                    )

            self._validate_state_transitions(mutator, existing, candidate)

        return changed_fields

    def _diff_fields(self, existing: BaseNode | None, candidate: BaseNode) -> list[str]:
        cand_dict = candidate.model_dump(mode="python", exclude=set(VOLATILE_NODE_FIELDS))
        if existing is None:
            return sorted(cand_dict.keys())
        exist_dict = existing.model_dump(mode="python", exclude=set(VOLATILE_NODE_FIELDS))
        return sorted(k for k in cand_dict if cand_dict.get(k) != exist_dict.get(k))

    def _validate_state_transitions(
        self,
        mutator: MutatorPrincipal,
        existing: BaseNode,
        candidate: BaseNode,
    ) -> None:
        if isinstance(existing, ControlNode) and isinstance(candidate, ControlNode):
            old_s = existing.enforcement_state
            new_s = candidate.enforcement_state
            if old_s != new_s:
                if new_s not in CONTROL_STATE_TRANSITIONS[old_s]:
                    raise IllegalStateTransitionError(
                        f"Illegal ControlNode transition: '{old_s.value}' -> '{new_s.value}'"
                    )
                if (
                    new_s == EnforcementState.ENFORCED
                    and old_s == EnforcementState.SHADOW
                    and mutator != MutatorPrincipal.HITL_ATTESTATION_GATE
                ):
                    raise UnauthorizedMutationError(
                        "Only HITL_ATTESTATION_GATE may promote ControlNode shadow -> enforced"
                    )
                if new_s == EnforcementState.ROLLED_BACK and mutator not in {
                    MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
                    MutatorPrincipal.SYSTEM_ADMIN,
                }:
                    raise UnauthorizedMutationError(
                        "Only ROLLBACK_CIRCUIT_BREAKER may transition ControlNode to rolled_back"
                    )
        elif isinstance(existing, VulnerabilityNode) and isinstance(candidate, VulnerabilityNode):
            old_r = existing.repro_status
            new_r = candidate.repro_status
            if old_r != new_r and new_r not in VULN_REPRO_TRANSITIONS[old_r]:
                raise IllegalStateTransitionError(
                    f"Illegal VulnerabilityNode repro_status transition: '{old_r.value}' -> '{new_r.value}'"
                )
            old_e = existing.enrichment_status
            new_e = candidate.enrichment_status
            if old_e != new_e and new_e not in VULN_ENRICHMENT_TRANSITIONS[old_e]:
                raise IllegalStateTransitionError(
                    f"Illegal VulnerabilityNode enrichment_status transition: '{old_e.value}' -> '{new_e.value}'"
                )
        elif isinstance(existing, DeploymentNode) and isinstance(candidate, DeploymentNode):
            old_d = existing.rollout_state
            new_d = candidate.rollout_state
            if old_d != new_d and new_d not in DEPLOYMENT_STATE_TRANSITIONS[old_d]:
                raise IllegalStateTransitionError(
                    f"Illegal DeploymentNode transition: '{old_d.value}' -> '{new_d.value}'"
                )
        elif isinstance(existing, PRNode) and isinstance(candidate, PRNode):
            old_p = existing.status
            new_p = candidate.status
            if old_p != new_p and new_p not in PR_STATE_TRANSITIONS[old_p]:
                raise IllegalStateTransitionError(
                    f"Illegal PRNode transition: '{old_p.value}' -> '{new_p.value}'"
                )
        elif isinstance(existing, ProjectNode) and isinstance(candidate, ProjectNode):
            old_proj = existing.state
            new_proj = candidate.state
            if old_proj != new_proj and new_proj not in PROJECT_STATE_TRANSITIONS[old_proj]:
                raise IllegalStateTransitionError(
                    f"Illegal ProjectNode transition: '{old_proj.value}' -> '{new_proj.value}'"
                )
        elif isinstance(existing, TicketNode) and isinstance(candidate, TicketNode):
            old_t = existing.state
            new_t = candidate.state
            if old_t != new_t and new_t not in TICKET_STATE_TRANSITIONS[old_t]:
                raise IllegalStateTransitionError(
                    f"Illegal TicketNode transition: '{old_t.value}' -> '{new_t.value}'"
                )
