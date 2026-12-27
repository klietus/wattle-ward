"""Default preloaded lifecycle rule pack (`core-lifecycle-rules` v1) & idempotent bootstrapper."""

from __future__ import annotations

from datetime import UTC, datetime

from wattle_ward_core.domain.enums import FactType, NodeType, RuleActionType, RulePackState
from wattle_ward_core.domain.rules import (
    FieldPredicate,
    NeighborQueryPredicate,
    PredicateGroup,
    RuleAction,
    RulePackManifest,
    RulePackPointer,
    RulePackTransitionRecord,
    RuleWhen,
    SymbolicRule,
)
from wattle_ward_core.ports.rules import RuleSetProvider

DEFAULT_LIFECYCLE_PACK_ID = "core-lifecycle-rules"


def default_lifecycle_rule_pack() -> RulePackManifest:
    """Built-in v1 lifecycle rule pack preloaded on startup — launches every core workflow.

    Covers all 15 deterministic lifecycle rules across strata 0 and 1:
    1.  Vulnerability detected (pending) -> `enrichment` (`EnrichmentWorkflow`)
    2.  Vulnerability validated & reachable -> `two_stage_verification` (`TwoStageVerificationWorkflow`)
    3.  Vulnerability confirmed (Stage 2) -> `mitigation_synthesis` (`MitigationSynthesisWorkflow`)
    4.  Vulnerability confirmed (Stage 2) -> `code_remediation` (`CodeRemediationWorkflow`)
    5.  Vulnerability proven unused in prod code -> deprioritize + suppress sandbox spend
    6.  Critical CVSS (>= 9.0) vulnerability -> escalate priority floor 90 + critical derived fact
    7.  Canary deployment with candidate image -> `regression_gate` (`RegressionGateWorkflow`)
    8.  Production Ring-0 `prod_100` deployment -> escalate open vulns + `re_score` (`BlastRadiusScorer`)
    9.  Internet-facing endpoint exposed -> escalate linked open vulnerabilities
    10. Ring-0 production environment observed -> `re_score` (`BlastRadiusScorer`)
    11. Pull Request opened -> `pr_context_inheritance` (`PRContextInheritanceService`)
    12. Merged PR remediating vulnerabilities -> `naked_repro_gate` (`NakedReproGateWorkflow`)
    13. Docs-as-code ADR/ThreatModel changed -> `check_broken_invariants` (`LineageService`)
    14. Degraded edge control telemetry -> `zero_auth_rollback` (`ZeroAuthRollbackEngine`) + `re_score`
    15. Deprecated ticket -> `re_score` (`BlastRadiusScorer`)
    """
    return RulePackManifest(
        pack_id=DEFAULT_LIFECYCLE_PACK_ID,
        version=1,
        description=(
            "Preloaded default Wattle Ward lifecycle rules governing intake enrichment, "
            "reachability suppression, Ring-0/internet escalation, Naked Repro retirement, "
            "and control anomaly telemetry."
        ),
        owner_team="appsec-platform",
        tags=["default", "lifecycle", "preloaded"],
        rules=[
            SymbolicRule(
                rule_id="vuln_detected_dispatch_enrichment",
                stratum=0,
                priority=5,
                description="Dispatch enrichment pipeline when a pending vulnerability is observed.",
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.enrichment_status",
                                op="eq",
                                value="pending",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="enrichment",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="vuln_validated_reachable_dispatch_verification",
                stratum=0,
                priority=10,
                description=(
                    "Open exposure alert and dispatch Stage 1/2 verification when an enriched "
                    "vulnerability is validated and not proven unreachable."
                ),
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.enrichment_status",
                                op="eq",
                                value="validated",
                            ),
                            FieldPredicate(
                                field="fact.payload.reachability_verdict",
                                op="ne",
                                value="unreachable",
                            ),
                            FieldPredicate(
                                field="fact.payload.repro_status",
                                op="eq",
                                value="unverified",
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="subject",
                        fields={"exposure_alert_open": True},
                    ),
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="two_stage_verification",
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="vuln_confirmed_dispatch_mitigation",
                stratum=0,
                priority=12,
                description=(
                    "Launch MitigationSynthesisWorkflow when Stage 2 confirms exploitability."
                ),
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.repro_status",
                                op="eq",
                                value="confirmed",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="mitigation_synthesis",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="vuln_confirmed_dispatch_code_remediation",
                stratum=0,
                priority=13,
                description=(
                    "Launch CodeRemediationWorkflow in parallel when Stage 2 confirms exploitability."
                ),
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.repro_status",
                                op="eq",
                                value="confirmed",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="code_remediation",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="vuln_unused_dependency_deprioritize",
                stratum=0,
                priority=15,
                description=(
                    "Deprioritize and suppress sandbox reproduction when AST reachability proves "
                    "a dependency is unused in production code."
                ),
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.dependency_in_use",
                                op="eq",
                                value=False,
                            ),
                            FieldPredicate(
                                field="fact.payload.reachability_verdict",
                                op="eq",
                                value="unreachable",
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="subject",
                        fields={"priority_score": 5.0, "exposure_alert_open": False},
                    ),
                    RuleAction(
                        action=RuleActionType.EMIT_DERIVED_FACT,
                        derived_kind="repro_suppressed_unused_dependency",
                        derived_attributes={"reason": "dependency_not_in_use"},
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="vuln_critical_cvss_escalate",
                stratum=0,
                priority=20,
                description="Escalate critical CVSS (>= 9.0) vulnerabilities to priority floor 90.",
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.cwe_severity",
                                op="gte",
                                value=9.0,
                            )
                        ],
                        not_=[
                            FieldPredicate(
                                field="fact.payload.reachability_verdict",
                                op="eq",
                                value="unreachable",
                            )
                        ],
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.ADJUST_PRIORITY_SCORE,
                        target="subject",
                        delta=25.0,
                        floor=90.0,
                        reason="Critical CVSS >= 9.0 finding detected",
                    ),
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="subject",
                        fields={"exposure_alert_open": True},
                    ),
                    RuleAction(
                        action=RuleActionType.EMIT_DERIVED_FACT,
                        derived_kind="critical_exposure_detected",
                        derived_attributes={"severity_band": "critical"},
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="canary_deployment_triggers_regression_gate",
                stratum=0,
                priority=22,
                description=(
                    "Run the Canonical Security Corpus CI Regression Gate whenever a canary "
                    "deployment carries a candidate image digest."
                ),
                when=RuleWhen(
                    fact_types=[FactType.DEPLOYMENT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.rollout_state",
                                op="eq",
                                value="canary",
                            ),
                            FieldPredicate(
                                field="fact.payload.image_digest",
                                op="not_empty",
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="regression_gate",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="prod_ring0_rollout_escalates_open_vulns",
                stratum=0,
                priority=25,
                description=(
                    "Escalate open vulnerabilities and trigger re-score when a service rolls to "
                    "prod_100 in a Ring-0 production environment."
                ),
                when=RuleWhen(
                    fact_types=[FactType.DEPLOYMENT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.rollout_state",
                                op="eq",
                                value="prod_100",
                            ),
                            NeighborQueryPredicate(
                                from_field="fact.payload.environment_id",
                                node_type=NodeType.ENVIRONMENT,
                                where=[
                                    FieldPredicate(field="tier", op="eq", value="ring_0"),
                                    FieldPredicate(
                                        field="environment_kind", op="eq", value="production"
                                    ),
                                ],
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.ADJUST_PRIORITY_SCORE,
                        target="linked_open_vulnerabilities",
                        delta=20.0,
                        floor=85.0,
                        reason="Service promoted to Ring-0 production environment",
                    ),
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="linked_open_vulnerabilities",
                        fields={"exposure_alert_open": True},
                    ),
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="linked_open_vulnerabilities",
                        workflow="re_score",
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="internet_endpoint_exposed_escalates_vulns",
                stratum=0,
                priority=30,
                description=(
                    "Escalate linked open vulnerabilities when an internet-facing endpoint is exposed."
                ),
                when=RuleWhen(
                    fact_types=[FactType.ENDPOINT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.ingress",
                                op="eq",
                                value="internet_facing",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.ADJUST_PRIORITY_SCORE,
                        target="linked_open_vulnerabilities",
                        delta=15.0,
                        floor=75.0,
                        reason="Internet-facing endpoint exposed on affected service",
                    ),
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="linked_open_vulnerabilities",
                        fields={"exposure_alert_open": True},
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="env_ring0_prod_triggers_rescore",
                stratum=0,
                priority=35,
                description="Re-score blast radius when a production environment is Ring-0.",
                when=RuleWhen(
                    fact_types=[FactType.ENVIRONMENT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(field="fact.payload.tier", op="eq", value="ring_0"),
                            FieldPredicate(
                                field="fact.payload.environment_kind",
                                op="eq",
                                value="production",
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="re_score",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="pr_opened_triggers_context_inheritance",
                stratum=1,
                priority=8,
                description="Inherit upstream compliance, trust ring, and invariants on open PRs.",
                when=RuleWhen(
                    fact_types=[FactType.PR_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(field="fact.payload.status", op="eq", value="open"),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="pr_context_inheritance",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="pr_merge_triggers_naked_repro_gate",
                stratum=1,
                priority=10,
                description="Trigger Naked Repro Gate when a PR remediating vulnerabilities merges.",
                when=RuleWhen(
                    fact_types=[FactType.PR_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(field="fact.payload.status", op="eq", value="merged"),
                            FieldPredicate(
                                field="fact.payload.remediates_vuln_ids", op="not_empty"
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="naked_repro_gate",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="docs_invariant_changed_checks_broken_invariants",
                stratum=1,
                priority=12,
                description=(
                    "Run cross-repo broken-invariant detection whenever an ADR or ThreatModel updates."
                ),
                when=RuleWhen(
                    fact_types=[FactType.DOCS_INVARIANT_OBSERVED],
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="check_broken_invariants",
                    )
                ],
            ),
            SymbolicRule(
                rule_id="control_degraded_telemetry_emits_anomaly",
                stratum=1,
                priority=15,
                description=(
                    "Emit anomaly derived fact, trigger zero-auth rollback check, and re-score "
                    "when edge control telemetry breaches 5xx (>= 0.05%) or p99 (>= 5.0ms)."
                ),
                when=RuleWhen(
                    fact_types=[FactType.CONTROL_TELEMETRY_OBSERVED],
                    predicates=PredicateGroup(
                        any=[
                            FieldPredicate(
                                field="fact.payload.error_5xx_delta_pct",
                                op="gte",
                                value=0.05,
                            ),
                            FieldPredicate(
                                field="fact.payload.p99_latency_delta_ms",
                                op="gte",
                                value=5.0,
                            ),
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.EMIT_DERIVED_FACT,
                        derived_kind="edge_control_anomaly_detected",
                        derived_attributes={"requires_circuit_breaker_check": True},
                    ),
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="zero_auth_rollback",
                    ),
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="re_score",
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="ticket_deprecated_triggers_rescore",
                stratum=1,
                priority=20,
                description="Re-score tracked vulnerabilities when a linked ticket is deprecated.",
                when=RuleWhen(
                    fact_types=[FactType.TICKET_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.state",
                                op="eq",
                                value="deprecated",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="subject",
                        workflow="re_score",
                    )
                ],
            ),
        ],
    ).with_computed_hash()


def default_preloaded_rule_packs() -> list[RulePackManifest]:
    """Return all built-in default rule packs preloaded on first startup."""
    return [default_lifecycle_rule_pack()]


async def preload_default_rule_packs(
    rule_provider: RuleSetProvider,
    *,
    packs: list[RulePackManifest] | None = None,
) -> list[RulePackPointer]:
    """Idempotently preload default rule packs if no pointer exists yet for each pack_id.

    Never overwrites existing pointers (including customized active versions or rolled-back states).
    """
    installed: list[RulePackPointer] = []
    for pack in packs if packs is not None else default_preloaded_rule_packs():
        existing = await rule_provider.get_pointer(pack.pack_id)
        if existing is not None:
            continue
        stamped = pack if pack.content_hash else pack.with_computed_hash()
        await rule_provider.save_pack_version(stamped)
        pointer = RulePackPointer(
            pack_id=stamped.pack_id,
            active_version=stamped.version,
            active_content_hash=stamped.content_hash,
            latest_version=stamped.version,
            version_states={str(stamped.version): RulePackState.ACTIVE},
            updated_at=datetime.now(UTC),
            updated_by="system_preload",
            history=[
                RulePackTransitionRecord(
                    from_version=None,
                    to_version=stamped.version,
                    action="promote",
                    actor="system_preload",
                    reason="Preloaded built-in default lifecycle rule pack",
                )
            ],
        )
        committed = await rule_provider.commit_pointer(pointer, expected_etag=None)
        installed.append(committed)
    return installed
