"""Declarative reactive EventBus workflow subscriptions (Sections 6 & 7)."""

from __future__ import annotations

from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    EnrichmentStatus,
    MutatorPrincipal,
    NodeType,
    PRStatus,
    ReproStatus,
    RolloutState,
    TicketState,
)
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.ports.bus import EventBus, WorkflowSubscription
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.scoring import BlastRadiusScorer
from wattle_ward_core.workflows.enrichment import EnrichmentWorkflow
from wattle_ward_core.workflows.mitigation import MitigationSynthesisWorkflow
from wattle_ward_core.workflows.naked_repro_gate import NakedReproGateWorkflow
from wattle_ward_core.workflows.verification import TwoStageVerificationWorkflow


def register_default_subscriptions(
    *,
    bus: EventBus,
    graph_service: SymbolicGraphService,
    scorer: BlastRadiusScorer,
    enrichment_workflow: EnrichmentWorkflow | None = None,
    verification_workflow: TwoStageVerificationWorkflow | None = None,
    mitigation_workflow: MitigationSynthesisWorkflow | None = None,
    naked_repro_workflow: NakedReproGateWorkflow | None = None,
    fact_queue_routed: bool = False,
) -> None:
    """Wire reactive NodeState-change triggers onto the EventBus.

    When `fact_queue_routed=True`, FactQueue + `core-lifecycle-rules` own the primary
    lifecycle transitions (enrichment, verification, mitigation, remediation, naked repro,
    deployments, tickets), so EventBus only registers direct/out-of-band safety listeners
    (`control_rolled_back_reopen_alerts`, `environment_tier_rescore`) to prevent split-brain
    double-firing.
    """

    if not fact_queue_routed:
        # 1. VulnerabilityNode created (enrichment_status=pending) -> EnrichmentWorkflow
        if enrichment_workflow is not None:

            async def _on_vuln_pending_enrichment(event: StateChangeEvent) -> None:
                await enrichment_workflow.enrich_vulnerability(
                    event.node_id,
                    triggering_event_hash=event.state_version_hash,
                )

            bus.subscribe(
                WorkflowSubscription(
                    subscription_id="vuln_created_enrich",
                    node_type=NodeType.VULNERABILITY,
                    operation="create",
                    field_name="enrichment_status",
                    new_value=EnrichmentStatus.PENDING.value,
                    handler=_on_vuln_pending_enrichment,
                )
            )

        # 2. VulnerabilityNode (enrichment_status: pending -> validated) -> TwoStageVerificationWorkflow
        if verification_workflow is not None:

            async def _on_vuln_enriched_verify(event: StateChangeEvent) -> None:
                await verification_workflow.execute(event.node_id)

            bus.subscribe(
                WorkflowSubscription(
                    subscription_id="vuln_enriched_verify",
                    node_type=NodeType.VULNERABILITY,
                    field_name="enrichment_status",
                    new_value=EnrichmentStatus.VALIDATED.value,
                    handler=_on_vuln_enriched_verify,
                )
            )

        # 3. VulnerabilityNode (repro_status: unverified -> confirmed) -> MitigationSynthesisWorkflow
        if mitigation_workflow is not None:

            async def _on_vuln_confirmed_mitigate(event: StateChangeEvent) -> None:
                await mitigation_workflow.synthesize_and_shadow(event.node_id)

            bus.subscribe(
                WorkflowSubscription(
                    subscription_id="vuln_confirmed_mitigate",
                    node_type=NodeType.VULNERABILITY,
                    field_name="repro_status",
                    old_value=ReproStatus.UNVERIFIED.value,
                    new_value=ReproStatus.CONFIRMED.value,
                    handler=_on_vuln_confirmed_mitigate,
                )
            )

        # 4. PRNode (status: open -> merged) -> Naked Repro Gate
        if naked_repro_workflow is not None:

            async def _on_pr_merged_naked_repro(event: StateChangeEvent) -> None:
                await naked_repro_workflow.evaluate_merged_pr(event.node_id)

            bus.subscribe(
                WorkflowSubscription(
                    subscription_id="pr_merged_naked_repro_gate",
                    node_type=NodeType.PR,
                    field_name="status",
                    old_value=PRStatus.OPEN.value,
                    new_value=PRStatus.MERGED.value,
                    handler=_on_pr_merged_naked_repro,
                )
            )

        # 5. DeploymentNode (rollout_state: canary -> prod_100) -> Re-score open findings
        async def _on_deployment_prod_rescore(event: StateChangeEvent) -> None:
            dep = await graph_service.get_node(event.node_id)
            if not isinstance(dep, DeploymentNode):
                return
            for v in await graph_service.list_nodes(NodeType.VULNERABILITY):
                if isinstance(v, VulnerabilityNode) and v.affected_service == dep.service_id:
                    await scorer.score_vulnerability(
                        v.node_id, triggering_event_hash=event.state_version_hash
                    )

        bus.subscribe(
            WorkflowSubscription(
                subscription_id="deployment_prod100_rescore",
                node_type=NodeType.DEPLOYMENT,
                field_name="rollout_state",
                old_value=RolloutState.CANARY.value,
                new_value=RolloutState.PROD_100.value,
                handler=_on_deployment_prod_rescore,
            )
        )

        # 6. TicketNode (state -> deprecated / completed) -> Re-score linked vulnerabilities
        async def _on_ticket_deprecated_rescore(event: StateChangeEvent) -> None:
            edges = await graph_service.graph.get_edges(
                source_id=event.node_id, edge_type=EdgeType.TRACKS
            )
            for edge in edges:
                target = await graph_service.get_node(edge.target_id)
                if isinstance(target, VulnerabilityNode):
                    await scorer.score_vulnerability(
                        target.node_id, triggering_event_hash=event.state_version_hash
                    )

        bus.subscribe(
            WorkflowSubscription(
                subscription_id="ticket_deprecated_rescore",
                node_type=NodeType.TICKET,
                field_name="state",
                new_value=TicketState.DEPRECATED.value,
                handler=_on_ticket_deprecated_rescore,
            )
        )

    # 7. ControlNode (enforcement_state: enforced -> rolled_back) -> Re-open exposure alerts & re-score
    async def _on_control_rolled_back(event: StateChangeEvent) -> None:
        mit_edges = await graph_service.graph.get_edges(
            source_id=event.node_id, edge_type=EdgeType.MITIGATES
        )
        for edge in mit_edges:
            vuln = await graph_service.get_node(edge.target_id)
            if isinstance(vuln, VulnerabilityNode):
                reopened = vuln.model_copy(update={"exposure_alert_open": True})
                await graph_service.commit_node(
                    reopened,
                    mutator=MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
                    correlation_id=event.correlation_id,
                    hop_count=event.hop_count + 1,
                )
                await scorer.score_vulnerability(
                    vuln.node_id, triggering_event_hash=event.state_version_hash
                )

    bus.subscribe(
        WorkflowSubscription(
            subscription_id="control_rolled_back_reopen_alerts",
            node_type=NodeType.CONTROL,
            field_name="enforcement_state",
            old_value=EnforcementState.ENFORCED.value,
            new_value=EnforcementState.ROLLED_BACK.value,
            handler=_on_control_rolled_back,
        )
    )

    # 8. EnvironmentNode tier change -> Re-score child vulnerabilities
    async def _on_env_tier_changed(event: StateChangeEvent) -> None:
        traversal = await graph_service.query_blast_radius(event.node_id, depth=3)
        for node in traversal.nodes.values():
            if isinstance(node, VulnerabilityNode):
                await scorer.score_vulnerability(
                    node.node_id, triggering_event_hash=event.state_version_hash
                )

    bus.subscribe(
        WorkflowSubscription(
            subscription_id="environment_tier_rescore",
            node_type=NodeType.ENVIRONMENT,
            field_name="tier",
            handler=_on_env_tier_changed,
        )
    )
