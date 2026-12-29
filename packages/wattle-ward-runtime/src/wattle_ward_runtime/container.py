"""WattleWardContainer — async composition root wiring all ports, gates, workflows, and governance."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from wattle_ward_core.domain.auth import OAuthRoleMapping, Role
from wattle_ward_core.domain.enums import (
    DebounceMode,
    GateAction,
    MutatorPrincipal,
    ReachabilityVerdict,
)
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.domain.ingestion import (
    DebouncePolicy,
    FeedEventEnvelope,
    FeedGateCalibration,
    GateDecision,
)
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.rules import EffectiveWorkflowTrigger
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.governance.attestation import HITLAttestationGate
from wattle_ward_core.governance.circuit_breaker import (
    CircuitBreakerMonitor,
    CircuitBreakerStateStore,
)
from wattle_ward_core.governance.rollback import ZeroAuthRollbackEngine
from wattle_ward_core.ingestion.gate import FeedDecisionGateEngine
from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.auth import OAuthTokenVerifier, SystemTokenService
from wattle_ward_core.ports.bug_bounty import BugBountyExtractor, BugBountySafetyClassifier
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import RepoInspector
from wattle_ward_core.ports.execution import (
    SandboxRunner,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import PollingWatcher, SchedulerLeaseStore
from wattle_ward_core.ports.security import EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import MetricsProvider, TelemetryProvider
from wattle_ward_core.rules.defaults import preload_default_rule_packs
from wattle_ward_core.rules.designer import RuleDesignerService, RuleDryRunEvaluator
from wattle_ward_core.rules.evaluator import SymbolicRuleEvaluator
from wattle_ward_core.rules.governance import RulePackGovernanceService
from wattle_ward_core.rules.reconciler import FactReconciler
from wattle_ward_core.scheduler.coordinator import (
    DistributedWorkerCoordinator,
    ScheduledJobSpec,
)
from wattle_ward_core.services.agent_tasks import (
    WORKFLOW_TO_TASK_KIND,
    AgentTaskCoordinator,
)
from wattle_ward_core.services.auth import AuthService
from wattle_ward_core.services.environment_resolver import EnvironmentTargetResolver
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.inheritance import PRContextInheritanceService
from wattle_ward_core.services.intake import VulnerabilityIntakeService
from wattle_ward_core.services.lineage import LineageService
from wattle_ward_core.services.scoring import BlastRadiusScorer
from wattle_ward_core.watchers.bug_bounty import BugBountyWatcher
from wattle_ward_core.watchers.cartography import CartographySnapshotWatcher
from wattle_ward_core.watchers.deployment_infra import DeploymentInfraWatcher
from wattle_ward_core.watchers.docs_as_code import DocsAsCodeWatcher
from wattle_ward_core.watchers.edge_telemetry import EdgeTelemetryAlertWatcher
from wattle_ward_core.watchers.findings import VulnerabilityFindingWatcher
from wattle_ward_core.watchers.github_org import GitHubOrgWebhookWatcher
from wattle_ward_core.watchers.github_pr import GitHubPRWatcher
from wattle_ward_core.watchers.jira_project import JiraProjectWatcher
from wattle_ward_core.watchers.policy_control import PolicyControlWatcher
from wattle_ward_core.workflows.enrichment import EnrichmentWorkflow
from wattle_ward_core.workflows.mitigation import MitigationSynthesisWorkflow
from wattle_ward_core.workflows.naked_repro_gate import NakedReproGateWorkflow
from wattle_ward_core.workflows.regression_gate import RegressionGateWorkflow
from wattle_ward_core.workflows.remediation import CodeRemediationWorkflow
from wattle_ward_core.workflows.subscriptions import register_default_subscriptions
from wattle_ward_core.workflows.verification import TwoStageVerificationWorkflow

from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.registry import ProviderRegistry
from wattle_ward_runtime.soc import SOCEventHub


def default_feed_calibrations() -> dict[str, FeedGateCalibration]:
    """Default per-feed calibration profiles for all 6 ingestion channels."""
    return {
        "cve_findings": FeedGateCalibration(
            feed_id="cve_findings",
            calibration_version="cve-v1",
            dedup_ttl_seconds=600,
            debounce=DebouncePolicy(mode=DebounceMode.NONE, window_ms=0, max_wait_ms=0),
            default_route_targets=["service:intake"],
            required_payload_fields=["affected_service"],
            bypass_predicates={"trust_ring": ["ring_0"], "active_exploit": [True]},
        ),
        "github_pr": FeedGateCalibration(
            feed_id="github_pr",
            calibration_version="gh-v1",
            dedup_ttl_seconds=300,
            debounce=DebouncePolicy(mode=DebounceMode.NONE, window_ms=0, max_wait_ms=0),
            default_route_targets=["watcher:github_pr"],
            required_payload_fields=["repo", "pr_number"],
            bypass_predicates={"status": ["merged"]},
        ),
        "docs_as_code": FeedGateCalibration(
            feed_id="docs_as_code",
            calibration_version="dac-v1",
            dedup_ttl_seconds=300,
            default_route_targets=["watcher:docs_as_code"],
            required_payload_fields=["doc_type"],
        ),
        "jira_project": FeedGateCalibration(
            feed_id="jira_project",
            calibration_version="jira-v1",
            dedup_ttl_seconds=300,
            default_route_targets=["watcher:jira_project"],
        ),
        "deployments": FeedGateCalibration(
            feed_id="deployments",
            calibration_version="dep-v1",
            dedup_ttl_seconds=120,
            default_route_targets=["watcher:deployments"],
            bypass_predicates={"rollout_state": ["prod_100", "rolled_back"]},
        ),
        "policy_controls": FeedGateCalibration(
            feed_id="policy_controls",
            calibration_version="pol-v1",
            dedup_ttl_seconds=60,
            default_route_targets=["watcher:policy_controls"],
            required_payload_fields=["control_id"],
        ),
    }


class WattleWardContainer:
    """Composition root assembling all configured Wattle Ward components cleanly."""

    def __init__(
        self,
        settings: WattleWardSettings | None = None,
        *,
        registry: ProviderRegistry | None = None,
        decision_model_override: CalibratedDecisionModel | None = None,
        metrics_provider_override: MetricsProvider | None = None,
        telemetry_override: TelemetryProvider | None = None,
        oauth_verifier_override: OAuthTokenVerifier | None = None,
        bounty_classifier_override: BugBountySafetyClassifier | None = None,
        bounty_extractor_a_override: BugBountyExtractor | None = None,
        bounty_extractor_b_override: BugBountyExtractor | None = None,
        calibrations: dict[str, FeedGateCalibration] | None = None,
    ) -> None:
        self.settings = settings or WattleWardSettings()
        self.registry = registry or ProviderRegistry()
        cfg = self.settings.to_adapter_config()

        # Resolve telemetry & metrics backend dynamically via entry-point ProviderRegistry
        self.metrics_provider: MetricsProvider = (
            metrics_provider_override
            or self.registry.build_metrics_provider(
                self.settings.metrics_backend,
                cfg,
                adapter_provider_name=self.settings.graph_backend,
            )
        )
        self.telemetry: TelemetryProvider = (
            telemetry_override
            or self.registry.build_telemetry_provider(
                self.settings.graph_backend,
                cfg,
                metrics=self.metrics_provider,
            )
        )

        # Resolve ports dynamically via entry-point ProviderRegistry
        self.graph_store: GraphStore = self.registry.get_adapter_provider(
            self.settings.graph_backend
        ).build_graph_store(cfg)
        self.ledger_store: LedgerStore = self.registry.get_adapter_provider(
            self.settings.ledger_backend
        ).build_ledger_store(cfg)
        self.gate_state_store: GateStateStore = self.registry.get_adapter_provider(
            self.settings.gate_state_backend
        ).build_gate_state_store(cfg)
        self.artifact_store: ArtifactStore = self.registry.get_adapter_provider(
            self.settings.artifacts_backend
        ).build_artifact_store(cfg)
        self.event_bus: EventBus = self.registry.get_adapter_provider(
            self.settings.bus_backend
        ).build_event_bus(cfg, self.ledger_store)
        self.sandbox_runner: SandboxRunner = self.registry.get_adapter_provider(
            self.settings.sandbox_backend
        ).build_sandbox_runner(cfg)
        self.key_verifier: KeyVerifier = self.registry.get_adapter_provider(
            self.settings.key_verifier_backend
        ).build_key_verifier(cfg)
        self.edge_enforcer: EdgeEnforcer = self.registry.get_adapter_provider(
            self.settings.enforcer_backend
        ).build_edge_enforcer(cfg)
        self.fact_queue: FactQueue = self.registry.build_fact_queue(
            self.settings.fact_queue_backend, cfg
        )
        self.rule_set_provider: RuleSetProvider = self.registry.build_rule_set_provider(
            self.settings.rules_backend, cfg
        )
        self.scheduler_lease_store: SchedulerLeaseStore = self.registry.build_scheduler_lease_store(
            self.settings.scheduler_lease_backend, cfg
        )
        self.agent_task_queue: AgentTaskQueue = self.registry.build_agent_task_queue(
            self.settings.agent_task_queue_backend, cfg
        )
        self.system_token_service: SystemTokenService = self.registry.build_system_token_service(
            self.settings.auth_backend, cfg
        )
        self.oauth_token_verifier: OAuthTokenVerifier = (
            oauth_verifier_override
            or self.registry.build_oauth_token_verifier(self.settings.auth_backend, cfg)
        )
        self.auth_service = AuthService(
            token_service=self.system_token_service,
            oauth_verifier=self.oauth_token_verifier,
            role_mapping=OAuthRoleMapping(
                default_role=Role(self.settings.oauth_default_role),
                admin_groups=[
                    g.strip() for g in self.settings.oauth_admin_groups.split(",") if g.strip()
                ],
                appsec_groups=[
                    g.strip() for g in self.settings.oauth_appsec_groups.split(",") if g.strip()
                ],
                operator_groups=[
                    g.strip() for g in self.settings.oauth_operator_groups.split(",") if g.strip()
                ],
                responder_groups=[
                    g.strip() for g in self.settings.oauth_responder_groups.split(",") if g.strip()
                ],
                agent_groups=[
                    g.strip() for g in self.settings.oauth_agent_groups.split(",") if g.strip()
                ],
            ),
            telemetry=self.telemetry,
        )

        self.decision_model: CalibratedDecisionModel = (
            decision_model_override
            or self.registry.build_decision_model(self.settings.decision_model_provider, cfg)
        )
        (
            self.synthesis_agent,
            self.defense_agent,
            self.remediation_agent,
            self.replay_engine,
        ) = self.registry.build_agents_and_replay(self.settings.sandbox_backend, cfg)

        self.repo_inspector: RepoInspector | None = self.registry.build_repo_inspector(
            self.settings.sandbox_backend, cfg
        )
        self.enrichment_providers = self.registry.build_enrichment_providers(
            self.settings.enrichment_provider_names(),
            adapter_provider_name=self.settings.sandbox_backend,
            config=cfg,
            repo_inspector=self.repo_inspector,
        )

        # Core deterministic services
        self.graph_service = SymbolicGraphService(
            graph=self.graph_store,
            ledger=self.ledger_store,
            bus=self.event_bus,
            telemetry=self.telemetry,
        )
        self.intake_service = VulnerabilityIntakeService(self.graph_service)
        self.inheritance_service = PRContextInheritanceService(self.graph_service)
        self.scorer = BlastRadiusScorer(self.graph_service)
        self.lineage_service = LineageService(self.graph_service)
        self.environment_resolver = EnvironmentTargetResolver(self.graph_service)

        # Calibrated feed decision gate
        self.feed_gate = FeedDecisionGateEngine(
            gate_state=self.gate_state_store,
            ledger=self.ledger_store,
            decision_model=self.decision_model,
            calibrations=calibrations or default_feed_calibrations(),
            telemetry=self.telemetry,
        )

        # Deterministic workflows
        transition_fact_queue = (
            self.fact_queue
            if (self.settings.enable_reactive_workflows and self.settings.preload_default_rules)
            else None
        )
        self.enrichment_workflow = EnrichmentWorkflow(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            providers=self.enrichment_providers,
            scorer=self.scorer,
            fact_queue=transition_fact_queue,
            telemetry=self.telemetry,
        )
        self.verification_workflow = TwoStageVerificationWorkflow(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            sandbox_runner=self.sandbox_runner,
            synthesis_agent=self.synthesis_agent,
            environment_resolver=self.environment_resolver,
            fact_queue=transition_fact_queue,
            telemetry=self.telemetry,
        )
        self.mitigation_workflow = MitigationSynthesisWorkflow(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            sandbox_runner=self.sandbox_runner,
            defense_agent=self.defense_agent,
            replay_engine=self.replay_engine,
            enforcer=self.edge_enforcer,
            environment_resolver=self.environment_resolver,
            telemetry=self.telemetry,
            adversarial_agent=(
                self.synthesis_agent if self.settings.purple_team_max_bypass_rounds > 0 else None
            ),
            max_bypass_rounds=self.settings.purple_team_max_bypass_rounds,
        )
        self.remediation_workflow = CodeRemediationWorkflow(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            sandbox_runner=self.sandbox_runner,
            remediation_agent=self.remediation_agent,
        )
        self.naked_repro_workflow = NakedReproGateWorkflow(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            sandbox_runner=self.sandbox_runner,
            enforcer=self.edge_enforcer,
        )
        self.regression_gate_workflow = RegressionGateWorkflow(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            sandbox_runner=self.sandbox_runner,
            enforcer=self.edge_enforcer,
        )

        # Governance engines
        self.attestation_gate = HITLAttestationGate(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            key_verifier=self.key_verifier,
            enforcer=self.edge_enforcer,
            token_ttl_seconds=self.settings.hitl_token_ttl_seconds,
            telemetry=self.telemetry,
        )
        self.rollback_engine = ZeroAuthRollbackEngine(
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            enforcer=self.edge_enforcer,
            telemetry=self.telemetry,
        )
        self.circuit_breaker = CircuitBreakerMonitor(
            self.rollback_engine,
            state_store=(
                self.gate_state_store
                if isinstance(self.gate_state_store, CircuitBreakerStateStore)
                else None
            ),
            telemetry=self.telemetry,
        )

        # Durable Agent Task Coordinator & Workflow Run Status
        self.agent_task_coordinator = AgentTaskCoordinator(
            task_queue=self.agent_task_queue,
            fact_queue=self.fact_queue,
            graph_service=self.graph_service,
            artifacts=self.artifact_store,
            enrichment_workflow=self.enrichment_workflow,
            verification_workflow=self.verification_workflow,
            mitigation_workflow=self.mitigation_workflow,
            remediation_workflow=self.remediation_workflow,
            environment_resolver=self.environment_resolver,
            telemetry=self.telemetry,
        )

        # Symbolic Rules Engine, Designer, Dry-Run Evaluator, FIFO Reconciler & Rule Governance
        self.rule_evaluator = SymbolicRuleEvaluator()
        self.rule_designer = RuleDesignerService()
        self.rule_dry_run_evaluator = RuleDryRunEvaluator(
            graph_store=self.graph_store,
            rule_provider=self.rule_set_provider,
            evaluator=self.rule_evaluator,
            telemetry=self.telemetry,
        )
        self.fact_reconciler = FactReconciler(
            graph_service=self.graph_service,
            fact_queue=self.fact_queue,
            rule_provider=self.rule_set_provider,
            evaluator=self.rule_evaluator,
            workflow_dispatcher=(
                self._dispatch_reconciler_workflow
                if self.settings.enable_reactive_workflows
                else None
            ),
            agent_report_handler=self.agent_task_coordinator.process_reported_task,
            telemetry=self.telemetry,
        )
        self.rule_governance = RulePackGovernanceService(
            rule_provider=self.rule_set_provider,
            dry_run_evaluator=self.rule_dry_run_evaluator,
            key_verifier=self.key_verifier,
            ledger=self.ledger_store,
            telemetry=self.telemetry,
            token_ttl_seconds=self.settings.hitl_token_ttl_seconds,
        )

        # Scoped deterministic watchers (all route strictly through FactQueue -> FactReconciler)
        watcher_reconciler = self.fact_reconciler if self.settings.watchers_auto_reconcile else None
        self.findings_watcher = VulnerabilityFindingWatcher(
            self.fact_queue, reconciler=watcher_reconciler, telemetry=self.telemetry
        )
        self.github_watcher = GitHubPRWatcher(
            self.fact_queue, reconciler=watcher_reconciler, telemetry=self.telemetry
        )
        self.docs_watcher = DocsAsCodeWatcher(
            self.fact_queue, reconciler=watcher_reconciler, telemetry=self.telemetry
        )
        self.jira_watcher = JiraProjectWatcher(
            self.fact_queue, reconciler=watcher_reconciler, telemetry=self.telemetry
        )
        self.deployment_watcher = DeploymentInfraWatcher(
            self.fact_queue, reconciler=watcher_reconciler, telemetry=self.telemetry
        )
        self.policy_watcher = PolicyControlWatcher(
            self.fact_queue, reconciler=watcher_reconciler, telemetry=self.telemetry
        )

        # Zero-touch out-of-band watchers (no repo/CI changes required)
        self.github_org_watcher = GitHubOrgWebhookWatcher(
            fact_queue=self.fact_queue,
            telemetry=self.telemetry,
        )
        self.edge_telemetry_watcher = EdgeTelemetryAlertWatcher(
            fact_queue=self.fact_queue,
            circuit_breaker=self.circuit_breaker,
            telemetry=self.telemetry,
        )
        self.cartography_watcher = CartographySnapshotWatcher(
            fact_queue=self.fact_queue,
            telemetry=self.telemetry,
        )
        default_bounty_cls, default_bounty_ext_a, default_bounty_ext_b = (
            self.registry.build_bug_bounty_pipeline(self.settings.sandbox_backend, cfg)
        )
        self.bounty_classifier: BugBountySafetyClassifier = (
            bounty_classifier_override or default_bounty_cls
        )
        self.bounty_extractor_a: BugBountyExtractor = (
            bounty_extractor_a_override or default_bounty_ext_a
        )
        self.bounty_extractor_b: BugBountyExtractor = (
            bounty_extractor_b_override or default_bounty_ext_b
        )
        self.bug_bounty_watcher = BugBountyWatcher(
            fact_queue=self.fact_queue,
            classifier=self.bounty_classifier,
            extractor_a=self.bounty_extractor_a,
            extractor_b=self.bounty_extractor_b,
            decision_model=self.decision_model,
            artifacts=self.artifact_store,
            reconciler=watcher_reconciler,
            arbiter_confidence_floor=self.settings.bounty_arbiter_confidence_floor,
            telemetry=self.telemetry,
        )
        self.polling_watchers: list[PollingWatcher] = self.registry.build_polling_watchers(
            self.settings.sandbox_backend,
            cfg,
            repo_inspector=self.repo_inspector,
        )

        # Scaled-out distributed scheduler & role-based worker coordinator
        self.worker_coordinator = DistributedWorkerCoordinator(
            lease_store=self.scheduler_lease_store,
            fact_queue=self.fact_queue,
            worker_id=self.settings.worker_id,
            telemetry=self.telemetry,
        )
        self._register_default_scheduled_jobs()

        if self.settings.enable_reactive_workflows:
            register_default_subscriptions(
                bus=self.event_bus,
                graph_service=self.graph_service,
                scorer=self.scorer,
                enrichment_workflow=self.enrichment_workflow,
                verification_workflow=self.verification_workflow,
                mitigation_workflow=self.mitigation_workflow,
                naked_repro_workflow=self.naked_repro_workflow,
                fact_queue_routed=self.settings.preload_default_rules,
            )

        # Live SOC Operations Console SSE event broadcaster (always active on EventBus)
        self.soc_hub = SOCEventHub()
        self.soc_hub.register_bus_listeners(self)

        self._started = False

    async def _dispatch_reconciler_workflow(self, trigger: EffectiveWorkflowTrigger) -> None:
        """Route symbolic rule workflow intents to sync tracked runs or durable async AgentTaskQueue."""
        wf = trigger.workflow
        target = trigger.target_node_id

        if self.settings.workflow_execution_mode == "async_queue" and wf in WORKFLOW_TO_TASK_KIND:
            await self.agent_task_coordinator.dispatch_workflow_task(
                workflow_name=wf,
                subject_node_id=target,
                triggering_rule_id=trigger.rule_id,
            )
            return

        if wf == "enrichment":
            await self.agent_task_coordinator.execute_sync_tracked_workflow(
                workflow_name=wf,
                subject_node_id=target,
                triggering_rule_id=trigger.rule_id,
                coro_factory=lambda: self.enrichment_workflow.enrich_vulnerability(target),
            )
        elif wf == "two_stage_verification":
            await self.agent_task_coordinator.execute_sync_tracked_workflow(
                workflow_name=wf,
                subject_node_id=target,
                triggering_rule_id=trigger.rule_id,
                coro_factory=lambda: self.verification_workflow.execute(target),
            )
        elif wf == "mitigation_synthesis":
            await self.agent_task_coordinator.execute_sync_tracked_workflow(
                workflow_name=wf,
                subject_node_id=target,
                triggering_rule_id=trigger.rule_id,
                coro_factory=lambda: self.mitigation_workflow.synthesize_and_shadow(target),
            )
        elif wf == "code_remediation":
            await self.agent_task_coordinator.execute_sync_tracked_workflow(
                workflow_name=wf,
                subject_node_id=target,
                triggering_rule_id=trigger.rule_id,
                coro_factory=lambda: self.remediation_workflow.generate_and_verify_patch(target),
            )
        elif wf == "naked_repro_gate":
            await self.agent_task_coordinator.execute_sync_tracked_workflow(
                workflow_name=wf,
                subject_node_id=target,
                triggering_rule_id=trigger.rule_id,
                coro_factory=lambda: self.naked_repro_workflow.evaluate_merged_pr(target),
            )
        elif wf == "regression_gate":
            dep = await self.graph_service.get_node(target)
            if isinstance(dep, DeploymentNode) and dep.image_digest:
                await self.agent_task_coordinator.execute_sync_tracked_workflow(
                    workflow_name=wf,
                    subject_node_id=target,
                    triggering_rule_id=trigger.rule_id,
                    coro_factory=lambda: self.regression_gate_workflow.evaluate_release_candidate(
                        service_id=dep.service_id,
                        candidate_image_digest=dep.image_digest,
                    ),
                )
        elif wf == "re_score":
            node = await self.graph_service.get_node(target)
            if node is not None and node.node_type.value == "vulnerability":
                await self.scorer.score_vulnerability(target)
            elif node is not None:
                # Traverse linked open vulnerabilities from Environment, Control, Ticket, Service, or Deployment
                vuln_ids_to_score: set[str] = set()
                traversal = await self.graph_service.query_blast_radius(target, depth=3)
                for n in traversal.nodes.values():
                    if n.node_type.value == "vulnerability":
                        vuln_ids_to_score.add(n.node_id)
                for vid in sorted(vuln_ids_to_score):
                    await self.scorer.score_vulnerability(vid)
        elif wf == "pr_context_inheritance":
            await self.inheritance_service.inherit_context(
                target, mutator=MutatorPrincipal.SYMBOLIC_RECONCILER
            )
        elif wf == "check_broken_invariants":
            await self.lineage_service.detect_broken_invariants()
        elif wf == "zero_auth_rollback":
            await self.rollback_engine.rollback_control(
                target,
                reason=f"rule_triggered:{trigger.rule_id}",
                trigger_source="symbolic_rule",
            )

    def _register_default_scheduled_jobs(self) -> None:
        async def _drain_facts() -> int:
            outcomes = await self.fact_reconciler.drain_queue(
                consumer_id=self.worker_coordinator.worker_id
            )
            return len(outcomes)

        async def _flush_debounces() -> int:
            flushed = await self.flush_debounced_feeds()
            return len(flushed)

        async def _replay_outbox() -> int:
            return await self.graph_service.replay_unpublished_events()

        async def _reap_agent_tasks() -> int:
            reaped = await self.agent_task_coordinator.reap_expired_tasks()
            return len(reaped)

        # Horizontal job (singleton=False): every reconciler worker consumes partitions in parallel
        self.worker_coordinator.register_job(
            ScheduledJobSpec(
                job_id="fact_reconciler_drain",
                role="reconciler",
                interval_seconds=self.settings.reconciler_poll_interval_s,
                lease_ttl_seconds=30.0,
                singleton=False,
                description="Horizontally scalable FIFO FactQueue reconciler drain",
            ),
            _drain_facts,
        )
        # Singleton maintenance jobs (fenced leader lease across N workers)
        self.worker_coordinator.register_job(
            ScheduledJobSpec(
                job_id="debounce_flusher",
                role="maintenance",
                interval_seconds=self.settings.maintenance_poll_interval_s,
                lease_ttl_seconds=max(self.settings.maintenance_poll_interval_s * 2.0, 30.0),
                singleton=True,
                description="Flush settled feed gate debounce buckets",
            ),
            _flush_debounces,
        )
        self.worker_coordinator.register_job(
            ScheduledJobSpec(
                job_id="outbox_replay",
                role="maintenance",
                interval_seconds=self.settings.maintenance_poll_interval_s,
                lease_ttl_seconds=max(self.settings.maintenance_poll_interval_s * 2.0, 30.0),
                singleton=True,
                description="Replay unpublished transactional outbox events",
            ),
            _replay_outbox,
        )
        self.worker_coordinator.register_job(
            ScheduledJobSpec(
                job_id="agent_task_reaper",
                role="maintenance",
                interval_seconds=self.settings.agent_task_reap_interval_s,
                lease_ttl_seconds=max(self.settings.agent_task_reap_interval_s * 2.0, 30.0),
                singleton=True,
                description="Reap expired agent task leases and update durable workflow runs",
            ),
            _reap_agent_tasks,
        )
        for watcher in self.polling_watchers:
            self.worker_coordinator.register_polling_watcher(watcher)

    async def start(self) -> None:
        if not self._started:
            await self.graph_store.initialize()
            await self.ledger_store.initialize()
            await self.gate_state_store.initialize()
            await self.fact_queue.initialize()
            await self.scheduler_lease_store.initialize()
            await self.agent_task_queue.initialize()
            await self.system_token_service.initialize()
            if self.settings.preload_default_rules:
                await preload_default_rule_packs(self.rule_set_provider)
            self._started = True

    async def close(self) -> None:
        if self._started:
            self.telemetry.flush()
            self.telemetry.close()
            await self.system_token_service.close()
            await self.agent_task_queue.close()
            await self.scheduler_lease_store.close()
            await self.fact_queue.close()
            await self.gate_state_store.close()
            await self.ledger_store.close()
            await self.graph_store.close()
            self._started = False

    async def inspect_fact_queue_status(self, *, dlq_limit: int = 20) -> dict[str, Any]:
        """Return FIFO fact queue depth, recent dead letters, and recent shadow rule diffs."""
        depth = await self.fact_queue.depth()
        dlq = await self.fact_queue.list_dead_letters(limit=dlq_limit)
        shadow_diffs = self.fact_reconciler.recent_shadow_diffs(limit=dlq_limit)
        return {
            "depth": depth,
            "dead_letters": [
                {
                    "fact_id": d.fact.fact_id,
                    "fact_type": d.fact.fact_type.value,
                    "ordering_key": d.fact.ordering_key,
                    "reason": d.reason,
                    "attempts": d.attempts,
                    "failed_at": d.failed_at.isoformat(),
                }
                for d in dlq
            ],
            "recent_shadow_diffs": [s.model_dump(mode="json") for s in shadow_diffs],
        }

    async def enqueue_and_reconcile_fact(
        self,
        fact: FactEnvelope,
        *,
        auto_drain: bool = True,
    ) -> dict[str, Any]:
        """Enqueue a FactEnvelope onto the FIFO queue and optionally drain the reconciler."""
        stamped = fact if fact.fact_hash else fact.with_computed_hash()
        receipt = await self.fact_queue.enqueue(stamped)
        self.telemetry.metrics.increment(
            MetricNames.FACTS_ENQUEUED_TOTAL,
            tags={
                "fact_type": stamped.fact_type.value,
                "deduplicated": str(receipt.deduplicated).lower(),
            },
        )
        outcomes = []
        if auto_drain and not receipt.deduplicated:
            outcomes = await self.fact_reconciler.drain_queue(consumer_id="runtime-inline")
        return {
            "receipt": {
                "fact_id": receipt.fact_id,
                "sequence_number": receipt.sequence_number,
                "ordering_key": receipt.ordering_key,
                "deduplicated": receipt.deduplicated,
            },
            "reconciled": [
                {
                    "fact_id": o.fact_id,
                    "subject_node_id": o.subject_node_id,
                    "rules_fired": [m.model_dump(mode="json") for m in o.rules_fired],
                    "mutated_node_ids": o.mutated_node_ids,
                    "workflows_dispatched": [
                        w.model_dump(mode="json") for w in o.workflows_dispatched
                    ],
                    "shadow_diffs": [s.model_dump(mode="json") for s in o.shadow_diffs],
                    "reasoning_trace_id": o.reasoning_trace_id,
                    "duration_ms": o.duration_ms,
                }
                for o in outcomes
            ],
        }

    async def list_application_environments(self, application_id: str) -> dict[str, Any]:
        """Return all environments for `application_id` and its active staging repro target."""
        envs = await self.environment_resolver.list_application_environments(application_id)
        resolved = await self.environment_resolver.resolve_for_service(
            application_id=application_id
        )
        return {
            "application_id": application_id,
            "environments": [e.model_dump(mode="json") for e in envs],
            "active_repro_target": resolved.model_dump(mode="json") if resolved else None,
        }

    def get_telemetry_snapshot(self, *, span_limit: int = 50) -> dict[str, Any]:
        """Return structured metrics snapshot and recent instrumentation spans."""
        snap = self.metrics_provider.snapshot()
        spans = self.telemetry.recent_spans(limit=span_limit)
        return {
            "telemetry_provider": self.telemetry.provider_id,
            "metrics": snap.model_dump(mode="json"),
            "recent_spans": [s.model_dump(mode="json") for s in spans],
        }

    async def __aenter__(self) -> WattleWardContainer:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def ingest_feed_event(
        self,
        envelope: FeedEventEnvelope,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Run an external feed event through its calibrated gate and dispatch routed targets."""
        decision = await self.feed_gate.ingest(envelope, now=now)
        dispatch_results = await self._dispatch_gate_decision(decision)
        return {
            "decision": decision.model_dump(mode="json"),
            "dispatched": dispatch_results,
        }

    async def flush_debounced_feeds(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """Flush settled debounce buckets and dispatch any routed decisions."""
        decisions = await self.feed_gate.flush_due_debounces(now=now)
        outputs: list[dict[str, Any]] = []
        for decision in decisions:
            dispatched = await self._dispatch_gate_decision(decision)
            outputs.append({"decision": decision.model_dump(mode="json"), "dispatched": dispatched})
        return outputs

    async def check_dependency_reachability(
        self,
        *,
        package_name: str,
        ecosystem: str | None = None,
        symbols: list[str] | None = None,
    ) -> dict[str, Any]:
        """Answer 'which repos have this dependency?' and 'is this in use?' via RepoInspector."""
        if self.repo_inspector is None:
            return {
                "package_name": package_name,
                "scanned_repos": [],
                "affected_repos": [],
                "usage_locations": [],
                "in_use": None,
                "reachability_verdict": ReachabilityVerdict.UNKNOWN.value,
                "summary": "No RepoInspector configured.",
            }
        repos = await self.repo_inspector.list_repositories()
        if not repos:
            return {
                "package_name": package_name,
                "scanned_repos": [],
                "affected_repos": [],
                "usage_locations": [],
                "in_use": None,
                "reachability_verdict": ReachabilityVerdict.UNKNOWN.value,
                "summary": "No repositories configured (set WATTLE_REPO_ROOTS).",
            }
        matches = await self.repo_inspector.find_dependency_in_repos(
            package_name, ecosystem=ecosystem
        )
        usages = []
        matched_repo_ids = sorted({m.repo_id for m in matches})
        for repo_id in matched_repo_ids:
            usages.extend(
                await self.repo_inspector.find_symbol_usages(repo_id, package_name, symbols=symbols)
            )
        prod_manifests = [m for m in matches if not m.is_dev_only]
        prod_usages = [u for u in usages if not u.in_test_code]
        prod_calls = [u for u in prod_usages if u.usage_kind == "call"]

        if (
            not matches
            or (not prod_manifests and not prod_usages)
            or not prod_usages
            or (symbols and not prod_calls)
        ):
            in_use = False
            verdict = ReachabilityVerdict.UNREACHABLE
        else:
            in_use = True
            verdict = ReachabilityVerdict.REACHABLE

        self.telemetry.metrics.increment(
            MetricNames.REACHABILITY_QUERIES_TOTAL,
            tags={"verdict": verdict.value, "in_use": str(in_use).lower()},
        )
        return {
            "package_name": package_name,
            "scanned_repos": repos,
            "affected_repos": [m.model_dump(mode="json") for m in matches],
            "usage_locations": [u.model_dump(mode="json") for u in usages],
            "in_use": in_use,
            "reachability_verdict": verdict.value,
        }

    async def _dispatch_gate_decision(self, decision: GateDecision) -> list[dict[str, Any]]:
        if decision.action not in {GateAction.ROUTE, GateAction.ESCALATE}:
            return []

        results: list[dict[str, Any]] = []
        payload = decision.coalesced_payload
        delivery_id = decision.external_delivery_id

        for target in decision.route_targets:
            if target in {"service:intake", "watcher:findings"}:
                res = await self.findings_watcher.process_event(
                    external_delivery_id=delivery_id, payload=payload, already_deduped=True
                )
                results.append(
                    {
                        "target": target,
                        **res,
                        "vulnerability_id": res.get("vulnerability_id", res.get("node_id")),
                        "deduplicated": bool(
                            res.get("deduplicated") or res.get("status") == "duplicate_ignored"
                        ),
                    }
                )
            elif target == "watcher:github_pr":
                res = await self.github_watcher.process_event(
                    external_delivery_id=delivery_id, payload=payload, already_deduped=True
                )
                results.append({"target": target, **res})
            elif target == "watcher:docs_as_code":
                res = await self.docs_watcher.process_event(
                    external_delivery_id=delivery_id, payload=payload, already_deduped=True
                )
                results.append({"target": target, **res})
            elif target == "watcher:jira_project":
                res = await self.jira_watcher.process_event(
                    external_delivery_id=delivery_id, payload=payload, already_deduped=True
                )
                results.append({"target": target, **res})
            elif target == "watcher:deployments":
                res = await self.deployment_watcher.process_event(
                    external_delivery_id=delivery_id, payload=payload, already_deduped=True
                )
                results.append({"target": target, **res})
            elif target == "watcher:policy_controls":
                res = await self.policy_watcher.process_event(
                    external_delivery_id=delivery_id, payload=payload, already_deduped=True
                )
                results.append({"target": target, **res})
        return results
