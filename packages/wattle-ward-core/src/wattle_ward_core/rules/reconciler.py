"""FactReconciler — consumes FIFO FactQueue updates and executes active + shadow symbolic rule packs."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from wattle_ward_core.domain.canonical import VOLATILE_NODE_FIELDS, sha256_canonical
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnrichmentStatus,
    MutatorPrincipal,
    NodeType,
    ReproStatus,
    RuleActionType,
)
from wattle_ward_core.domain.facts import (
    AgentTaskReportedFactPayload,
    ApplicationFactPayload,
    ControlTelemetryFactPayload,
    DeploymentFactPayload,
    DocsInvariantFactPayload,
    EndpointFactPayload,
    EnvironmentFactPayload,
    FactChangeDelta,
    FactEnvelope,
    ProjectFactPayload,
    PullRequestFactPayload,
    ServiceFactPayload,
    TicketFactPayload,
    VulnerabilityFactPayload,
)
from wattle_ward_core.domain.nodes.adr import ADRNode
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.rules import (
    EffectiveWorkflowTrigger,
    RuleMatchRecord,
    RulePackShadowDiff,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.rules.designer import resolve_action_targets
from wattle_ward_core.rules.evaluator import SymbolicRuleEvaluator
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.inheritance import PRContextInheritanceService
from wattle_ward_core.services.lineage import LineageService

WorkflowDispatcher = Callable[[EffectiveWorkflowTrigger], Awaitable[None]]
AgentReportHandler = Callable[[FactEnvelope], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class ReconciliationOutcome:
    """Result of reconciling a single FactEnvelope through active & shadow symbolic rule packs."""

    fact_id: str
    subject_node_id: str
    rules_fired: list[RuleMatchRecord] = field(default_factory=list)
    mutated_node_ids: list[str] = field(default_factory=list)
    workflows_dispatched: list[EffectiveWorkflowTrigger] = field(default_factory=list)
    shadow_diffs: list[RulePackShadowDiff] = field(default_factory=list)
    reasoning_trace_id: str = ""
    duration_ms: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)


class FactReconciler:
    """Deterministic FIFO fact reconciler evaluating flat-storage rule packs over the Symbolic Graph."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        fact_queue: FactQueue,
        rule_provider: RuleSetProvider,
        evaluator: SymbolicRuleEvaluator | None = None,
        workflow_dispatcher: WorkflowDispatcher | None = None,
        agent_report_handler: AgentReportHandler | None = None,
        telemetry: TelemetryProvider | None = None,
        max_attempts: int = 5,
    ) -> None:
        self._graph = graph_service
        self._queue = fact_queue
        self._rules = rule_provider
        self._evaluator = evaluator or SymbolicRuleEvaluator()
        self._dispatcher = workflow_dispatcher
        self._agent_report_handler = agent_report_handler
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()
        self._max_attempts = max_attempts
        self._shadow_diffs: list[RulePackShadowDiff] = []
        self._completed_dispatches: set[tuple[str, str, str]] = set()
        self._inheritance = PRContextInheritanceService(graph_service)
        self._lineage = LineageService(graph_service)

    def recent_shadow_diffs(self, limit: int = 50) -> list[RulePackShadowDiff]:
        return self._shadow_diffs[-limit:] if limit > 0 else []

    async def _materialize_base_fact(
        self, fact: FactEnvelope
    ) -> tuple[BaseNode | None, FactChangeDelta, dict[str, Any]]:
        existing = await self._graph.get_node(fact.subject_node_id)
        old_state = (
            existing.model_dump(mode="json", exclude=set(VOLATILE_NODE_FIELDS))
            if existing is not None
            else {}
        )
        p = fact.payload
        saved: BaseNode | None = existing
        details: dict[str, Any] = {}

        if isinstance(p, EnvironmentFactPayload):
            node = EnvironmentNode(
                node_id=fact.subject_node_id,
                name=p.name,
                environment_kind=p.environment_kind,
                application_id=p.application_id,
                tier=p.tier,
                exposure_tier=p.exposure_tier,
                compliance_domains=list(p.compliance_domains),
                active_status=p.active_status,
                cloud_account_ref=p.cloud_account_ref,
                base_url=p.base_url,
                egress_allowlist=list(p.egress_allowlist),
                auth_profile_ref=p.auth_profile_ref,
                regression_health_path=p.regression_health_path,
                repro_target_eligible=p.repro_target_eligible,
            )
            saved, _ = await self._graph.commit_node(node, mutator=MutatorPrincipal.INFRA_WATCHER)
            if p.application_id and await self._graph.get_node(p.application_id) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.HAS_ENVIRONMENT,
                    source_id=p.application_id,
                    target_id=saved.node_id,
                    mutator=MutatorPrincipal.INFRA_WATCHER,
                )
        elif isinstance(p, ApplicationFactPayload):
            app = ApplicationNode(
                node_id=fact.subject_node_id,
                name=p.name,
                project_id=p.project_id,
                owner_team=p.owner_team,
                tier=p.tier,
                compliance_scope=list(p.compliance_scope),
                data_sensitivity=list(p.data_sensitivity),
                default_staging_env_id=p.default_staging_env_id,
                active_status=p.active_status,
            )
            saved, _ = await self._graph.commit_node(app, mutator=MutatorPrincipal.INFRA_WATCHER)
            for sid in p.service_ids:
                if await self._graph.get_node(sid) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.CONTAINS,
                        source_id=saved.node_id,
                        target_id=sid,
                        mutator=MutatorPrincipal.INFRA_WATCHER,
                    )
        elif isinstance(p, ProjectFactPayload):
            if isinstance(existing, ProjectNode):
                proj = existing.model_copy(
                    update={
                        "state": p.state,
                        "owner_team": p.owner_team or existing.owner_team,
                        "compliance_scope": list(p.compliance_scope)
                        if p.compliance_scope
                        else existing.compliance_scope,
                        "invariants": list(p.invariants) if p.invariants else existing.invariants,
                    }
                )
            else:
                proj = ProjectNode(
                    node_id=fact.subject_node_id,
                    name=p.name,
                    state=p.state,
                    owner_team=p.owner_team,
                    repo_urls=list(p.repo_urls),
                    compliance_scope=list(p.compliance_scope),
                    trust_ring=p.trust_ring,
                    data_sensitivity=list(p.data_sensitivity),
                    invariants=list(p.invariants),
                )
            saved, _ = await self._graph.commit_node(proj, mutator=MutatorPrincipal.JIRA_WATCHER)
            for sid in p.owns_service_ids:
                if await self._graph.get_node(sid) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.OWNS,
                        source_id=saved.node_id,
                        target_id=sid,
                        mutator=MutatorPrincipal.JIRA_WATCHER,
                    )
        elif isinstance(p, ServiceFactPayload):
            if p.partial_update and isinstance(existing, ServiceNode):
                svc_updates: dict[str, Any] = {}
                if p.codeowners:
                    svc_updates["codeowners"] = list(p.codeowners)
                if p.git_velocity_owner is not None:
                    svc_updates["git_velocity_owner"] = p.git_velocity_owner
                if p.routing_issue_queue_ref is not None:
                    svc_updates["routing_issue_queue_ref"] = p.routing_issue_queue_ref
                svc = existing.model_copy(update=svc_updates)
                svc_mutator = (
                    MutatorPrincipal.DOCS_AS_CODE_WATCHER
                    if fact.source_watcher == "docs_as_code"
                    else MutatorPrincipal.DEPLOYMENT_WATCHER
                )
                saved, _ = await self._graph.commit_node(svc, mutator=svc_mutator)
            elif not p.partial_update:
                svc = ServiceNode(
                    node_id=fact.subject_node_id,
                    name=p.name or fact.subject_node_id,
                    repo_url=p.repo_url,
                    commit_sha=p.commit_sha,
                    codeowners=list(p.codeowners),
                    git_velocity_owner=p.git_velocity_owner,
                    routing_issue_queue_ref=p.routing_issue_queue_ref,
                    trust_ring=p.trust_ring,
                    data_sensitivity=list(p.data_sensitivity),
                    deprecated=p.deprecated,
                )
                saved, _ = await self._graph.commit_node(
                    svc, mutator=MutatorPrincipal.DEPLOYMENT_WATCHER
                )
            if saved is not None:
                if p.application_id and await self._graph.get_node(p.application_id) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.CONTAINS,
                        source_id=p.application_id,
                        target_id=saved.node_id,
                        mutator=MutatorPrincipal.INFRA_WATCHER,
                    )
                if p.environment_id and await self._graph.get_node(p.environment_id) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.HOSTS,
                        source_id=p.environment_id,
                        target_id=saved.node_id,
                        mutator=MutatorPrincipal.INFRA_WATCHER,
                    )
                for existing_ep in await self._graph.list_nodes(NodeType.ENDPOINT):
                    if (
                        isinstance(existing_ep, EndpointNode)
                        and existing_ep.service_id == saved.node_id
                    ):
                        await self._graph.commit_edge(
                            edge_type=EdgeType.EXPOSES,
                            source_id=saved.node_id,
                            target_id=existing_ep.node_id,
                            mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
                        )
        elif isinstance(p, EndpointFactPayload):
            ep = EndpointNode(
                node_id=fact.subject_node_id,
                service_id=p.service_id,
                method=p.method,
                path=p.path,
                protocol=p.protocol,
                ingress=p.ingress,
                auth_scheme=p.auth_scheme,
                api_version=p.api_version,
                commit_sha=p.commit_sha,
            )
            saved, _ = await self._graph.commit_node(
                ep, mutator=MutatorPrincipal.DEPLOYMENT_WATCHER
            )
            if await self._graph.get_node(p.service_id) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.EXPOSES,
                    source_id=p.service_id,
                    target_id=saved.node_id,
                    mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
                )
        elif isinstance(p, DeploymentFactPayload):
            if isinstance(existing, DeploymentNode):
                dep = existing.model_copy(
                    update={
                        "rollout_state": p.rollout_state,
                        "image_digest": p.image_digest or existing.image_digest,
                        "commit_sha": p.commit_sha or existing.commit_sha,
                        "version_tag": p.version_tag or existing.version_tag,
                        "replica_count": p.replica_count,
                        "feature_flags": dict(p.feature_flags)
                        if p.feature_flags
                        else existing.feature_flags,
                    }
                )
            else:
                dep = DeploymentNode(
                    node_id=fact.subject_node_id,
                    service_id=p.service_id,
                    environment_id=p.environment_id,
                    rollout_state=p.rollout_state,
                    image_digest=p.image_digest,
                    commit_sha=p.commit_sha,
                    version_tag=p.version_tag,
                    replica_count=p.replica_count,
                    feature_flags=dict(p.feature_flags),
                )
            saved, _ = await self._graph.commit_node(
                dep, mutator=MutatorPrincipal.DEPLOYMENT_WATCHER
            )
            if await self._graph.get_node(p.environment_id) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.HOSTS,
                    source_id=p.environment_id,
                    target_id=saved.node_id,
                    mutator=MutatorPrincipal.INFRA_WATCHER,
                )
            if await self._graph.get_node(p.service_id) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.DEPLOYS,
                    source_id=saved.node_id,
                    target_id=p.service_id,
                    mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
                )
            for ep_id in p.endpoint_ids:
                if await self._graph.get_node(ep_id) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.DEPLOYS,
                        source_id=saved.node_id,
                        target_id=ep_id,
                        mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
                    )
            for pr_id in p.bundled_pr_ids:
                if await self._graph.get_node(pr_id) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.BUNDLES,
                        source_id=saved.node_id,
                        target_id=pr_id,
                        mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
                    )
        elif isinstance(p, PullRequestFactPayload):
            if isinstance(existing, PRNode):
                pr = existing.model_copy(
                    update={
                        "title": p.title or existing.title,
                        "status": p.status,
                        "commit_sha": p.commit_sha or existing.commit_sha,
                        "author": p.author or existing.author,
                        "candidate_image_digest": p.candidate_image_digest
                        or existing.candidate_image_digest,
                    }
                )
            else:
                pr = PRNode(
                    node_id=fact.subject_node_id,
                    repo=p.repo,
                    pr_number=p.pr_number,
                    title=p.title or f"PR #{p.pr_number}",
                    status=p.status,
                    commit_sha=p.commit_sha,
                    author=p.author,
                    candidate_image_digest=p.candidate_image_digest,
                )
            saved_pr, event = await self._graph.commit_node(
                pr, mutator=MutatorPrincipal.GITHUB_WATCHER
            )
            for vid in p.remediates_vuln_ids:
                if await self._graph.get_node(vid) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.REMEDIATES,
                        source_id=saved_pr.node_id,
                        target_id=vid,
                        mutator=MutatorPrincipal.GITHUB_WATCHER,
                    )
            for proj_id in p.advances_project_ids:
                if await self._graph.get_node(proj_id) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.ADVANCES,
                        source_id=saved_pr.node_id,
                        target_id=proj_id,
                        mutator=MutatorPrincipal.GITHUB_WATCHER,
                    )
            inherited_pr, inherit_trace = await self._inheritance.inherit_context(
                saved_pr.node_id,
                mutator=MutatorPrincipal.GITHUB_WATCHER,
                triggering_event_hash=event.state_version_hash,
            )
            saved = inherited_pr
            details["pr_status"] = inherited_pr.status.value
            details["origin_type"] = inherited_pr.origin_type.value
            details["inheritance_trace_id"] = inherit_trace.decision_id
        elif isinstance(p, DocsInvariantFactPayload):
            spec_hash = p.spec_hash or sha256_canonical(p.model_dump(mode="json"))
            if p.doc_kind == "threat_model":
                tm = ThreatModelNode(
                    node_id=fact.subject_node_id,
                    name=p.title,
                    repo_path=p.repo_path,
                    spec_hash=spec_hash,
                    trust_boundaries=list(p.trust_boundaries),
                    invariants=list(p.invariants),
                    assumed_controls=list(p.assumed_controls),
                )
                saved, _ = await self._graph.commit_node(
                    tm, mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER
                )
                for svc_id in p.service_ids:
                    if await self._graph.get_node(svc_id) is not None:
                        await self._graph.commit_edge(
                            edge_type=EdgeType.GOVERNS,
                            source_id=saved.node_id,
                            target_id=svc_id,
                            mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                        )
                for ctrl_id in p.assumed_controls:
                    if await self._graph.get_node(ctrl_id) is not None:
                        await self._graph.commit_edge(
                            edge_type=EdgeType.ASSUMES,
                            source_id=saved.node_id,
                            target_id=ctrl_id,
                            mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                        )
            else:
                adr = ADRNode(
                    node_id=fact.subject_node_id,
                    adr_id=p.adr_id or fact.subject_node_id.removeprefix("adr:"),
                    title=p.title,
                    status=p.status,
                    repo_path=p.repo_path,
                    spec_hash=spec_hash,
                    invariants=list(p.invariants),
                    trust_boundaries=list(p.trust_boundaries),
                )
                saved, _ = await self._graph.commit_node(
                    adr, mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER
                )
                for svc_id in p.service_ids:
                    if await self._graph.get_node(svc_id) is not None:
                        await self._graph.commit_edge(
                            edge_type=EdgeType.GOVERNS,
                            source_id=saved.node_id,
                            target_id=svc_id,
                            mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER,
                        )
            details["broken_invariants"] = await self._lineage.detect_broken_invariants()
        elif isinstance(p, TicketFactPayload):
            merged_flags = dict(p.feature_flags)
            if p.feature_flag_key:
                merged_flags[p.feature_flag_key] = True
            if isinstance(existing, TicketNode):
                tkt = existing.model_copy(
                    update={
                        "state": p.state,
                        "owner_team": p.owner_team or existing.owner_team,
                        "deprecation_target": p.deprecation_deadline or existing.deprecation_target,
                        "feature_flags": merged_flags or existing.feature_flags,
                    }
                )
            else:
                tkt = TicketNode(
                    node_id=fact.subject_node_id,
                    external_key=p.ticket_key,
                    state=p.state,
                    epic_ref=p.epic_ref,
                    owner_team=p.owner_team,
                    deprecation_target=p.deprecation_deadline,
                    feature_flags=merged_flags,
                )
            saved, _ = await self._graph.commit_node(tkt, mutator=MutatorPrincipal.JIRA_WATCHER)
            for target_id in p.tracks_node_ids:
                if await self._graph.get_node(target_id) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.TRACKS,
                        source_id=saved.node_id,
                        target_id=target_id,
                        mutator=MutatorPrincipal.JIRA_WATCHER,
                    )
        elif isinstance(p, ControlTelemetryFactPayload):
            if isinstance(existing, ControlNode):
                ctrl_updates: dict[str, Any] = {"health_check_status": p.health_check_status}
                if p.shadow_telemetry_digest:
                    ctrl_updates["shadow_telemetry_digest"] = dict(p.shadow_telemetry_digest)
                if p.active_error_budget_consumption is not None:
                    ctrl_updates["active_error_budget_consumption"] = (
                        p.active_error_budget_consumption
                    )
                saved, _ = await self._graph.commit_node(
                    existing.model_copy(update=ctrl_updates),
                    mutator=MutatorPrincipal.POLICY_WATCHER,
                )
        elif isinstance(p, VulnerabilityFactPayload):
            if existing is not None:
                is_lifecycle_transition = (
                    fact.source_watcher in {"enrichment_workflow", "verification_workflow"}
                    or p.enrichment_status != EnrichmentStatus.PENDING
                    or p.repro_status != ReproStatus.UNVERIFIED
                )
                saved = existing
                details["vulnerability_id"] = existing.node_id
                if is_lifecycle_transition:
                    details["deduplicated"] = False
                else:
                    details["deduplicated"] = True
                    details["deduplicated_vulnerability_id"] = existing.node_id
            else:
                dedup_fp = sha256_canonical(
                    {
                        "affected_service": p.affected_service.strip().lower(),
                        "target_endpoint_id": (p.endpoint_id or "").strip().lower(),
                        "cve_id": (p.cve_id or "").strip().upper(),
                        "cwe_id": (p.cwe_id or "").strip().upper(),
                        "affected_package": (p.affected_package or "").strip().lower(),
                    }
                )
                matched_existing: VulnerabilityNode | None = None
                for v_node in await self._graph.list_nodes(NodeType.VULNERABILITY):
                    if not isinstance(v_node, VulnerabilityNode):
                        continue
                    if v_node.dedup_fingerprint == dedup_fp or (
                        p.external_id and v_node.external_id == p.external_id
                    ):
                        matched_existing = v_node
                        break
                if matched_existing is not None:
                    saved = matched_existing
                    details["vulnerability_id"] = matched_existing.node_id
                    details["deduplicated"] = True
                    details["deduplicated_vulnerability_id"] = matched_existing.node_id
                else:
                    target_snapshot_id = p.target_snapshot_id or (
                        f"snap:{p.affected_service}:latest" if p.affected_service else ""
                    )
                    vuln = VulnerabilityNode(
                        node_id=fact.subject_node_id,
                        external_id=p.external_id,
                        source_type=p.source_type,
                        cve_id=p.cve_id,
                        cwe_id=p.cwe_id,
                        cwe_severity=p.cwe_severity,
                        affected_service=p.affected_service,
                        commit_sha=p.commit_sha,
                        target_snapshot_id=target_snapshot_id,
                        exposure_tier=p.exposure_tier,
                        trust_ring=p.trust_ring,
                        data_sensitivity=list(p.data_sensitivity),
                        affected_package=p.affected_package,
                        affected_version=p.affected_version,
                        dedup_fingerprint=dedup_fp,
                    )
                    saved, _ = await self._graph.commit_node(
                        vuln, mutator=MutatorPrincipal.INTAKE_AGENT
                    )
                    details["vulnerability_id"] = saved.node_id
                    details["deduplicated"] = False
                    if p.endpoint_id and await self._graph.get_node(p.endpoint_id) is not None:
                        await self._graph.commit_edge(
                            edge_type=EdgeType.AFFECTS,
                            source_id=saved.node_id,
                            target_id=p.endpoint_id,
                            mutator=MutatorPrincipal.INTAKE_AGENT,
                        )
                    elif (
                        p.affected_service
                        and await self._graph.get_node(p.affected_service) is not None
                    ):
                        await self._graph.commit_edge(
                            edge_type=EdgeType.AFFECTS,
                            source_id=saved.node_id,
                            target_id=p.affected_service,
                            mutator=MutatorPrincipal.INTAKE_AGENT,
                        )
        elif isinstance(p, AgentTaskReportedFactPayload):
            details["agent_task_id"] = p.task_id
            details["workflow_run_id"] = p.run_id
            details["report_status"] = p.report_status
            if self._agent_report_handler is not None:
                report_outcome = await self._agent_report_handler(fact)
                details["agent_report_outcome"] = report_outcome
                saved = await self._graph.get_node(fact.subject_node_id)

        new_state = (
            saved.model_dump(mode="json", exclude=set(VOLATILE_NODE_FIELDS))
            if saved is not None
            else p.model_dump(mode="json")
        )
        changed = sorted(k for k in new_state if old_state.get(k) != new_state.get(k))
        delta = FactChangeDelta(
            subject_node_id=fact.subject_node_id,
            subject_node_type=fact.subject_node_type,
            operation="create" if existing is None and saved is not None else "update",
            changed_fields=changed,
            old_state=old_state,
            new_state=new_state,
        )
        return saved, delta, details

    async def reconcile_fact(self, fact: FactEnvelope) -> ReconciliationOutcome:
        """Materialize a fact, execute active & shadow symbolic rule packs, and persist ReasoningTrace."""
        t0 = time.perf_counter()
        normalized = fact if fact.fact_hash else fact.with_computed_hash()
        with self._telemetry.start_span(
            "reconciler.reconcile_fact",
            attributes={
                "fact_id": normalized.fact_id,
                "fact_type": normalized.fact_type.value,
                "ordering_key": normalized.ordering_key,
            },
        ):
            subject, delta, details = await self._materialize_base_fact(normalized)
            if details.get("deduplicated") is True:
                resolved_subject_id = (
                    subject.node_id if subject is not None else normalized.subject_node_id
                )
                dedup_trace = ReasoningTrace(
                    verdict="RECONCILED:STRUCTURAL_DEDUP_SKIPPED",
                    subject_node_id=resolved_subject_id,
                    symbol_trace=[
                        SymbolTraceEntry(
                            node_type=normalized.subject_node_type,
                            node_id=resolved_subject_id,
                            attributes={
                                "fact_type": normalized.fact_type.value,
                                "deduplicated": True,
                            },
                        )
                    ],
                    triggering_event_hash=normalized.fact_hash,
                    rationale={
                        "fact_id": normalized.fact_id,
                        "deduplicated_vulnerability_id": details.get(
                            "deduplicated_vulnerability_id", resolved_subject_id
                        ),
                    },
                ).with_computed_proof()
                await self._graph.ledger.append_trace(dedup_trace)
                duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                self._telemetry.metrics.increment(
                    MetricNames.RECONCILER_RUNS_TOTAL,
                    tags={"fact_type": normalized.fact_type.value, "outcome": "deduplicated"},
                )
                self._telemetry.metrics.observe_histogram(
                    MetricNames.RECONCILER_DURATION_MS,
                    duration_ms,
                    tags={"fact_type": normalized.fact_type.value},
                )
                return ReconciliationOutcome(
                    fact_id=normalized.fact_id,
                    subject_node_id=resolved_subject_id,
                    rules_fired=[],
                    mutated_node_ids=[],
                    workflows_dispatched=[],
                    shadow_diffs=[],
                    reasoning_trace_id=dedup_trace.decision_id,
                    duration_ms=duration_ms,
                    details=details,
                )

            active_packs = await self._rules.get_active_packs()
            eval_out = await self._evaluator.evaluate_packs(
                packs=active_packs,
                fact=normalized,
                delta=delta,
                subject_node=subject,
                graph=self._graph.graph,
            )

            mutated_ids: list[str] = []
            workflows: list[EffectiveWorkflowTrigger] = []
            for pack_id, rule_id, action, trig_fact in eval_out.emitted_actions:
                self._telemetry.metrics.increment(
                    MetricNames.RECONCILER_RULES_FIRED_TOTAL,
                    tags={"pack_id": pack_id, "rule_id": rule_id},
                )
                targets = await resolve_action_targets(
                    graph=self._graph.graph,
                    action=action,
                    fact=trig_fact,
                    subject_node=await self._graph.get_node(trig_fact.subject_node_id),
                )
                if action.action == RuleActionType.SET_NODE_FIELDS:
                    for tgt in targets:
                        candidate = tgt.model_copy(update=dict(action.fields))
                        saved_node, _ = await self._graph.commit_node(
                            candidate,
                            mutator=MutatorPrincipal.SYMBOLIC_RECONCILER,
                            correlation_id=normalized.fact_id,
                        )
                        if saved_node.node_id not in mutated_ids:
                            mutated_ids.append(saved_node.node_id)
                elif action.action == RuleActionType.ADJUST_PRIORITY_SCORE:
                    for tgt in targets:
                        if not isinstance(tgt, VulnerabilityNode):
                            continue
                        new_score = tgt.priority_score + action.delta
                        if action.floor is not None:
                            new_score = max(new_score, action.floor)
                        if action.ceiling is not None:
                            new_score = min(new_score, action.ceiling)
                        new_score = round(max(0.0, min(100.0, new_score)), 2)
                        saved_node, _ = await self._graph.commit_node(
                            tgt.model_copy(update={"priority_score": new_score}),
                            mutator=MutatorPrincipal.SYMBOLIC_RECONCILER,
                            correlation_id=normalized.fact_id,
                        )
                        if saved_node.node_id not in mutated_ids:
                            mutated_ids.append(saved_node.node_id)
                elif action.action == RuleActionType.UPSERT_EDGE and action.edge_type is not None:
                    for tgt in targets:
                        if action.edge_target_field in {"subject_node_id", "fact.subject_node_id"}:
                            edge_target_id = trig_fact.subject_node_id
                        else:
                            edge_target_id = (
                                str(
                                    trig_fact.payload.model_dump(mode="json").get(
                                        action.edge_target_field or "", ""
                                    )
                                )
                                if action.edge_target_field
                                else ""
                            )
                        if not edge_target_id:
                            continue
                        if await self._graph.get_node(edge_target_id) is None:
                            continue
                        await self._graph.commit_edge(
                            edge_type=action.edge_type,
                            source_id=tgt.node_id,
                            target_id=edge_target_id,
                            mutator=MutatorPrincipal.SYMBOLIC_RECONCILER,
                            properties=dict(action.edge_properties),
                        )
                        if tgt.node_id not in mutated_ids:
                            mutated_ids.append(tgt.node_id)
                elif action.action == RuleActionType.DISPATCH_WORKFLOW:
                    target_ids = [t.node_id for t in targets] or [trig_fact.subject_node_id]
                    for tid in target_ids:
                        trig = EffectiveWorkflowTrigger(
                            workflow=action.workflow,
                            target_node_id=tid,
                            rule_id=rule_id,
                            pack_id=pack_id,
                        )
                        if self._dispatcher is not None:
                            sub_key = f"rule:{pack_id}:{rule_id}:{action.workflow}"
                            dispatch_key = (tid, normalized.fact_hash, sub_key)
                            if dispatch_key in self._completed_dispatches:
                                continue
                            await self._dispatcher(trig)
                            self._completed_dispatches.add(dispatch_key)
                            await self._graph.ledger.record_workflow_dispatch(
                                tid, normalized.fact_hash, sub_key
                            )
                            workflows.append(trig)
                        else:
                            workflows.append(trig)

            # Evaluate shadow packs side-by-side (strictly zero writes; errors never break live path)
            shadow_diffs: list[RulePackShadowDiff] = []
            for shadow_pack in await self._rules.get_shadow_packs():
                try:
                    shadow_out = await self._evaluator.evaluate_packs(
                        packs=[shadow_pack],
                        fact=normalized,
                        delta=delta,
                        subject_node=subject,
                        graph=self._graph.graph,
                    )
                    active_rules = sorted(
                        m.rule_id for m in eval_out.matches if m.pack_id == shadow_pack.pack_id
                    )
                    shadow_rules = sorted(m.rule_id for m in shadow_out.matches)
                    diverged = active_rules != shadow_rules
                    active_ver = next(
                        (p.version for p in active_packs if p.pack_id == shadow_pack.pack_id),
                        None,
                    )
                    diff = RulePackShadowDiff(
                        pack_id=shadow_pack.pack_id,
                        active_version=active_ver,
                        shadow_version=shadow_pack.version,
                        fact_id=normalized.fact_id,
                        subject_node_id=normalized.subject_node_id,
                        active_rules_fired=active_rules,
                        shadow_rules_fired=shadow_rules,
                        diverged=diverged,
                    )
                    shadow_diffs.append(diff)
                    if diverged:
                        self._shadow_diffs.append(diff)
                        self._telemetry.metrics.increment(
                            MetricNames.RULES_SHADOW_DIVERGENCE_TOTAL,
                            tags={
                                "pack_id": shadow_pack.pack_id,
                                "shadow_version": str(shadow_pack.version),
                            },
                        )
                except Exception:
                    continue

            trace = ReasoningTrace(
                verdict=f"RECONCILED:{len(eval_out.matches)}_RULES_FIRED",
                subject_node_id=normalized.subject_node_id,
                symbol_trace=[
                    SymbolTraceEntry(
                        node_type=normalized.subject_node_type,
                        node_id=normalized.subject_node_id,
                        attributes={"fact_type": normalized.fact_type.value},
                    )
                ],
                triggering_event_hash=normalized.fact_hash,
                rationale={
                    "fact_id": normalized.fact_id,
                    "active_packs": [
                        {
                            "pack_id": p.pack_id,
                            "version": p.version,
                            "content_hash": p.content_hash,
                        }
                        for p in active_packs
                    ],
                    "rules_fired": [m.model_dump(mode="json") for m in eval_out.matches],
                    "mutated_node_ids": mutated_ids,
                    "workflows_dispatched": [w.model_dump(mode="json") for w in workflows],
                },
            ).with_computed_proof()
            await self._graph.ledger.append_trace(trace)

            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self._telemetry.metrics.increment(
                MetricNames.RECONCILER_RUNS_TOTAL,
                tags={"fact_type": normalized.fact_type.value, "outcome": "ok"},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.RECONCILER_DURATION_MS,
                duration_ms,
                tags={"fact_type": normalized.fact_type.value},
            )
            return ReconciliationOutcome(
                fact_id=normalized.fact_id,
                subject_node_id=normalized.subject_node_id,
                rules_fired=eval_out.matches,
                mutated_node_ids=mutated_ids,
                workflows_dispatched=workflows,
                shadow_diffs=shadow_diffs,
                reasoning_trace_id=trace.decision_id,
                duration_ms=duration_ms,
                details=details,
            )

    async def drain_queue(
        self,
        *,
        consumer_id: str = "reconciler-worker",
        max_batches: int = 20,
        batch_size: int = 16,
    ) -> list[ReconciliationOutcome]:
        """Lease and reconcile pending FIFO facts in strict causal order until queue is empty."""
        outcomes: list[ReconciliationOutcome] = []
        for _ in range(max_batches):
            leased_batch = await self._queue.lease_next(
                consumer_id=consumer_id, max_items=batch_size
            )
            if not leased_batch:
                break
            for leased in leased_batch:
                try:
                    outcome = await self.reconcile_fact(leased.fact)
                    await self._queue.ack(leased.lease_id)
                    outcomes.append(outcome)
                except Exception as exc:
                    dead_letter = leased.attempt >= self._max_attempts
                    await self._queue.nack(
                        leased.lease_id,
                        reason=f"{type(exc).__name__}: {exc}",
                        dead_letter=dead_letter,
                    )
                    self._telemetry.metrics.increment(
                        MetricNames.RECONCILER_RUNS_TOTAL,
                        tags={
                            "fact_type": leased.fact.fact_type.value,
                            "outcome": "dlq" if dead_letter else "retry",
                        },
                    )
        return outcomes
