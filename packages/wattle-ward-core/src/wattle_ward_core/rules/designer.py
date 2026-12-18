"""RuleDesignerService & side-effect-free Live-Graph RuleDryRunEvaluator for engineers & MCP agents."""

from __future__ import annotations

import time
from collections import deque
from typing import Any

from wattle_ward_core.domain.edges import ALLOWED_EDGE_ENDPOINTS, GraphEdge, validate_edge_topology
from wattle_ward_core.domain.enums import (
    EdgeType,
    FactType,
    MutatorPrincipal,
    NodeType,
    ReproStatus,
    RuleActionType,
)
from wattle_ward_core.domain.errors import UnauthorizedMutationError
from wattle_ward_core.domain.facts import (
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
from wattle_ward_core.domain.mutation_matrix import MUTATION_MATRIX, MutationPolicy
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.rules import (
    BaselineComparisonDiff,
    EffectiveNodeDiff,
    EffectivePriorityDelta,
    EffectiveWorkflowTrigger,
    RuleAction,
    RuleDryRunReport,
    RuleLintDiagnostic,
    RuleMatchRecord,
    RulePackManifest,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.graph import GraphStore, TraversalResult
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.rules.evaluator import SymbolicRuleEvaluator, lint_rule_pack


class DryRunOverlayGraphStore:
    """In-memory copy-on-write GraphStore overlay guaranteeing ZERO writes to the backing live graph."""

    def __init__(self, backing: GraphStore) -> None:
        self._backing = backing
        self._nodes_overlay: dict[str, BaseNode] = {}
        self._edges_overlay: dict[str, GraphEdge] = {}

    async def initialize(self) -> None:
        return None

    async def upsert_node(self, node: BaseNode, *, expected_version: int | None = None) -> BaseNode:
        self._nodes_overlay[node.node_id] = node
        return node

    async def get_node(self, node_id: str) -> BaseNode | None:
        if node_id in self._nodes_overlay:
            return self._nodes_overlay[node_id]
        return await self._backing.get_node(node_id)

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        base = await self._backing.list_nodes(node_type)
        merged: dict[str, BaseNode] = {n.node_id: n for n in base}
        for nid, n in self._nodes_overlay.items():
            if node_type is None or n.node_type == node_type:
                merged[nid] = n
        return list(merged.values())

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        self._edges_overlay[edge.edge_id] = edge
        return edge

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
    ) -> list[GraphEdge]:
        base = await self._backing.get_edges(
            source_id=source_id, target_id=target_id, edge_type=edge_type
        )
        merged: dict[str, GraphEdge] = {e.edge_id: e for e in base}
        for eid, edge in self._edges_overlay.items():
            if source_id is not None and edge.source_id != source_id:
                continue
            if target_id is not None and edge.target_id != target_id:
                continue
            if edge_type is not None and edge.edge_type != edge_type:
                continue
            merged[eid] = edge
        return list(merged.values())

    async def traverse_bfs(
        self,
        root_id: str,
        *,
        max_depth: int = 3,
        direction: str = "both",
        edge_types: set[EdgeType] | None = None,
    ) -> TraversalResult:
        root = await self.get_node(root_id)
        if root is None:
            return TraversalResult(root_id=root_id, nodes={}, edges=[])
        visited: dict[str, BaseNode] = {root_id: root}
        collected: dict[str, GraphEdge] = {}
        queue: deque[tuple[str, int]] = deque([(root_id, 0)])
        while queue:
            cur, depth = queue.popleft()
            if depth >= max_depth:
                continue
            adj: list[tuple[GraphEdge, str]] = []
            if direction in {"out", "both"}:
                for e in await self.get_edges(source_id=cur):
                    adj.append((e, e.target_id))
            if direction in {"in", "both"}:
                for e in await self.get_edges(target_id=cur):
                    adj.append((e, e.source_id))
            for edge, nbr_id in adj:
                if edge_types is not None and edge.edge_type not in edge_types:
                    continue
                collected[edge.edge_id] = edge
                if nbr_id not in visited:
                    nbr = await self.get_node(nbr_id)
                    if nbr is not None:
                        visited[nbr_id] = nbr
                        queue.append((nbr_id, depth + 1))
        return TraversalResult(root_id=root_id, nodes=visited, edges=list(collected.values()))

    async def close(self) -> None:
        return None


class RuleDesignerService:
    """Introspection & linting helper enabling engineers and MCP agents to author valid rule packs."""

    def describe_rule_dsl(self) -> dict[str, Any]:
        """Return machine-readable Fact schemas, allowed fields, operators, and actions."""
        writable_by_node: dict[str, list[str]] = {}
        for nt, rule_policy in MUTATION_MATRIX.items():
            if MutatorPrincipal.SYMBOLIC_RECONCILER in rule_policy.allowed_mutators:
                fields = rule_policy.field_restrictions.get(MutatorPrincipal.SYMBOLIC_RECONCILER)
                writable_by_node[nt.value] = sorted(fields) if fields else ["*"]

        return {
            "fact_types": [ft.value for ft in FactType],
            "node_types": [nt.value for nt in NodeType],
            "edge_types": {
                et.value: {
                    "sources": sorted(s.value for s in srcs),
                    "targets": sorted(t.value for t in tgts),
                }
                for et, (srcs, tgts) in ALLOWED_EDGE_ENDPOINTS.items()
            },
            "operators": [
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
            ],
            "action_types": [a.value for a in RuleActionType],
            "action_targets": ["subject", "linked_open_vulnerabilities", "linked_prs"],
            "reconciler_writable_fields": writable_by_node,
            "strictly_forbidden_fields": [
                "VulnerabilityNode.repro_status",
                "VulnerabilityNode.enrichment_status",
                "ControlNode.enforcement_state",
                "ControlNode.hitl_attestation_token_hash",
                "ControlNode.rollback_spec_ref",
                "OracleNode.*",
            ],
            "fact_payload_schemas": {
                "environment_observed": EnvironmentFactPayload.model_json_schema(),
                "application_observed": ApplicationFactPayload.model_json_schema(),
                "project_observed": ProjectFactPayload.model_json_schema(),
                "service_observed": ServiceFactPayload.model_json_schema(),
                "endpoint_observed": EndpointFactPayload.model_json_schema(),
                "deployment_observed": DeploymentFactPayload.model_json_schema(),
                "pr_observed": PullRequestFactPayload.model_json_schema(),
                "docs_invariant_observed": DocsInvariantFactPayload.model_json_schema(),
                "ticket_observed": TicketFactPayload.model_json_schema(),
                "control_telemetry_observed": ControlTelemetryFactPayload.model_json_schema(),
                "vulnerability_observed": VulnerabilityFactPayload.model_json_schema(),
            },
        }

    def lint_rule_pack(self, manifest: RulePackManifest) -> list[RuleLintDiagnostic]:
        return lint_rule_pack(manifest)


def synthesize_fact_from_node(node: BaseNode) -> FactEnvelope | None:
    """Synthesize a current-state FactEnvelope from an existing live graph node for dry-run sweeps."""
    if isinstance(node, EnvironmentNode):
        return FactEnvelope(
            fact_type=FactType.ENVIRONMENT_OBSERVED,
            source_watcher="dry_run_sweep",
            external_delivery_id=f"sweep:{node.node_id}:{node.version}",
            ordering_key=node.application_id or node.node_id,
            subject_node_id=node.node_id,
            subject_node_type=NodeType.ENVIRONMENT,
            payload=EnvironmentFactPayload(
                name=node.name,
                environment_kind=node.environment_kind,
                application_id=node.application_id,
                tier=node.tier,
                exposure_tier=node.exposure_tier,
                compliance_domains=list(node.compliance_domains),
                active_status=node.active_status,
                base_url=node.base_url,
                egress_allowlist=list(node.egress_allowlist),
                repro_target_eligible=node.repro_target_eligible,
            ),
        ).with_computed_hash()
    if isinstance(node, ApplicationNode):
        return FactEnvelope(
            fact_type=FactType.APPLICATION_OBSERVED,
            source_watcher="dry_run_sweep",
            external_delivery_id=f"sweep:{node.node_id}:{node.version}",
            ordering_key=node.node_id,
            subject_node_id=node.node_id,
            subject_node_type=NodeType.APPLICATION,
            payload=ApplicationFactPayload(
                name=node.name,
                project_id=node.project_id,
                owner_team=node.owner_team,
                tier=node.tier,
                compliance_scope=list(node.compliance_scope),
                default_staging_env_id=node.default_staging_env_id,
                active_status=node.active_status,
            ),
        ).with_computed_hash()
    if isinstance(node, ServiceNode):
        return FactEnvelope(
            fact_type=FactType.SERVICE_OBSERVED,
            source_watcher="dry_run_sweep",
            external_delivery_id=f"sweep:{node.node_id}:{node.version}",
            ordering_key=node.node_id,
            subject_node_id=node.node_id,
            subject_node_type=NodeType.SERVICE,
            payload=ServiceFactPayload(
                name=node.name,
                repo_url=node.repo_url,
                commit_sha=node.commit_sha,
                codeowners=list(node.codeowners),
                trust_ring=node.trust_ring,
                data_sensitivity=list(node.data_sensitivity),
                deprecated=node.deprecated,
            ),
        ).with_computed_hash()
    if isinstance(node, DeploymentNode):
        return FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="dry_run_sweep",
            external_delivery_id=f"sweep:{node.node_id}:{node.version}",
            ordering_key=node.service_id,
            subject_node_id=node.node_id,
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id=node.service_id,
                environment_id=node.environment_id,
                rollout_state=node.rollout_state,
                image_digest=node.image_digest,
                commit_sha=node.commit_sha,
                version_tag=node.version_tag,
                replica_count=node.replica_count,
                feature_flags=dict(node.feature_flags),
            ),
        ).with_computed_hash()
    if isinstance(node, PRNode):
        return FactEnvelope(
            fact_type=FactType.PR_OBSERVED,
            source_watcher="dry_run_sweep",
            external_delivery_id=f"sweep:{node.node_id}:{node.version}",
            ordering_key=f"repo:{node.repo}",
            subject_node_id=node.node_id,
            subject_node_type=NodeType.PR,
            payload=PullRequestFactPayload(
                repo=node.repo,
                pr_number=node.pr_number,
                title=node.title,
                status=node.status,
                commit_sha=node.commit_sha,
                author=node.author,
                candidate_image_digest=node.candidate_image_digest,
            ),
        ).with_computed_hash()
    if isinstance(node, VulnerabilityNode):
        return FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="dry_run_sweep",
            external_delivery_id=f"sweep:{node.node_id}:{node.version}",
            ordering_key=node.affected_service or node.node_id,
            subject_node_id=node.node_id,
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=node.source_type,
                cve_id=node.cve_id,
                cwe_id=node.cwe_id,
                cwe_severity=node.cwe_severity,
                affected_service=node.affected_service,
                affected_package=node.affected_package,
                affected_version=node.affected_version,
                affected_repos=list(node.affected_repos),
                dependency_in_use=node.dependency_in_use,
                enrichment_status=node.enrichment_status,
                reachability_verdict=node.reachability_verdict,
            ),
        ).with_computed_hash()
    return None


async def resolve_action_targets(
    *,
    graph: GraphStore,
    action: RuleAction,
    fact: FactEnvelope,
    subject_node: BaseNode | None,
) -> list[BaseNode]:
    """Resolve the exact graph nodes targeted by a RuleAction."""
    if action.target == "subject":
        return [subject_node] if subject_node is not None else []

    if action.target == "linked_open_vulnerabilities":
        service_id = ""
        payload_dump = fact.payload.model_dump(mode="json")
        if "service_id" in payload_dump and isinstance(payload_dump["service_id"], str):
            service_id = payload_dump["service_id"]
        elif isinstance(subject_node, ServiceNode):
            service_id = subject_node.node_id
        elif isinstance(subject_node, DeploymentNode):
            service_id = subject_node.service_id

        vulns = await graph.list_nodes(NodeType.VULNERABILITY)
        matched: list[BaseNode] = []
        for node in vulns:
            if not isinstance(node, VulnerabilityNode):
                continue
            if node.repro_status == ReproStatus.RESOLVED:
                continue
            if service_id and node.affected_service == service_id:
                matched.append(node)
        return matched

    if action.target == "linked_prs":
        prs = await graph.list_nodes(NodeType.PR)
        return [p for p in prs if isinstance(p, PRNode)]

    return []


class RuleDryRunEvaluator:
    """Runs proposed rule packs against the live Symbolic Graph with ZERO side effects."""

    def __init__(
        self,
        *,
        graph_store: GraphStore,
        rule_provider: RuleSetProvider,
        evaluator: SymbolicRuleEvaluator | None = None,
        policy: MutationPolicy | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph_store
        self._rule_provider = rule_provider
        self._evaluator = evaluator or SymbolicRuleEvaluator()
        self._policy = policy or MutationPolicy()
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def _simulate_packs(
        self,
        *,
        packs: list[RulePackManifest],
        facts: list[FactEnvelope],
    ) -> tuple[
        list[RuleMatchRecord],
        dict[str, EffectiveNodeDiff],
        list[dict[str, Any]],
        dict[str, EffectivePriorityDelta],
        list[EffectiveWorkflowTrigger],
        list[dict[str, Any]],
        list[str],
    ]:
        overlay = DryRunOverlayGraphStore(self._graph)
        originals: dict[str, BaseNode] = {}
        matches: list[RuleMatchRecord] = []
        edges_added: list[dict[str, Any]] = []
        priority_deltas: dict[str, EffectivePriorityDelta] = {}
        workflows: list[EffectiveWorkflowTrigger] = []
        derived_facts: list[dict[str, Any]] = []
        violations: list[str] = []

        for fact in facts:
            subject = await overlay.get_node(fact.subject_node_id)
            if subject is not None and subject.node_id not in originals:
                originals[subject.node_id] = subject
            payload_dict = fact.payload.model_dump(mode="json")
            delta = FactChangeDelta(
                subject_node_id=fact.subject_node_id,
                subject_node_type=fact.subject_node_type,
                operation="observe" if subject is not None else "create",
                changed_fields=sorted(payload_dict.keys()),
                old_state=subject.model_dump(mode="json") if subject is not None else {},
                new_state=payload_dict,
            )
            eval_out = await self._evaluator.evaluate_packs(
                packs=packs,
                fact=fact,
                delta=delta,
                subject_node=subject,
                graph=overlay,
            )
            matches.extend(eval_out.matches)
            for df in eval_out.derived_facts:
                derived_facts.append(df.model_dump(mode="json"))

            for pack_id, rule_id, action, triggering_fact in eval_out.emitted_actions:
                targets = await resolve_action_targets(
                    graph=overlay,
                    action=action,
                    fact=triggering_fact,
                    subject_node=await overlay.get_node(triggering_fact.subject_node_id),
                )
                if action.action == RuleActionType.SET_NODE_FIELDS:
                    for tgt in targets:
                        if tgt.node_id not in originals:
                            originals[tgt.node_id] = tgt
                        try:
                            candidate = tgt.model_copy(update=dict(action.fields))
                            self._policy.validate(
                                mutator=MutatorPrincipal.SYMBOLIC_RECONCILER,
                                existing=tgt,
                                candidate=candidate,
                            )
                            await overlay.upsert_node(candidate)
                        except (UnauthorizedMutationError, ValueError, Exception) as exc:
                            violations.append(
                                f"rule '{rule_id}' on '{tgt.node_id}': {type(exc).__name__}: {exc}"
                            )
                elif action.action == RuleActionType.ADJUST_PRIORITY_SCORE:
                    for tgt in targets:
                        if not isinstance(tgt, VulnerabilityNode):
                            continue
                        if tgt.node_id not in originals:
                            originals[tgt.node_id] = tgt
                        old_score = tgt.priority_score
                        new_score = old_score + action.delta
                        if action.floor is not None:
                            new_score = max(new_score, action.floor)
                        if action.ceiling is not None:
                            new_score = min(new_score, action.ceiling)
                        new_score = round(max(0.0, min(100.0, new_score)), 2)
                        candidate = tgt.model_copy(update={"priority_score": new_score})
                        try:
                            self._policy.validate(
                                mutator=MutatorPrincipal.SYMBOLIC_RECONCILER,
                                existing=tgt,
                                candidate=candidate,
                            )
                            await overlay.upsert_node(candidate)
                            prev_delta = priority_deltas.get(tgt.node_id)
                            base_old = prev_delta.old_score if prev_delta is not None else old_score
                            reasons = list(prev_delta.reasons) if prev_delta is not None else []
                            if action.reason:
                                reasons.append(action.reason)
                            priority_deltas[tgt.node_id] = EffectivePriorityDelta(
                                vulnerability_id=tgt.node_id,
                                old_score=base_old,
                                new_score=new_score,
                                delta=round(new_score - base_old, 2),
                                reasons=reasons,
                            )
                        except Exception as exc:
                            violations.append(
                                f"rule '{rule_id}' priority on '{tgt.node_id}': {exc}"
                            )
                elif action.action == RuleActionType.UPSERT_EDGE and action.edge_type is not None:
                    for tgt in targets:
                        if action.edge_target_field in {"subject_node_id", "fact.subject_node_id"}:
                            edge_target_id = triggering_fact.subject_node_id
                        else:
                            edge_target_id = (
                                str(
                                    triggering_fact.payload.model_dump(mode="json").get(
                                        action.edge_target_field or "", ""
                                    )
                                )
                                if action.edge_target_field
                                else ""
                            )
                        if not edge_target_id:
                            continue
                        target_node = await overlay.get_node(edge_target_id)
                        if target_node is None:
                            continue
                        try:
                            validate_edge_topology(
                                action.edge_type, tgt.node_type, target_node.node_type
                            )
                            edge = GraphEdge(
                                edge_id=GraphEdge.make_id(
                                    action.edge_type, tgt.node_id, target_node.node_id
                                ),
                                edge_type=action.edge_type,
                                source_id=tgt.node_id,
                                target_id=target_node.node_id,
                                properties=dict(action.edge_properties),
                            )
                            await overlay.upsert_edge(edge)
                            edges_added.append(edge.model_dump(mode="json"))
                        except Exception as exc:
                            violations.append(f"rule '{rule_id}' edge: {exc}")
                elif action.action == RuleActionType.DISPATCH_WORKFLOW:
                    target_ids = [t.node_id for t in targets] or [triggering_fact.subject_node_id]
                    for tid in target_ids:
                        workflows.append(
                            EffectiveWorkflowTrigger(
                                workflow=action.workflow,
                                target_node_id=tid,
                                rule_id=rule_id,
                                pack_id=pack_id,
                            )
                        )

        node_diffs: dict[str, EffectiveNodeDiff] = {}
        for nid, updated_node in overlay._nodes_overlay.items():
            orig = originals.get(nid)
            if orig is None:
                continue
            before_d = orig.model_dump(mode="json")
            after_d = updated_node.model_dump(mode="json")
            changed = sorted(k for k in after_d if before_d.get(k) != after_d.get(k))
            if changed:
                node_diffs[nid] = EffectiveNodeDiff(
                    node_id=nid,
                    node_type=updated_node.node_type,
                    changed_fields=changed,
                    before={k: before_d.get(k) for k in changed},
                    after={k: after_d.get(k) for k in changed},
                )

        return (
            matches,
            node_diffs,
            edges_added,
            priority_deltas,
            workflows,
            derived_facts,
            violations,
        )

    async def dry_run_evaluate(
        self,
        *,
        candidate_manifest: RulePackManifest,
        sample_facts: list[FactEnvelope] | None = None,
        target_node_ids: list[str] | None = None,
        include_active_diff: bool = True,
    ) -> RuleDryRunReport:
        """Evaluate a proposed rule pack against the live Symbolic Graph with zero side effects."""
        t0 = time.perf_counter()
        pack = (
            candidate_manifest
            if candidate_manifest.content_hash
            else candidate_manifest.with_computed_hash()
        )
        lint_diags = lint_rule_pack(pack)

        facts: list[FactEnvelope] = []
        mode = "live_graph_sweep"
        if sample_facts:
            facts.extend(f if f.fact_hash else f.with_computed_hash() for f in sample_facts)
            mode = "sample_facts_against_live_graph"

        if target_node_ids:
            for nid in target_node_ids:
                node = await self._graph.get_node(nid)
                if node is not None:
                    syn = synthesize_fact_from_node(node)
                    if syn is not None:
                        facts.append(syn)
            mode = "live_graph_plus_sample_facts" if sample_facts else "scoped_live_graph_sweep"
        elif not sample_facts:
            all_nodes = await self._graph.list_nodes()
            for node in all_nodes:
                syn = synthesize_fact_from_node(node)
                if syn is not None:
                    facts.append(syn)

        active_packs = await self._rule_provider.get_active_packs()
        # Replace any active pack with the same pack_id so candidate is evaluated in-situ
        candidate_set = [p for p in active_packs if p.pack_id != pack.pack_id] + [pack]

        (
            cand_matches,
            cand_diffs,
            cand_edges,
            cand_prios,
            cand_workflows,
            cand_derived,
            violations,
        ) = await self._simulate_packs(packs=candidate_set, facts=facts)

        baseline_diff: BaselineComparisonDiff | None = None
        if include_active_diff:
            (
                _base_matches,
                base_diffs,
                _base_edges,
                _base_prios,
                base_workflows,
                _base_derived,
                _base_viols,
            ) = await self._simulate_packs(packs=active_packs, facts=facts)

            base_ids = set(base_diffs.keys())
            cand_ids = set(cand_diffs.keys())
            changed_ids = sorted(
                nid
                for nid in (base_ids & cand_ids)
                if base_diffs[nid].after != cand_diffs[nid].after
            )
            base_wf_keys = {(w.workflow, w.target_node_id) for w in base_workflows}
            cand_wf_keys = {(w.workflow, w.target_node_id) for w in cand_workflows}
            active_for_pack = next(
                (p.version for p in active_packs if p.pack_id == pack.pack_id), None
            )
            baseline_diff = BaselineComparisonDiff(
                active_pack_version=active_for_pack,
                newly_affected_node_ids=sorted(cand_ids - base_ids),
                removed_effect_node_ids=sorted(base_ids - cand_ids),
                changed_node_ids=changed_ids,
                new_workflow_triggers=[
                    w for w in cand_workflows if (w.workflow, w.target_node_id) not in base_wf_keys
                ],
                removed_workflow_triggers=[
                    w for w in base_workflows if (w.workflow, w.target_node_id) not in cand_wf_keys
                ],
            )

        has_lint_errors = any(d.severity == "error" for d in lint_diags)
        safe = (not has_lint_errors) and (len(violations) == 0)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        report = RuleDryRunReport(
            pack_id=pack.pack_id,
            candidate_version=pack.version,
            candidate_content_hash=pack.content_hash,
            evaluation_mode=mode,
            facts_evaluated=len(facts),
            rules_fired=cand_matches,
            effective_node_diffs=sorted(cand_diffs.values(), key=lambda d: d.node_id),
            effective_edges_added=cand_edges,
            effective_priority_deltas=sorted(cand_prios.values(), key=lambda p: p.vulnerability_id),
            effective_workflows_triggered=cand_workflows,
            effective_derived_facts=cand_derived,
            baseline_diff_vs_active=baseline_diff,
            lint_diagnostics=lint_diags,
            mutation_matrix_violations=violations,
            safe_to_propose=safe,
            evaluation_duration_ms=duration_ms,
        ).with_computed_proof()

        self._telemetry.metrics.increment(
            MetricNames.RULES_DRY_RUN_TOTAL,
            tags={"pack_id": pack.pack_id, "safe_to_propose": str(safe).lower()},
        )
        return report
