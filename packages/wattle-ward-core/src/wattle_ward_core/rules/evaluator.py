"""Pure-Python deterministic SymbolicRuleEvaluator, static linter, and built-in starter rule pack."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from wattle_ward_core.domain.edges import ALLOWED_EDGE_ENDPOINTS
from wattle_ward_core.domain.enums import (
    FactType,
    MutatorPrincipal,
    NodeType,
    RuleActionType,
)
from wattle_ward_core.domain.facts import DerivedFactPayload, FactChangeDelta, FactEnvelope
from wattle_ward_core.domain.mutation_matrix import MUTATION_MATRIX
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.rules import (
    FieldPredicate,
    NeighborQueryPredicate,
    PredicateGroup,
    RuleAction,
    RuleLintDiagnostic,
    RuleMatchRecord,
    RulePackManifest,
    RuleWhen,
    SymbolicRule,
)
from wattle_ward_core.ports.graph import GraphStore

MAX_DERIVATION_DEPTH: int = 6
MAX_RULE_FIRINGS_PER_FACT: int = 100
_REDOS_SUSPECT_RE = re.compile(r"\((?:[^()]*[+*][^()]*)\)[+*?{]")


def _resolve_dot_path(root: dict[str, Any], path: str) -> Any:
    current: Any = root
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _eval_leaf_predicate(ctx: dict[str, Any], pred: FieldPredicate) -> bool:
    actual = _resolve_dot_path(ctx, pred.field)
    op = pred.op
    expected = pred.value

    if op == "exists":
        return actual is not None
    if op == "not_empty":
        if actual is None:
            return False
        if isinstance(actual, (str, list, dict, set, tuple)):
            return len(actual) > 0
        return True
    if op == "eq":
        return bool(actual == expected)
    if op == "ne":
        return bool(actual != expected)
    if op == "in":
        return isinstance(expected, (list, tuple, set)) and actual in expected
    if op == "not_in":
        return isinstance(expected, (list, tuple, set)) and actual not in expected
    if op in {"gt", "gte", "lt", "lte"}:
        if not isinstance(actual, (int, float)) or not isinstance(expected, (int, float)):
            return False
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        return actual <= expected
    if op == "contains":
        if isinstance(actual, str) and isinstance(expected, str):
            return expected in actual
        if isinstance(actual, (list, tuple, set)):
            return expected in actual
        return False
    if op == "startswith":
        return isinstance(actual, str) and isinstance(expected, str) and actual.startswith(expected)
    if op == "regex":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return re.search(expected, actual) is not None
    return False


def lint_rule_pack(manifest: RulePackManifest) -> list[RuleLintDiagnostic]:
    """Static verification of schema, duplicate rule IDs, ReDoS patterns, and Mutation Matrix policy."""
    diagnostics: list[RuleLintDiagnostic] = []
    seen_ids: set[str] = set()
    allowed_reconciler_fields: set[str] = set()
    for _nt, rule_policy in MUTATION_MATRIX.items():
        if MutatorPrincipal.SYMBOLIC_RECONCILER in rule_policy.allowed_mutators:
            restricted = rule_policy.field_restrictions.get(MutatorPrincipal.SYMBOLIC_RECONCILER)
            if restricted:
                allowed_reconciler_fields.update(restricted)

    def _check_predicates(rule_id: str, group: PredicateGroup) -> None:
        all_preds: list[FieldPredicate | NeighborQueryPredicate] = [
            *group.all,
            *group.any,
            *group.not_,
        ]
        for pred in all_preds:
            if isinstance(pred, FieldPredicate):
                if pred.op == "regex":
                    if not isinstance(pred.value, str) or len(pred.value) > 256:
                        diagnostics.append(
                            RuleLintDiagnostic(
                                severity="error",
                                rule_id=rule_id,
                                field=pred.field,
                                message="Regex pattern must be a string <= 256 chars",
                                suggestion="Shorten or simplify the regex predicate.",
                            )
                        )
                    elif _REDOS_SUSPECT_RE.search(pred.value):
                        diagnostics.append(
                            RuleLintDiagnostic(
                                severity="error",
                                rule_id=rule_id,
                                field=pred.field,
                                message=f"Potentially catastrophic backtracking (ReDoS) regex '{pred.value}'",
                                suggestion="Rewrite without nested quantifiers.",
                            )
                        )
                    else:
                        try:
                            re.compile(pred.value)
                        except re.error as exc:
                            diagnostics.append(
                                RuleLintDiagnostic(
                                    severity="error",
                                    rule_id=rule_id,
                                    field=pred.field,
                                    message=f"Invalid regex '{pred.value}': {exc}",
                                    suggestion="Fix regex syntax.",
                                )
                            )
            elif isinstance(pred, NeighborQueryPredicate):
                for sub in pred.where:
                    if (
                        sub.op == "regex"
                        and isinstance(sub.value, str)
                        and _REDOS_SUSPECT_RE.search(sub.value)
                    ):
                        diagnostics.append(
                            RuleLintDiagnostic(
                                severity="error",
                                rule_id=rule_id,
                                field=sub.field,
                                message="Potentially unsafe nested-quantifier regex in neighbor query",
                            )
                        )

    # Check emitted derived facts for same-stratum/backward cycles
    derived_emit_strata: dict[str, int] = {}
    for rule in manifest.rules:
        if rule.rule_id in seen_ids:
            diagnostics.append(
                RuleLintDiagnostic(
                    severity="error",
                    rule_id=rule.rule_id,
                    field="rule_id",
                    message=f"Duplicate rule_id '{rule.rule_id}' in pack '{manifest.pack_id}'",
                    suggestion="Ensure every rule_id in a RulePackManifest is unique.",
                )
            )
        seen_ids.add(rule.rule_id)
        _check_predicates(rule.rule_id, rule.when.predicates)

        for action in rule.then:
            if action.action == RuleActionType.SET_NODE_FIELDS:
                if not action.fields:
                    diagnostics.append(
                        RuleLintDiagnostic(
                            severity="error",
                            rule_id=rule.rule_id,
                            field="then.fields",
                            message="set_node_fields action must specify at least one field",
                        )
                    )
                for field_name in action.fields:
                    if field_name not in allowed_reconciler_fields:
                        diagnostics.append(
                            RuleLintDiagnostic(
                                severity="error",
                                rule_id=rule.rule_id,
                                field=f"then.fields.{field_name}",
                                message=(
                                    f"Field '{field_name}' is not authorized for "
                                    f"MutatorPrincipal.SYMBOLIC_RECONCILER in MUTATION_MATRIX"
                                ),
                                suggestion=(
                                    f"Allowed reconciler fields: {sorted(allowed_reconciler_fields)}"
                                ),
                            )
                        )
            elif action.action == RuleActionType.UPSERT_EDGE:
                if action.edge_type is None or action.edge_type not in ALLOWED_EDGE_ENDPOINTS:
                    diagnostics.append(
                        RuleLintDiagnostic(
                            severity="error",
                            rule_id=rule.rule_id,
                            field="then.edge_type",
                            message="upsert_edge requires a valid EdgeType",
                        )
                    )
            elif action.action == RuleActionType.EMIT_DERIVED_FACT:
                if not action.derived_kind:
                    diagnostics.append(
                        RuleLintDiagnostic(
                            severity="error",
                            rule_id=rule.rule_id,
                            field="then.derived_kind",
                            message="emit_derived_fact requires non-empty derived_kind",
                        )
                    )
                else:
                    derived_emit_strata[action.derived_kind] = max(
                        derived_emit_strata.get(action.derived_kind, -1), rule.stratum
                    )
            elif action.action == RuleActionType.DISPATCH_WORKFLOW and not action.workflow:
                diagnostics.append(
                    RuleLintDiagnostic(
                        severity="error",
                        rule_id=rule.rule_id,
                        field="then.workflow",
                        message="dispatch_workflow requires a non-empty workflow name",
                    )
                )

    # Stratification check: rules reading a derived_kind must be in a strictly higher stratum
    for rule in manifest.rules:
        if FactType.DERIVED_FACT in rule.when.fact_types:
            for pred in [*rule.when.predicates.all, *rule.when.predicates.any]:
                if (
                    isinstance(pred, FieldPredicate)
                    and pred.field == "fact.payload.derived_kind"
                    and isinstance(pred.value, str)
                    and pred.value in derived_emit_strata
                    and rule.stratum <= derived_emit_strata[pred.value]
                ):
                    diagnostics.append(
                        RuleLintDiagnostic(
                            severity="error",
                            rule_id=rule.rule_id,
                            field="stratum",
                            message=(
                                f"Stratification violation: rule '{rule.rule_id}' (stratum={rule.stratum}) "
                                f"reads derived_kind '{pred.value}' emitted at stratum {derived_emit_strata[pred.value]}"
                            ),
                            suggestion=f"Set stratum >= {derived_emit_strata[pred.value] + 1}.",
                        )
                    )

    return diagnostics


@dataclass
class EvaluationOutput:
    """Deterministic output produced by evaluating one or more rule packs over a fact."""

    matches: list[RuleMatchRecord] = field(default_factory=list)
    emitted_actions: list[tuple[str, str, RuleAction, FactEnvelope]] = field(default_factory=list)
    derived_facts: list[FactEnvelope] = field(default_factory=list)


class SymbolicRuleEvaluator:
    """Deterministic, stratified, pure-Python rule evaluator over a read-only GraphStore."""

    async def _eval_neighbor_predicate(
        self,
        graph: GraphStore,
        ctx: dict[str, Any],
        pred: NeighborQueryPredicate,
    ) -> bool:
        start_id = _resolve_dot_path(ctx, pred.from_field)
        if not isinstance(start_id, str) or not start_id:
            return False

        # Direct node check if start_id itself matches requested node_type & predicates
        matched_count = 0
        start_node = await graph.get_node(start_id)
        checked_ids: set[str] = set()
        candidates: list[BaseNode] = []

        if start_node is not None and pred.edge_type is None:
            candidates.append(start_node)
            checked_ids.add(start_node.node_id)

        edge_filter = {pred.edge_type} if pred.edge_type is not None else None
        traversal = await graph.traverse_bfs(
            start_id,
            max_depth=pred.max_depth,
            direction=pred.direction,
            edge_types=edge_filter,
        )
        for nid, node in traversal.nodes.items():
            if nid not in checked_ids and (pred.edge_type is None or nid != start_id):
                candidates.append(node)
                checked_ids.add(nid)

        for node in candidates:
            if pred.node_type is not None and node.node_type != pred.node_type:
                continue
            node_dict = node.model_dump(mode="json")
            if all(_eval_leaf_predicate(node_dict, cond) for cond in pred.where):
                matched_count += 1
                if matched_count >= pred.min_matches:
                    return True
        return False

    async def _eval_predicate(
        self,
        graph: GraphStore,
        ctx: dict[str, Any],
        pred: FieldPredicate | NeighborQueryPredicate,
    ) -> bool:
        if isinstance(pred, FieldPredicate):
            return _eval_leaf_predicate(ctx, pred)
        return await self._eval_neighbor_predicate(graph, ctx, pred)

    async def _eval_group(
        self,
        graph: GraphStore,
        ctx: dict[str, Any],
        group: PredicateGroup,
    ) -> bool:
        for p in group.all:
            if not await self._eval_predicate(graph, ctx, p):
                return False
        if group.any:
            any_matched = False
            for p in group.any:
                if await self._eval_predicate(graph, ctx, p):
                    any_matched = True
                    break
            if not any_matched:
                return False
        for p in group.not_:
            if await self._eval_predicate(graph, ctx, p):
                return False
        return True

    async def evaluate_packs(
        self,
        *,
        packs: list[RulePackManifest],
        fact: FactEnvelope,
        delta: FactChangeDelta,
        subject_node: BaseNode | None,
        graph: GraphStore,
    ) -> EvaluationOutput:
        """Execute all enabled rules across `packs` in stratified deterministic order."""
        ordered_rules: list[tuple[RulePackManifest, SymbolicRule]] = []
        for pack in packs:
            verified_pack = pack if pack.content_hash else pack.with_computed_hash()
            for rule in verified_pack.rules:
                if rule.enabled:
                    ordered_rules.append((verified_pack, rule))

        ordered_rules.sort(
            key=lambda item: (item[1].stratum, item[1].priority, item[0].pack_id, item[1].rule_id)
        )

        output = EvaluationOutput()
        working_facts: list[FactEnvelope] = [fact]
        seen_firings: set[tuple[str, str, str]] = set()
        firings = 0

        idx = 0
        while idx < len(working_facts) and firings < MAX_RULE_FIRINGS_PER_FACT:
            current_fact = working_facts[idx]
            idx += 1

            ctx: dict[str, Any] = {
                "fact": current_fact.model_dump(mode="json"),
                "delta": delta.model_dump(mode="json"),
                "subject": subject_node.model_dump(mode="json") if subject_node is not None else {},
            }

            for pack, rule in ordered_rules:
                if firings >= MAX_RULE_FIRINGS_PER_FACT:
                    break
                if current_fact.fact_type not in rule.when.fact_types:
                    continue
                if rule.when.changed_fields and not any(
                    f in delta.changed_fields for f in rule.when.changed_fields
                ):
                    continue

                dedup_key = (
                    current_fact.fact_hash or current_fact.fact_id,
                    pack.pack_id,
                    rule.rule_id,
                )
                if dedup_key in seen_firings:
                    continue

                if not await self._eval_group(graph, ctx, rule.when.predicates):
                    continue

                seen_firings.add(dedup_key)
                firings += 1
                output.matches.append(
                    RuleMatchRecord(
                        pack_id=pack.pack_id,
                        pack_version=pack.version,
                        pack_hash=pack.content_hash,
                        rule_id=rule.rule_id,
                        stratum=rule.stratum,
                        fact_id=current_fact.fact_id,
                        subject_node_id=current_fact.subject_node_id,
                        actions_count=len(rule.then),
                    )
                )

                for action in rule.then:
                    output.emitted_actions.append(
                        (pack.pack_id, rule.rule_id, action, current_fact)
                    )
                    if (
                        action.action == RuleActionType.EMIT_DERIVED_FACT
                        and current_fact.derivation_depth < MAX_DERIVATION_DEPTH
                    ):
                        derived = FactEnvelope(
                            fact_type=FactType.DERIVED_FACT,
                            source_watcher=f"rule:{pack.pack_id}:{rule.rule_id}",
                            external_delivery_id=f"derived:{current_fact.fact_id}:{rule.rule_id}",
                            ordering_key=current_fact.ordering_key,
                            subject_node_id=current_fact.subject_node_id,
                            subject_node_type=current_fact.subject_node_type,
                            derivation_depth=current_fact.derivation_depth + 1,
                            parent_fact_id=current_fact.fact_id,
                            payload=DerivedFactPayload(
                                derived_kind=action.derived_kind,
                                emitted_by_rule_id=rule.rule_id,
                                emitted_by_pack_id=pack.pack_id,
                                attributes=dict(action.derived_attributes),
                            ),
                        ).with_computed_hash()
                        working_facts.append(derived)
                        output.derived_facts.append(derived)

        return output


def default_core_posture_pack() -> RulePackManifest:
    """Built-in v1 starter rule pack capturing core Wattle Ward symbolic triage rules."""
    return RulePackManifest(
        pack_id="core-posture-rules",
        version=1,
        schema_version=1,
        description="Default Wattle Ward symbolic posture, escalation, and reachability triage rules",
        owner_team="appsec-platform",
        tags=["core", "default"],
        rules=[
            SymbolicRule(
                rule_id="prod_ring0_rollout_escalates_open_vulns",
                stratum=0,
                priority=10,
                description="Escalate linked open vulnerabilities when a service rolls to prod_100 in Ring-0 prod.",
                when=RuleWhen(
                    fact_types=[FactType.DEPLOYMENT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.rollout_state", op="eq", value="prod_100"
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
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="linked_open_vulnerabilities",
                        workflow="re_score",
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="unused_dependency_deprioritize",
                stratum=1,
                priority=20,
                description="Deprioritize vulnerabilities whose dependency is proven unused in production code.",
                when=RuleWhen(
                    fact_types=[FactType.VULNERABILITY_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.dependency_in_use", op="eq", value=False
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
                        fields={"priority_score": 5.0},
                    ),
                    RuleAction(
                        action=RuleActionType.EMIT_DERIVED_FACT,
                        derived_kind="repro_suppressed_unused_dependency",
                        derived_attributes={"reason": "dependency_not_in_use"},
                    ),
                ],
            ),
            SymbolicRule(
                rule_id="pr_merge_triggers_naked_repro_gate",
                stratum=1,
                priority=5,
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
        ],
    ).with_computed_hash()
