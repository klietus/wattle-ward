"""NakedReproGateWorkflow — automated stopgap retirement without WAF/eBPF filters bound."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    MutatorPrincipal,
    ReproStatus,
    ValidationStatus,
)
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.domain.verification import OracleSpec, ReportValidationPayload
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.execution import SandboxRunner
from wattle_ward_core.ports.security import EdgeEnforcer
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.oracle_evaluator import DeterministicOracleEvaluator


@dataclass(frozen=True)
class NakedReproOutcome:
    """Outcome of running the Naked Repro Gate for a merged remediating PR."""

    pr_node_id: str
    vulnerability_node_id: str
    repro_defeated: bool
    retired_control_ids: list[str]
    locked_control_ids: list[str]
    validation: ReportValidationPayload
    trace_artifact_ref: str
    reasoning_trace_id: str
    incomplete_remediation_alert: bool


class NakedReproGateWorkflow:
    """Boots candidate image naked (controls=[]) to confirm root-cause fix before retiring stopgaps."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        sandbox_runner: SandboxRunner,
        enforcer: EdgeEnforcer,
        oracle_evaluator: DeterministicOracleEvaluator | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._runner = sandbox_runner
        self._enforcer = enforcer
        self._evaluator = oracle_evaluator or DeterministicOracleEvaluator()

    async def evaluate_merged_pr(
        self,
        pr_node_id: str,
        *,
        candidate_image_digest: str | None = None,
    ) -> list[NakedReproOutcome]:
        raw_pr = await self._graph.require_node(pr_node_id)
        if not isinstance(raw_pr, PRNode):
            raise TypeError(f"Expected PRNode for '{pr_node_id}'")
        pr = raw_pr

        remediate_edges = await self._graph.graph.get_edges(
            source_id=pr.node_id, edge_type=EdgeType.REMEDIATES
        ) + await self._graph.graph.get_edges(source_id=pr.node_id, edge_type=EdgeType.CLOSES)

        outcomes: list[NakedReproOutcome] = []
        # Never synthesize a fake "patched:" tag when candidate_image_digest is absent (fail closed!)
        image_ref = candidate_image_digest or pr.candidate_image_digest or f"commit:{pr.commit_sha}"

        for edge in remediate_edges:
            outcome = await self._evaluate_single_vulnerability(
                pr=pr,
                vuln_id=edge.target_id,
                candidate_image=image_ref,
            )
            if outcome is not None:
                outcomes.append(outcome)

        return outcomes

    async def _evaluate_single_vulnerability(
        self,
        *,
        pr: PRNode,
        vuln_id: str,
        candidate_image: str,
    ) -> NakedReproOutcome | None:
        raw_v = await self._graph.get_node(vuln_id)
        if not isinstance(raw_v, VulnerabilityNode):
            return None
        vuln = raw_v

        verified_edges = await self._graph.graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.VERIFIED_BY
        )
        if not verified_edges:
            return None
        linked_oracles: list[OracleNode] = []
        for v_edge in verified_edges:
            raw_o = await self._graph.get_node(v_edge.target_id)
            if isinstance(raw_o, OracleNode):
                linked_oracles.append(raw_o)
        if not linked_oracles:
            return None

        # Step 1: Queue all linked enforced ControlNodes for retirement
        mit_edges = await self._graph.graph.get_edges(
            target_id=vuln.node_id, edge_type=EdgeType.MITIGATES
        )
        queued_controls: list[ControlNode] = []
        for m_edge in mit_edges:
            raw_c = await self._graph.get_node(m_edge.source_id)
            if isinstance(raw_c, ControlNode):
                if raw_c.enforcement_state == EnforcementState.ENFORCED:
                    updated_c = raw_c.model_copy(
                        update={"enforcement_state": EnforcementState.QUEUED_FOR_RETIREMENT}
                    )
                    saved_c, _ = await self._graph.commit_node(
                        updated_c, mutator=MutatorPrincipal.GITHUB_WATCHER
                    )
                    queued_controls.append(saved_c)
                elif raw_c.enforcement_state == EnforcementState.QUEUED_FOR_RETIREMENT:
                    queued_controls.append(raw_c)

        # Step 2: Boot fresh isolated Stage 2 sandbox NAKED (controls=[]) per linked oracle
        validations: list[tuple[OracleNode, ReportValidationPayload]] = []
        for linked_o in linked_oracles:
            repro_script = (await self._artifacts.get_bytes(linked_o.repro_script_ref)).decode(
                "utf-8"
            )
            spec = OracleSpec(
                assertion_type=linked_o.assertion_type,
                expected_value=linked_o.expected_value,
            )
            handle = await self._runner.provision(
                candidate_image,
                controls=[],  # Explicitly NAKED: zero WAF/eBPF filters bound
                network_isolated=True,
            )
            try:
                exec_res = await self._runner.exec_script(handle, repro_script)
                val = self._evaluator.evaluate(spec, exec_res)
            finally:
                await self._runner.destroy(handle)
            validations.append((linked_o, val))

        # Surface first failing (still exploitable) validation, or the primary oracle's validation
        validation = next((v for _, v in validations if v.oracle_matched), validations[0][1])
        repro_defeated = all(not v.oracle_matched for _, v in validations)

        trace_ref = await self._artifacts.put_json(
            {
                "gate": "naked_repro_gate",
                "pr_node_id": pr.node_id,
                "candidate_image": candidate_image,
                "oracles_checked": [o.node_id for o, _ in validations],
                "validations": [
                    {"oracle_id": o.node_id, **v.model_dump(mode="json")} for o, v in validations
                ],
                "validation": validation.model_dump(mode="json"),
            }
        )
        retired_ids: list[str] = []
        locked_ids: list[str] = []
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")

        # Step 3: Conditional retirement or lock
        if repro_defeated:
            for ctrl in queued_controls:
                rollback_spec = (await self._artifacts.get_bytes(ctrl.rollback_spec_ref)).decode(
                    "utf-8"
                )
                await self._enforcer.rollback(ctrl.node_id, rollback_spec)
                retired_ctrl = ctrl.model_copy(
                    update={"enforcement_state": EnforcementState.RETIRED}
                )
                await self._graph.commit_node(
                    retired_ctrl, mutator=MutatorPrincipal.NAKED_REPRO_GATE
                )
                await self._graph.commit_edge(
                    edge_type=EdgeType.MITIGATES,
                    source_id=ctrl.node_id,
                    target_id=vuln.node_id,
                    mutator=MutatorPrincipal.NAKED_REPRO_GATE,
                    properties={
                        "state": "retired",
                        "retired_at": now_iso,
                        "verified_commit_sha": pr.commit_sha,
                        "trace_digest": trace_ref,
                    },
                )
                retired_ids.append(ctrl.node_id)

            latest_v = await self._graph.require_node(vuln.node_id)
            assert isinstance(latest_v, VulnerabilityNode)
            if latest_v.repro_status == ReproStatus.CONFIRMED:
                resolved_v = latest_v.model_copy(
                    update={
                        "repro_status": ReproStatus.RESOLVED,
                        "trace_artifact_ref": trace_ref,
                        "exposure_alert_open": False,
                    }
                )
                await self._graph.commit_node(resolved_v, mutator=MutatorPrincipal.NAKED_REPRO_GATE)

            for linked_o, _ in validations:
                updated_o = linked_o.model_copy(
                    update={
                        "last_validation_status": ValidationStatus.FAIL,  # Exploit failed == fixed
                        "last_trace_ref": trace_ref,
                    }
                )
                await self._graph.commit_node(updated_o, mutator=MutatorPrincipal.NAKED_REPRO_GATE)
            verdict = "NAKED_REPRO_DEFEATED_STOPGAP_RETIRED"
        else:
            # Vulnerability STILL present naked: lock controls in ENFORCED & raise alert
            for ctrl in queued_controls:
                locked_ctrl = ctrl.model_copy(
                    update={"enforcement_state": EnforcementState.ENFORCED}
                )
                await self._graph.commit_node(
                    locked_ctrl, mutator=MutatorPrincipal.NAKED_REPRO_GATE
                )
                locked_ids.append(ctrl.node_id)
            verdict = "NAKED_REPRO_STILL_EXPLOITABLE_STOPGAP_LOCKED"

        trace = ReasoningTrace(
            verdict=verdict,
            subject_node_id=vuln.node_id,
            symbol_trace=[
                SymbolTraceEntry(
                    node_type=pr.node_type,
                    node_id=pr.node_id,
                    attributes={"commit_sha": pr.commit_sha, "candidate_image": candidate_image},
                ),
                SymbolTraceEntry(
                    node_type=vuln.node_type,
                    node_id=vuln.node_id,
                    edge_via=EdgeType.REMEDIATES.value,
                    attributes={"repro_defeated": repro_defeated},
                ),
            ],
            rationale={
                "retired_control_ids": retired_ids,
                "locked_control_ids": locked_ids,
                "trace_artifact_ref": trace_ref,
            },
        ).with_computed_proof()
        await self._graph.ledger.append_trace(trace)

        return NakedReproOutcome(
            pr_node_id=pr.node_id,
            vulnerability_node_id=vuln.node_id,
            repro_defeated=repro_defeated,
            retired_control_ids=retired_ids,
            locked_control_ids=locked_ids,
            validation=validation,
            trace_artifact_ref=trace_ref,
            reasoning_trace_id=trace.decision_id,
            incomplete_remediation_alert=not repro_defeated,
        )
