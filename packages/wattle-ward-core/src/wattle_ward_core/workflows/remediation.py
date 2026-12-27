"""CodeRemediationWorkflow — Section 3 Correlate -> Fix -> Test deterministic patch pipeline."""

from __future__ import annotations

from wattle_ward_core.domain.enums import EdgeType, ReproStatus
from wattle_ward_core.domain.errors import NodeNotFoundError, WattleWardError
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.domain.verification import (
    OracleSpec,
    RemediationPatchProposal,
    RemediationValidationResult,
)
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.execution import RemediationAgent, SandboxRunner
from wattle_ward_core.services.environment_resolver import EnvironmentTargetResolver
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.oracle_evaluator import DeterministicOracleEvaluator


class CodeRemediationWorkflow:
    """Correlates confirmed findings to source, synthesizes minimal patches, and validates via oracle."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        sandbox_runner: SandboxRunner,
        remediation_agent: RemediationAgent,
        oracle_evaluator: DeterministicOracleEvaluator | None = None,
        environment_resolver: EnvironmentTargetResolver | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._runner = sandbox_runner
        self._agent = remediation_agent
        self._evaluator = oracle_evaluator or DeterministicOracleEvaluator()
        self._env_resolver = environment_resolver or EnvironmentTargetResolver(graph_service)

    async def verify_reported_patch(
        self,
        vuln_id: str,
        proposal: RemediationPatchProposal,
    ) -> RemediationValidationResult:
        """Deterministically validate an async agent's RemediationPatchProposal in a naked sandbox."""
        return await self.generate_and_verify_patch(vuln_id, precomputed_proposal=proposal)

    async def generate_and_verify_patch(
        self,
        vuln_id: str,
        *,
        precomputed_proposal: RemediationPatchProposal | None = None,
    ) -> RemediationValidationResult:
        raw_v = await self._graph.require_node(vuln_id)
        if not isinstance(raw_v, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{vuln_id}'")
        vuln = raw_v

        if vuln.repro_status != ReproStatus.CONFIRMED:
            raise WattleWardError(
                f"Cannot remediate '{vuln_id}' unless repro_status is 'confirmed'"
            )

        edges = await self._graph.graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.VERIFIED_BY
        )
        if not edges:
            raise NodeNotFoundError(f"No OracleNode linked to '{vuln_id}'")
        linked_oracles: list[OracleNode] = []
        for edge in edges:
            raw_o = await self._graph.get_node(edge.target_id)
            if isinstance(raw_o, OracleNode):
                linked_oracles.append(raw_o)
        if not linked_oracles:
            raise NodeNotFoundError(f"Invalid OracleNode '{edges[0].target_id}'")
        oracle = linked_oracles[0]

        repro_script = (await self._artifacts.get_bytes(oracle.repro_script_ref)).decode("utf-8")
        trace_data = ""
        if oracle.last_trace_ref and await self._artifacts.exists(oracle.last_trace_ref):
            trace_data = (await self._artifacts.get_bytes(oracle.last_trace_ref)).decode("utf-8")

        proposal = (
            precomputed_proposal
            if precomputed_proposal is not None
            else await self._agent.synthesize_patch(vuln, oracle, repro_script, trace_data)
        )
        patch_ref = await self._artifacts.put_json(
            {
                "canonical_id": vuln.canonical_id,
                "vulnerability_node_id": vuln.node_id,
                "proposal": proposal.model_dump(mode="json"),
            }
        )

        # Deterministic oracle test across ALL linked oracles on patched snapshot (naked)
        snapshot_id, _resolved_env = await self._env_resolver.resolve_snapshot_or_target(vuln)
        all_oracles_defeated = True
        regression_passed = True
        checked_oracle_ids: list[str] = []

        for linked_o in linked_oracles:
            script_text = (await self._artifacts.get_bytes(linked_o.repro_script_ref)).decode(
                "utf-8"
            )
            handle = await self._runner.provision(
                snapshot_id,
                controls=[],
                network_isolated=True,
                patch_diff=proposal.unified_diff,
            )
            try:
                spec = OracleSpec(
                    assertion_type=linked_o.assertion_type,
                    expected_value=linked_o.expected_value,
                )
                repro_exec = await self._runner.exec_script(handle, script_text)
                repro_val = self._evaluator.evaluate(spec, repro_exec)
                if repro_val.oracle_matched:
                    all_oracles_defeated = False
                if not checked_oracle_ids:
                    reg_exec = await self._runner.run_regression_suite(handle)
                    regression_passed = reg_exec.exit_code == 0
            finally:
                await self._runner.destroy(handle)
            checked_oracle_ids.append(linked_o.node_id)

        ready = all_oracles_defeated and regression_passed
        trace = ReasoningTrace(
            verdict="REMEDIATION_PATCH_VERIFIED" if ready else "REMEDIATION_PATCH_REJECTED",
            subject_node_id=vuln.node_id,
            symbol_trace=[
                SymbolTraceEntry(
                    node_type=vuln.node_type,
                    node_id=vuln.node_id,
                    attributes={"affected_service": vuln.affected_service},
                )
            ],
            rationale={
                "patch_artifact_ref": patch_ref,
                "oracles_checked": checked_oracle_ids,
                "all_oracles_defeated": all_oracles_defeated,
                "regression_suite_passed": regression_passed,
                "target_files": list(proposal.target_files),
                "line_churn": proposal.line_churn,
            },
        ).with_computed_proof()
        await self._graph.ledger.append_trace(trace)

        return RemediationValidationResult(
            vulnerability_node_id=vuln.node_id,
            canonical_id=vuln.canonical_id,
            patch_artifact_ref=patch_ref,
            repro_defeated=all_oracles_defeated,
            regression_suite_passed=regression_passed,
            ready_for_appsec_pr=ready,
            target_files=list(proposal.target_files),
            line_churn=proposal.line_churn,
        )
