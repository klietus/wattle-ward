"""RegressionGateWorkflow — Section 5 CI/CD Canonical Security Corpus enforcement gate."""

from __future__ import annotations

from datetime import UTC, datetime

from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    MutatorPrincipal,
    NodeType,
)
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.verification import (
    OracleRegressionCheck,
    OracleSpec,
    RegressionGateReport,
)
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.execution import SandboxRunner
from wattle_ward_core.ports.security import EdgeEnforcer
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.oracle_evaluator import DeterministicOracleEvaluator


class RegressionGateWorkflow:
    """Runs all registered OracleNodes for a service against a release candidate image."""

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

    async def evaluate_release_candidate(
        self,
        *,
        service_id: str,
        candidate_image_digest: str,
        retire_stopgaps_on_pass: bool = False,
    ) -> RegressionGateReport:
        oracles = [
            n
            for n in await self._graph.list_nodes(NodeType.ORACLE)
            if isinstance(n, OracleNode)
            and n.regression_test_registered
            and (n.service_id == service_id or not n.service_id)
        ]

        checks: list[OracleRegressionCheck] = []
        # Provision a fresh isolated sandbox per OracleNode so crashes or side effects
        # from one exploit script can never contaminate subsequent oracles in the corpus.
        for oracle in oracles:
            script = (await self._artifacts.get_bytes(oracle.repro_script_ref)).decode("utf-8")
            handle = await self._runner.provision(
                candidate_image_digest,
                controls=[],  # Naked release candidate check
                network_isolated=True,
            )
            try:
                exec_res = await self._runner.exec_script(handle, script)
            finally:
                await self._runner.destroy(handle)
            spec = OracleSpec(
                assertion_type=oracle.assertion_type,
                expected_value=oracle.expected_value,
            )
            validation = self._evaluator.evaluate(spec, exec_res)
            checks.append(
                OracleRegressionCheck(
                    oracle_node_id=oracle.node_id,
                    vulnerability_id=oracle.vulnerability_id,
                    repro_defeated=not validation.oracle_matched,
                    validation=validation,
                )
            )

        passed = all(c.repro_defeated for c in checks)
        retired_control_ids: list[str] = []

        if passed and retire_stopgaps_on_pass:
            now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            for check in checks:
                mit_edges = await self._graph.graph.get_edges(
                    target_id=check.vulnerability_id, edge_type=EdgeType.MITIGATES
                )
                for edge in mit_edges:
                    ctrl = await self._graph.get_node(edge.source_id)
                    if isinstance(ctrl, ControlNode) and ctrl.enforcement_state in {
                        EnforcementState.ENFORCED,
                        EnforcementState.QUEUED_FOR_RETIREMENT,
                    }:
                        if ctrl.enforcement_state == EnforcementState.ENFORCED:
                            ctrl, _ = await self._graph.commit_node(
                                ctrl.model_copy(
                                    update={
                                        "enforcement_state": EnforcementState.QUEUED_FOR_RETIREMENT
                                    }
                                ),
                                mutator=MutatorPrincipal.GITHUB_WATCHER,
                            )
                        rollback_spec = (
                            await self._artifacts.get_bytes(ctrl.rollback_spec_ref)
                        ).decode("utf-8")
                        await self._enforcer.rollback(ctrl.node_id, rollback_spec)
                        await self._graph.commit_node(
                            ctrl.model_copy(update={"enforcement_state": EnforcementState.RETIRED}),
                            mutator=MutatorPrincipal.NAKED_REPRO_GATE,
                        )
                        await self._graph.commit_edge(
                            edge_type=EdgeType.MITIGATES,
                            source_id=ctrl.node_id,
                            target_id=check.vulnerability_id,
                            mutator=MutatorPrincipal.NAKED_REPRO_GATE,
                            properties={
                                "state": "retired",
                                "retired_at": now_iso,
                                "verified_image_digest": candidate_image_digest,
                            },
                        )
                        retired_control_ids.append(ctrl.node_id)

        return RegressionGateReport(
            service_id=service_id,
            candidate_image_digest=candidate_image_digest,
            passed=passed,
            checks=checks,
            retired_control_ids=retired_control_ids,
        )
