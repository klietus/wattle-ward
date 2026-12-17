"""MitigationSynthesisWorkflow — rule synthesis, lower-env check, replay FP gate, shadow & bundle."""

from __future__ import annotations

from dataclasses import dataclass

from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    LowerEnvValidationStatus,
    MutatorPrincipal,
    ReproStatus,
)
from wattle_ward_core.domain.errors import (
    NodeNotFoundError,
    ReplayThresholdExceededError,
    WattleWardError,
)
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import (
    EvidenceBundle,
    OracleSpec,
    ReplayResult,
    ShadowTelemetryDigest,
)
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.execution import DefenseAgent, SandboxRunner, TrafficReplayEngine
from wattle_ward_core.ports.security import EdgeEnforcer
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.services.environment_resolver import EnvironmentTargetResolver
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.oracle_evaluator import DeterministicOracleEvaluator

MAX_FALSE_POSITIVE_RATE: float = 1e-6  # 0.0001%


@dataclass(frozen=True)
class MitigationOutcome:
    """Result of synthesizing, validating, replaying, and deploying a mitigation to shadow mode."""

    control: ControlNode
    replay_result: ReplayResult
    evidence_bundle: EvidenceBundle | None = None


class MitigationSynthesisWorkflow:
    """Synthesizes candidate WAF/eBPF controls, enforces replay FP <= 0.0001%, and deploys shadow."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        sandbox_runner: SandboxRunner,
        defense_agent: DefenseAgent,
        replay_engine: TrafficReplayEngine,
        enforcer: EdgeEnforcer,
        oracle_evaluator: DeterministicOracleEvaluator | None = None,
        environment_resolver: EnvironmentTargetResolver | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._runner = sandbox_runner
        self._defense = defense_agent
        self._replay = replay_engine
        self._enforcer = enforcer
        self._evaluator = oracle_evaluator or DeterministicOracleEvaluator()
        self._env_resolver = environment_resolver or EnvironmentTargetResolver(graph_service)
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def synthesize_and_shadow(
        self,
        vuln_id: str,
        *,
        corpus_id: str = "prod-historical-corpus",
        shadow_telemetry: ShadowTelemetryDigest | None = None,
    ) -> MitigationOutcome:
        raw_v = await self._graph.require_node(vuln_id)
        if not isinstance(raw_v, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{vuln_id}'")
        vuln = raw_v

        if vuln.repro_status != ReproStatus.CONFIRMED:
            raise WattleWardError(
                f"Cannot synthesize mitigation for '{vuln_id}' with repro_status='{vuln.repro_status.value}'"
            )

        verified_edges = await self._graph.graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.VERIFIED_BY
        )
        if not verified_edges:
            raise NodeNotFoundError(f"No verified OracleNode linked to '{vuln_id}'")
        raw_o = await self._graph.require_node(verified_edges[0].target_id)
        if not isinstance(raw_o, OracleNode):
            raise NodeNotFoundError(f"Oracle node '{verified_edges[0].target_id}' invalid")
        oracle = raw_o

        repro_script = (await self._artifacts.get_bytes(oracle.repro_script_ref)).decode("utf-8")
        trace_data = ""
        if oracle.last_trace_ref and await self._artifacts.exists(oracle.last_trace_ref):
            trace_data = (await self._artifacts.get_bytes(oracle.last_trace_ref)).decode("utf-8")

        proposal = await self._defense.synthesize_mitigation(vuln, oracle, repro_script, trace_data)
        mitigation_ref = await self._artifacts.put_bytes(
            proposal.mitigation_artifact.encode("utf-8")
        )
        rollback_ref = await self._artifacts.put_bytes(proposal.rollback_spec.encode("utf-8"))

        # Lower-environment validation: repro must FAIL (blocked) + regression suite must PASS
        snapshot_id, _resolved_env = await self._env_resolver.resolve_snapshot_or_target(vuln)
        handle = await self._runner.provision(
            snapshot_id,
            controls=[proposal.mitigation_artifact],
            network_isolated=True,
        )
        try:
            spec = OracleSpec(
                assertion_type=oracle.assertion_type,
                expected_value=oracle.expected_value,
            )
            repro_exec = await self._runner.exec_script(handle, repro_script)
            repro_val = self._evaluator.evaluate(spec, repro_exec)
            reg_exec = await self._runner.run_regression_suite(handle)
        finally:
            await self._runner.destroy(handle)

        lower_env_passed = (not repro_val.oracle_matched) and (reg_exec.exit_code == 0)
        if not lower_env_passed:
            raise WattleWardError(
                f"Lower-environment validation failed for '{vuln_id}': "
                f"exploit_still_matched={repro_val.oracle_matched}, regression_rc={reg_exec.exit_code}"
            )

        # Historical production traffic replay gate (<= 0.0001% FP rate)
        replay_result = await self._replay.evaluate(
            mitigation_artifact=proposal.mitigation_artifact,
            corpus_id=corpus_id,
        )
        if replay_result.false_positive_rate > MAX_FALSE_POSITIVE_RATE:
            raise ReplayThresholdExceededError(
                f"False positive rate {replay_result.false_positive_rate:.8f} exceeds "
                f"max threshold {MAX_FALSE_POSITIVE_RATE:.8f}"
            )

        control_id = f"ctrl:{vuln.node_id}:{mitigation_ref.split(':', 1)[1][:8]}"
        draft_ctrl = ControlNode(
            node_id=control_id,
            control_type=proposal.control_type,
            enforcement_state=EnforcementState.DRAFT,
            mitigation_artifact_ref=mitigation_ref,
            mitigation_artifact_hash=mitigation_ref,
            rollback_spec_ref=rollback_ref,
            rollback_spec_hash=rollback_ref,
            lower_env_validation=LowerEnvValidationStatus.PASSED,
            false_positive_score=replay_result.false_positive_rate,
            target_service_id=vuln.affected_service,
            target_cwe_id=proposal.target_cwe_id or vuln.cwe_id,
        )
        saved_draft, _ = await self._graph.commit_node(
            draft_ctrl, mutator=MutatorPrincipal.MITIGATION_ENGINE
        )

        # Deploy to shadow mode on EdgeEnforcer
        await self._enforcer.deploy_shadow(saved_draft.node_id, proposal.mitigation_artifact)

        shadow_ctrl = saved_draft.model_copy(update={"enforcement_state": EnforcementState.SHADOW})
        saved_shadow, _ = await self._graph.commit_node(
            shadow_ctrl, mutator=MutatorPrincipal.MITIGATION_ENGINE
        )

        await self._graph.commit_edge(
            edge_type=EdgeType.MITIGATES,
            source_id=saved_shadow.node_id,
            target_id=vuln.node_id,
            mutator=MutatorPrincipal.MITIGATION_ENGINE,
            properties={
                "state": "active",
                "rollback_spec_hash": rollback_ref,
            },
        )
        # Bind to affected endpoint or service if present in graph
        for aff_edge in await self._graph.graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.AFFECTS
        ):
            await self._graph.commit_edge(
                edge_type=EdgeType.BOUND_TO,
                source_id=saved_shadow.node_id,
                target_id=aff_edge.target_id,
                mutator=MutatorPrincipal.MITIGATION_ENGINE,
            )

        bundle: EvidenceBundle | None = None
        if shadow_telemetry is not None:
            saved_shadow, bundle = await self.compile_evidence_bundle(
                vuln_id=vuln.node_id,
                control_id=saved_shadow.node_id,
                telemetry=shadow_telemetry,
            )

        self._telemetry.metrics.increment(
            MetricNames.MITIGATION_SHADOW_TOTAL,
            tags={"control_type": saved_shadow.control_type},
        )
        return MitigationOutcome(
            control=saved_shadow,
            replay_result=replay_result,
            evidence_bundle=bundle,
        )

    async def compile_evidence_bundle(
        self,
        *,
        vuln_id: str,
        control_id: str,
        telemetry: ShadowTelemetryDigest,
    ) -> tuple[ControlNode, EvidenceBundle]:
        """Compile Stage 1, Stage 2, and Shadow telemetry into a content-addressed EvidenceBundle."""
        raw_v = await self._graph.require_node(vuln_id)
        raw_c = await self._graph.require_node(control_id)
        if not isinstance(raw_v, VulnerabilityNode) or not isinstance(raw_c, ControlNode):
            raise TypeError(
                "Expected VulnerabilityNode and ControlNode for EvidenceBundle compilation"
            )

        if telemetry.false_positive_probability > MAX_FALSE_POSITIVE_RATE:
            raise ReplayThresholdExceededError(
                f"Shadow false positive probability {telemetry.false_positive_probability:.8f} "
                f"exceeds threshold {MAX_FALSE_POSITIVE_RATE:.8f}"
            )

        bundle = EvidenceBundle(
            vulnerability_id=raw_v.external_id or raw_v.node_id,
            target_service=raw_v.affected_service,
            commit_sha=raw_v.commit_sha,
            reproduction_oracle_hash=raw_v.oracle_spec_hash or "",
            mitigation_artifact_hash=raw_c.mitigation_artifact_hash,
            rollback_spec_hash=raw_c.rollback_spec_hash,
            shadow_telemetry_digest=telemetry,
            stage2_trace_ref=raw_v.trace_artifact_ref or "",
        ).with_computed_bundle_id()

        bundle_ref = await self._artifacts.put_json(bundle.model_dump(mode="json"))

        updated_ctrl = raw_c.model_copy(
            update={
                "shadow_telemetry_digest": telemetry.model_dump(mode="json"),
                "evidence_bundle_hash": bundle_ref,
            }
        )
        saved_ctrl, _ = await self._graph.commit_node(
            updated_ctrl, mutator=MutatorPrincipal.POLICY_WATCHER
        )
        return saved_ctrl, bundle.model_copy(update={"bundle_id": bundle_ref})
