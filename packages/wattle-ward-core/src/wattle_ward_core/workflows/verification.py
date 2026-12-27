"""TwoStageVerificationWorkflow — Stage 1 synthesis & Stage 2 virgin cold-boot validation."""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass

from wattle_ward_core.domain.enums import (
    EdgeType,
    FactType,
    MutatorPrincipal,
    NodeType,
    ReproStatus,
    ValidationStatus,
)
from wattle_ward_core.domain.facts import FactEnvelope, VulnerabilityFactPayload
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import ReportResultPayload, ReportValidationPayload
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.execution import SandboxRunner, SynthesisAgent
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.services.environment_resolver import EnvironmentTargetResolver
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.oracle_evaluator import DeterministicOracleEvaluator


@dataclass(frozen=True)
class VerificationOutcome:
    """Result of executing Stage 1 Synthesis + Stage 2 Independent Cold-Boot Validation."""

    vulnerability: VulnerabilityNode
    oracle: OracleNode
    stage1_result: ReportResultPayload
    stage2_validation: ReportValidationPayload
    repro_script_ref: str
    trace_artifact_ref: str
    stage1_sandbox_id: str
    stage2_sandbox_id: str


class TwoStageVerificationWorkflow:
    """Enforces isolated Stage 1 synthesis followed by zero-shared-state Stage 2 oracle validation."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        sandbox_runner: SandboxRunner,
        synthesis_agent: SynthesisAgent,
        oracle_evaluator: DeterministicOracleEvaluator | None = None,
        environment_resolver: EnvironmentTargetResolver | None = None,
        fact_queue: FactQueue | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._runner = sandbox_runner
        self._agent = synthesis_agent
        self._evaluator = oracle_evaluator or DeterministicOracleEvaluator()
        self._env_resolver = environment_resolver or EnvironmentTargetResolver(graph_service)
        self._fact_queue = fact_queue
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def execute(self, vuln_id: str) -> VerificationOutcome:
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "verification.two_stage", attributes={"vuln_id": vuln_id}
        ) as span:
            outcome = await self._execute_inner(vuln_id)
            duration_ms = (time.perf_counter() - t0) * 1000.0
            status = outcome.vulnerability.repro_status.value
            span.set_attribute("repro_status", status)
            self._telemetry.metrics.increment(
                MetricNames.VERIFICATION_RUNS_TOTAL,
                tags={"repro_status": status},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.VERIFICATION_DURATION_MS,
                duration_ms,
                tags={"repro_status": status},
            )
            return outcome

    async def verify_reported_result(
        self,
        vuln_id: str,
        stage1_result: ReportResultPayload,
        *,
        stage1_sandbox_id: str = "external-agent",
    ) -> VerificationOutcome:
        """Run deterministic Stage 2 virgin cold-boot verification on an async agent's report."""
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "verification.stage2_from_report", attributes={"vuln_id": vuln_id}
        ) as span:
            outcome = await self._execute_inner(
                vuln_id,
                precomputed_stage1=stage1_result,
                stage1_sandbox_id=stage1_sandbox_id,
            )
            duration_ms = (time.perf_counter() - t0) * 1000.0
            status = outcome.vulnerability.repro_status.value
            span.set_attribute("repro_status", status)
            self._telemetry.metrics.increment(
                MetricNames.VERIFICATION_RUNS_TOTAL,
                tags={"repro_status": status},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.VERIFICATION_DURATION_MS,
                duration_ms,
                tags={"repro_status": status},
            )
            return outcome

    async def _execute_inner(
        self,
        vuln_id: str,
        *,
        precomputed_stage1: ReportResultPayload | None = None,
        stage1_sandbox_id: str | None = None,
    ) -> VerificationOutcome:
        raw = await self._graph.require_node(vuln_id)
        if not isinstance(raw, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{vuln_id}'")
        vuln = raw

        snapshot_id, _resolved_env = await self._env_resolver.resolve_snapshot_or_target(vuln)

        if precomputed_stage1 is not None:
            stage1_result = precomputed_stage1
            resolved_stage1_sandbox_id = stage1_sandbox_id or "external-agent"
        else:
            # Stage 1: Ephemeral air-gapped synthesis sandbox
            stage1_handle = await self._runner.provision(
                snapshot_id, controls=[], network_isolated=True
            )
            resolved_stage1_sandbox_id = stage1_handle.sandbox_id
            try:
                stage1_result = await self._agent.synthesize_reproduction(
                    vuln, stage1_handle, self._runner
                )
            finally:
                await self._runner.destroy(stage1_handle)

        # Persist Stage 1 artifacts immutably to CAS before Stage 2 boots
        repro_script_ref = await self._artifacts.put_bytes(
            stage1_result.repro_script.encode("utf-8")
        )
        oracle_spec_hash = stage1_result.oracle_spec.spec_hash()
        await self._artifacts.put_json(stage1_result.oracle_spec.model_dump(mode="json"))

        try:
            decoded_trace = base64.b64decode(stage1_result.execution_trace.encode("ascii"))
        except Exception:
            decoded_trace = stage1_result.execution_trace.encode("utf-8")
        stage1_trace_ref = await self._artifacts.put_bytes(decoded_trace)

        # Stage 2: Independent virgin cold-boot validation (zero shared state, no agent present)
        stage2_handle = await self._runner.provision(
            snapshot_id, controls=[], network_isolated=True
        )
        try:
            verified_script = (await self._artifacts.get_bytes(repro_script_ref)).decode("utf-8")
            stage2_exec = await self._runner.exec_script(stage2_handle, verified_script)
            stage2_validation = self._evaluator.evaluate(stage1_result.oracle_spec, stage2_exec)
        finally:
            await self._runner.destroy(stage2_handle)

        stage2_trace_ref = await self._artifacts.put_json(
            {
                "stage1_trace_ref": stage1_trace_ref,
                "stage2_sandbox_id": stage2_handle.sandbox_id,
                "validation": stage2_validation.model_dump(mode="json"),
            }
        )

        confirmed = stage2_validation.oracle_matched
        new_status = ReproStatus.CONFIRMED if confirmed else ReproStatus.NON_REPRODUCIBLE

        oracle_node_id = f"oracle:{vuln.node_id}"
        oracle_node = OracleNode(
            node_id=oracle_node_id,
            vulnerability_id=vuln.node_id,
            service_id=vuln.affected_service,
            assertion_type=stage1_result.oracle_spec.assertion_type,
            expected_value=stage1_result.oracle_spec.expected_value,
            repro_script_ref=repro_script_ref,
            oracle_spec_hash=oracle_spec_hash,
            last_validation_status=ValidationStatus.PASS if confirmed else ValidationStatus.FAIL,
            last_trace_ref=stage2_trace_ref,
            regression_test_registered=confirmed,
        )
        saved_oracle, _ = await self._graph.commit_node(
            oracle_node, mutator=MutatorPrincipal.ORACLE_RUNNER
        )
        await self._graph.commit_edge(
            edge_type=EdgeType.VERIFIED_BY,
            source_id=vuln.node_id,
            target_id=saved_oracle.node_id,
            mutator=MutatorPrincipal.ORACLE_RUNNER,
        )

        # Refresh vuln before committing to pick up latest version
        latest_raw = await self._graph.require_node(vuln.node_id)
        assert isinstance(latest_raw, VulnerabilityNode)
        updated_vuln = latest_raw.model_copy(
            update={
                "repro_status": new_status,
                "repro_script_ref": repro_script_ref,
                "oracle_spec_hash": oracle_spec_hash,
                "trace_artifact_ref": stage2_trace_ref,
            }
        )
        saved_vuln, _ = await self._graph.commit_node(
            updated_vuln, mutator=MutatorPrincipal.ORACLE_RUNNER
        )

        if self._fact_queue is not None:
            transition_fact = FactEnvelope(
                fact_type=FactType.VULNERABILITY_OBSERVED,
                source_watcher="verification_workflow",
                external_delivery_id=f"transition:verification:{saved_vuln.node_id}:{saved_vuln.version}",
                ordering_key=f"vuln:{saved_vuln.node_id}",
                subject_node_id=saved_vuln.node_id,
                subject_node_type=NodeType.VULNERABILITY,
                payload=VulnerabilityFactPayload(
                    source_type=saved_vuln.source_type,
                    external_id=saved_vuln.external_id,
                    cve_id=saved_vuln.cve_id,
                    cwe_id=saved_vuln.cwe_id,
                    cwe_severity=saved_vuln.cwe_severity,
                    affected_service=saved_vuln.affected_service,
                    commit_sha=saved_vuln.commit_sha,
                    target_snapshot_id=saved_vuln.target_snapshot_id,
                    exposure_tier=saved_vuln.exposure_tier,
                    trust_ring=saved_vuln.trust_ring,
                    data_sensitivity=list(saved_vuln.data_sensitivity),
                    affected_package=saved_vuln.affected_package,
                    affected_version=saved_vuln.affected_version,
                    affected_repos=list(saved_vuln.affected_repos),
                    dependency_in_use=saved_vuln.dependency_in_use,
                    enrichment_status=saved_vuln.enrichment_status,
                    reachability_verdict=saved_vuln.reachability_verdict,
                    repro_status=saved_vuln.repro_status,
                ),
            ).with_computed_hash()
            await self._fact_queue.enqueue(transition_fact)

        return VerificationOutcome(
            vulnerability=saved_vuln,
            oracle=saved_oracle,
            stage1_result=stage1_result,
            stage2_validation=stage2_validation,
            repro_script_ref=repro_script_ref,
            trace_artifact_ref=stage2_trace_ref,
            stage1_sandbox_id=resolved_stage1_sandbox_id,
            stage2_sandbox_id=stage2_handle.sandbox_id,
        )
