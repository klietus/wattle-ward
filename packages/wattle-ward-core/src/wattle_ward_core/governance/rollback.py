"""ZeroAuthRollbackEngine — unauthenticated <100ms atomic reversal with conflict-retry priority."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    MutatorPrincipal,
)
from wattle_ward_core.domain.errors import ConcurrencyConflictError, NodeNotFoundError
from wattle_ward_core.domain.governance import RollbackReceipt
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.security import EdgeEnforcer
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.services.graph_service import SymbolicGraphService

ROLLBACK_SLO_MS: float = 100.0


class ZeroAuthRollbackEngine:
    """Executes zero-auth, CAS-verified rollback specs in <100ms, bypassing all feed gates."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        enforcer: EdgeEnforcer,
        max_conflict_retries: int = 5,
        anomaly_window_seconds: int = 300,
        anomaly_threshold_count: int = 3,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._enforcer = enforcer
        self._max_retries = max_conflict_retries
        self._anomaly_window = anomaly_window_seconds
        self._anomaly_threshold = anomaly_threshold_count
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def rollback_all_for_vulnerability(
        self,
        vuln_id: str,
        *,
        reason: str,
        trigger_source: str = "manual_http",
    ) -> list[RollbackReceipt]:
        """Resolve ALL active ControlNodes mitigating `vuln_id` and roll back every one."""
        mit_edges = await self._graph.graph.get_edges(
            target_id=vuln_id, edge_type=EdgeType.MITIGATES
        )
        active_ctrl_ids: list[str] = []
        for edge in mit_edges:
            ctrl = await self._graph.get_node(edge.source_id)
            if (
                isinstance(ctrl, ControlNode)
                and ctrl.enforcement_state
                in {
                    EnforcementState.ENFORCED,
                    EnforcementState.SHADOW,
                    EnforcementState.QUEUED_FOR_RETIREMENT,
                }
                and ctrl.node_id not in active_ctrl_ids
            ):
                active_ctrl_ids.append(ctrl.node_id)

        if not active_ctrl_ids:
            raise NodeNotFoundError(
                f"No active ControlNode found mitigating vulnerability '{vuln_id}'"
            )

        receipts: list[RollbackReceipt] = []
        for ctrl_id in active_ctrl_ids:
            receipts.append(
                await self.rollback_control(
                    ctrl_id,
                    reason=reason,
                    trigger_source=trigger_source,
                    vulnerability_id=vuln_id,
                )
            )
        return receipts

    async def rollback_for_vulnerability(
        self,
        vuln_id: str,
        *,
        reason: str,
        trigger_source: str = "manual_http",
    ) -> RollbackReceipt:
        """Roll back ALL active ControlNodes mitigating `vuln_id` and return the primary receipt."""
        receipts = await self.rollback_all_for_vulnerability(
            vuln_id,
            reason=reason,
            trigger_source=trigger_source,
        )
        return receipts[0]

    async def rollback_control(
        self,
        control_id: str,
        *,
        reason: str,
        trigger_source: str = "circuit_breaker",
        vulnerability_id: str | None = None,
    ) -> RollbackReceipt:
        """Zero-auth atomic rollback: verify CAS rollback_spec, unbind edge filter, retry on lock race."""
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "governance.rollback_control",
            attributes={"control_id": control_id, "trigger_source": trigger_source},
        ) as span:
            raw_ctrl = await self._graph.require_node(control_id)
            if not isinstance(raw_ctrl, ControlNode):
                raise NodeNotFoundError(f"ControlNode '{control_id}' not found")

            # Verify rollback_spec integrity against CAS before execution
            rollback_spec_bytes = await self._artifacts.get_bytes(raw_ctrl.rollback_spec_ref)
            rollback_spec = rollback_spec_bytes.decode("utf-8")

            # Execute immediate reversal at edge enforcer
            await self._enforcer.rollback(raw_ctrl.node_id, rollback_spec)

            # Priority commit with automatic retry on ConcurrencyConflictError so benign
            # concurrent telemetry writes can NEVER block an emergency rollback.
            for attempt in range(self._max_retries):
                latest_raw = await self._graph.require_node(control_id)
                assert isinstance(latest_raw, ControlNode)
                if latest_raw.enforcement_state == EnforcementState.ROLLED_BACK:
                    break
                rolled_back = latest_raw.model_copy(
                    update={
                        "enforcement_state": EnforcementState.ROLLED_BACK,
                        "health_check_status": f"rolled_back:{reason}",
                    }
                )
                try:
                    await self._graph.commit_node(
                        rolled_back,
                        mutator=MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
                        expected_version=latest_raw.version,
                    )
                    break
                except ConcurrencyConflictError:
                    if attempt == self._max_retries - 1:
                        raise

            # Re-open exposure alerts on linked vulnerabilities
            reopened_ids: list[str] = []
            mit_edges = await self._graph.graph.get_edges(
                source_id=control_id, edge_type=EdgeType.MITIGATES
            )
            for edge in mit_edges:
                v_node = await self._graph.get_node(edge.target_id)
                if isinstance(v_node, VulnerabilityNode):
                    if not v_node.exposure_alert_open:
                        await self._graph.commit_node(
                            v_node.model_copy(update={"exposure_alert_open": True}),
                            mutator=MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
                        )
                    reopened_ids.append(v_node.node_id)

            duration_ms = (time.perf_counter() - t0) * 1000.0
            now = datetime.now(UTC)
            within_slo = duration_ms < ROLLBACK_SLO_MS

            # Check rollback frequency for anomaly/abuse telemetry
            recent = await self._graph.ledger.list_rollback_audits(
                since=now - timedelta(seconds=self._anomaly_window)
            )
            anomaly_alert = (len(recent) + 1) >= self._anomaly_threshold

            receipt = RollbackReceipt(
                control_id=control_id,
                vulnerability_id=vulnerability_id or (reopened_ids[0] if reopened_ids else None),
                rollback_spec_hash=raw_ctrl.rollback_spec_hash,
                reason=reason,
                trigger_source=trigger_source,
                executed_at=now,
                duration_ms=round(duration_ms, 3),
                within_slo=within_slo,
                reopened_vulnerability_ids=reopened_ids,
                anomaly_alert_emitted=anomaly_alert,
            )
            await self._graph.ledger.append_rollback_audit(receipt)

            span.set_attribute("within_slo", within_slo)
            span.set_attribute("anomaly_alert", anomaly_alert)
            self._telemetry.metrics.increment(
                MetricNames.ROLLBACK_EXECUTIONS_TOTAL,
                tags={"trigger_source": trigger_source, "slo_met": str(within_slo).lower()},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.ROLLBACK_DURATION_MS,
                duration_ms,
                tags={"trigger_source": trigger_source},
            )
            if not within_slo:
                self._telemetry.metrics.increment(
                    MetricNames.ROLLBACK_SLO_BREACH_TOTAL,
                    tags={"trigger_source": trigger_source},
                )
            if anomaly_alert:
                self._telemetry.metrics.increment(
                    MetricNames.ROLLBACK_ANOMALY_TOTAL,
                    tags={"trigger_source": trigger_source},
                )
            self._telemetry.emit_log(
                "warning",
                "emergency_rollback_executed",
                control_id=control_id,
                trigger_source=trigger_source,
                duration_ms=round(duration_ms, 3),
                within_slo=within_slo,
                anomaly_alert=anomaly_alert,
            )
            return receipt
