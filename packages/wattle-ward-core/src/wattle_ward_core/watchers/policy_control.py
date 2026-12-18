"""PolicyControlWatcher — emits live WAF/eBPF ControlNode telemetry facts to FactQueue."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wattle_ward_core.domain.enums import FactType, MutatorPrincipal, NodeType
from wattle_ward_core.domain.facts import ControlTelemetryFactPayload, FactEnvelope
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import TelemetryProvider
from wattle_ward_core.watchers.base import BaseWatcher

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class PolicyControlWatcher(BaseWatcher):
    """Deterministic watcher emitting WAF/Envoy/eBPF control telemetry facts to FactQueue."""

    def __init__(
        self,
        fact_queue: FactQueue,
        *,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        super().__init__(
            fact_queue=fact_queue,
            source_name="policy_controls",
            mutator=MutatorPrincipal.POLICY_WATCHER,
            reconciler=reconciler,
            telemetry=telemetry,
        )

    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]:
        control_id = str(payload["control_id"])
        shadow_digest = dict(payload.get("shadow_telemetry_digest", {}))
        err_5xx = float(
            payload.get(
                "error_5xx_delta_pct",
                shadow_digest.get("error_5xx_delta_pct", 0.0),
            )
        )
        p99 = float(
            payload.get(
                "p99_latency_delta_ms",
                shadow_digest.get("p99_latency_delta_ms", 0.0),
            )
        )
        budget = (
            float(payload["active_error_budget_consumption"])
            if "active_error_budget_consumption" in payload
            and payload["active_error_budget_consumption"] is not None
            else None
        )
        fact = FactEnvelope(
            fact_type=FactType.CONTROL_TELEMETRY_OBSERVED,
            source_watcher=self._source_name,
            external_delivery_id=external_delivery_id,
            ordering_key=control_id,
            subject_node_id=control_id,
            subject_node_type=NodeType.CONTROL,
            payload=ControlTelemetryFactPayload(
                control_id=control_id,
                health_check_status=str(payload.get("health_check_status", "healthy")),
                error_5xx_delta_pct=err_5xx,
                p99_latency_delta_ms=p99,
                active_error_budget_consumption=budget,
                shadow_telemetry_digest=shadow_digest,
            ),
        ).with_computed_hash()
        return [fact], {}
