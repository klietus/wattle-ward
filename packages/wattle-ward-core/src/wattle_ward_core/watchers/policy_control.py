"""PolicyControlWatcher — syncs live WAF/eBPF ControlNode health & shadow telemetry."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enums import MutatorPrincipal
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.watchers.base import BaseWatcher


class PolicyControlWatcher(BaseWatcher):
    """Deterministic watcher synchronizing WAF/Envoy/eBPF control telemetry into ControlNodes."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        super().__init__(
            graph_service=graph_service,
            source_name="policy_controls",
            mutator=MutatorPrincipal.POLICY_WATCHER,
        )

    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        control_id = str(payload["control_id"])
        existing = await self._graph.require_node(control_id)
        if not isinstance(existing, ControlNode):
            raise TypeError(f"Expected ControlNode for '{control_id}'")

        updates: dict[str, Any] = {}
        if "shadow_telemetry_digest" in payload:
            updates["shadow_telemetry_digest"] = dict(payload["shadow_telemetry_digest"])
        if "health_check_status" in payload:
            updates["health_check_status"] = str(payload["health_check_status"])
        if "active_error_budget_consumption" in payload:
            updates["active_error_budget_consumption"] = float(
                payload["active_error_budget_consumption"]
            )

        updated = existing.model_copy(update=updates)
        saved, _ = await self._graph.commit_node(updated, mutator=self._mutator)
        return {"status": "processed", "node_id": saved.node_id}
