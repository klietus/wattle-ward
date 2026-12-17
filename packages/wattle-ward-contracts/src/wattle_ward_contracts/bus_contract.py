"""Reusable contract test suite for EventBus adapters."""

from __future__ import annotations

from wattle_ward_core.domain.enums import MutatorPrincipal, NodeType
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.ports.bus import EventBus, WorkflowSubscription


class EventBusContractSuite:
    """Subclass and provide an `event_bus` fixture implementing EventBus."""

    async def test_subscription_idempotency_and_dlq(self, event_bus: EventBus) -> None:
        seen: list[str] = []

        async def _ok(evt: StateChangeEvent) -> None:
            seen.append(evt.event_id)

        async def _boom(evt: StateChangeEvent) -> None:
            raise RuntimeError("boom")

        event_bus.subscribe(
            WorkflowSubscription(
                subscription_id="sub_ok",
                node_type=NodeType.VULNERABILITY,
                field_name="repro_status",
                new_value="confirmed",
                handler=_ok,
            )
        )
        event_bus.subscribe(
            WorkflowSubscription(
                subscription_id="sub_fail",
                node_type=NodeType.VULNERABILITY,
                field_name="repro_status",
                new_value="confirmed",
                handler=_boom,
            )
        )

        evt = StateChangeEvent(
            node_id="vuln:1",
            node_type=NodeType.VULNERABILITY,
            mutator=MutatorPrincipal.ORACLE_RUNNER,
            operation="update",
            changed_fields=["repro_status"],
            old_state={"repro_status": "unverified"},
            new_state={"repro_status": "confirmed"},
            state_version_hash="sha256:fixed",
        )
        await event_bus.publish(evt)
        # Publishing identical (node_id, state_version_hash) a second time is deduplicated
        await event_bus.publish(evt)

        assert len(seen) == 1
        assert len(event_bus.dead_letters()) == 1
        assert event_bus.dead_letters()[0].subscription_id == "sub_fail"
