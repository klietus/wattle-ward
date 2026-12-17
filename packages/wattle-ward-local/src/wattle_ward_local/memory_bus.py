"""InMemoryAsyncEventBus — local reactive bus with LedgerStore idempotency, hop guard, and DLQ."""

from __future__ import annotations

from wattle_ward_core.domain.errors import LoopLimitExceededError
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.ports.bus import DeadLetterRecord, WorkflowSubscription
from wattle_ward_core.ports.ledger import LedgerStore


class InMemoryAsyncEventBus:
    """In-process async EventBus enforcing `(node_id, state_version_hash, subscription_id)` dedup."""

    def __init__(
        self,
        ledger: LedgerStore,
        *,
        max_hops: int = 8,
    ) -> None:
        self._ledger = ledger
        self._max_hops = max_hops
        self._subscriptions: list[WorkflowSubscription] = []
        self._dlq: list[DeadLetterRecord] = []

    def subscribe(self, subscription: WorkflowSubscription) -> None:
        self._subscriptions.append(subscription)

    async def publish(self, event: StateChangeEvent) -> int:
        if event.hop_count > self._max_hops:
            raise LoopLimitExceededError(
                f"Event '{event.event_id}' exceeded max_hops ({self._max_hops})"
            )

        invoked = 0
        for sub in list(self._subscriptions):
            if not sub.matches(event):
                continue

            is_new = await self._ledger.record_workflow_dispatch(
                event.node_id,
                event.state_version_hash,
                sub.subscription_id,
            )
            if not is_new:
                continue

            try:
                await sub.handler(event)
                invoked += 1
            except Exception as exc:
                self._dlq.append(
                    DeadLetterRecord(
                        event=event,
                        subscription_id=sub.subscription_id,
                        error_type=type(exc).__name__,
                        error_message=str(exc),
                    )
                )
        return invoked

    def dead_letters(self) -> list[DeadLetterRecord]:
        return list(self._dlq)
