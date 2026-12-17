"""Reactive EventBus port interface, subscriptions, and dead-letter records."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from wattle_ward_core.domain.enums import NodeType
from wattle_ward_core.domain.events import StateChangeEvent

EventHandler = Callable[[StateChangeEvent], Awaitable[None]]


@dataclass(frozen=True)
class WorkflowSubscription:
    """Declarative subscription matching `(NodeType, field, old_state -> new_state)` transitions."""

    subscription_id: str
    node_type: NodeType
    handler: EventHandler
    field_name: str | None = None
    old_value: Any = None
    new_value: Any = None
    operation: str | None = None

    def matches(self, event: StateChangeEvent) -> bool:
        if event.node_type != self.node_type:
            return False
        if self.operation is not None and event.operation != self.operation:
            return False
        if self.field_name is None:
            return True
        if self.field_name not in event.changed_fields and event.operation != "create":
            return False
        if self.old_value is not None and event.old_state.get(self.field_name) != self.old_value:
            return False
        return not (
            self.new_value is not None and event.new_state.get(self.field_name) != self.new_value
        )


@dataclass(frozen=True)
class DeadLetterRecord:
    """Captured failure record for reactive bus subscription exceptions."""

    event: StateChangeEvent
    subscription_id: str
    error_type: str
    error_message: str
    failed_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@runtime_checkable
class EventBus(Protocol):
    """Reactive orchestration event bus port (In-Memory, EventBridge/MSK, Cloud Pub/Sub)."""

    def subscribe(self, subscription: WorkflowSubscription) -> None: ...

    async def publish(self, event: StateChangeEvent) -> int:
        """Dispatch event to matching subscriptions; return count of invoked handlers."""
        ...

    def dead_letters(self) -> list[DeadLetterRecord]: ...
