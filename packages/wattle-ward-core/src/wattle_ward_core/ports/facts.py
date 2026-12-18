"""FactQueue port interface — partitioned causal FIFO queue for watcher-emitted FactEnvelopes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.facts import FactEnvelope


@dataclass(frozen=True)
class EnqueueReceipt:
    """Confirmation returned when a FactEnvelope is enqueued onto its FIFO partition."""

    fact_id: str
    sequence_number: int | None
    ordering_key: str
    deduplicated: bool


@dataclass(frozen=True)
class LeasedFact:
    """In-flight FIFO fact leased exclusively for its `ordering_key` until `leased_until`."""

    lease_id: str
    sequence_number: int
    ordering_key: str
    attempt: int
    leased_until: datetime
    fact: FactEnvelope


@dataclass(frozen=True)
class FactDeadLetter:
    """Poison-pill or invalid fact routed to the Fact Dead-Letter Queue."""

    fact: FactEnvelope
    reason: str
    attempts: int
    failed_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@runtime_checkable
class FactQueue(Protocol):
    """Causal per-ordering_key FIFO queue port (SQLite FIFO, AWS SQS FIFO, GCP Pub/Sub Ordered)."""

    async def initialize(self) -> None: ...

    async def enqueue(self, fact: FactEnvelope) -> EnqueueReceipt: ...

    async def lease_next(
        self,
        *,
        consumer_id: str,
        max_items: int = 16,
        visibility_timeout_s: float = 30.0,
    ) -> list[LeasedFact]: ...

    async def ack(self, lease_id: str) -> None: ...

    async def nack(
        self,
        lease_id: str,
        *,
        reason: str,
        dead_letter: bool = False,
        retry_delay_s: float = 0.0,
    ) -> None: ...

    async def list_dead_letters(self, limit: int = 100) -> list[FactDeadLetter]: ...

    async def depth(self) -> dict[str, int]: ...

    async def close(self) -> None: ...
