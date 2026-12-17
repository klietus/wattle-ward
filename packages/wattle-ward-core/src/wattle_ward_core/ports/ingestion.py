"""Ingestion gate state & CalibratedDecisionModel (Jev) port interfaces."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from wattle_ward_core.domain.ingestion import (
    DebounceBucket,
    DecisionModelOutput,
    DecisionModelRequest,
    GateMetricsSnapshot,
)


@runtime_checkable
class GateStateStore(Protocol):
    """Durable state store for feed semantic dedup TTLs, debounce buffers, and gate metrics."""

    async def initialize(self) -> None: ...

    async def check_and_record_semantic_dedup(
        self,
        *,
        feed_id: str,
        entity_key: str,
        payload_hash: str,
        now: datetime,
        ttl_seconds: int,
    ) -> bool:
        """Return True if novel (recorded), False if duplicate within TTL."""
        ...

    async def upsert_debounce_bucket(
        self,
        *,
        feed_id: str,
        entity_key: str,
        delivery_id: str,
        payload: dict[str, Any],
        now: datetime,
        window_ms: int,
        max_wait_ms: int,
    ) -> DebounceBucket: ...

    async def pop_due_debounce_buckets(
        self,
        *,
        now: datetime,
        feed_id: str | None = None,
    ) -> list[DebounceBucket]: ...

    async def increment_metric(self, feed_id: str, counter_name: str, delta: int = 1) -> None: ...

    async def get_metrics(self, feed_id: str) -> GateMetricsSnapshot: ...

    async def list_all_metrics(self) -> list[GateMetricsSnapshot]: ...

    async def close(self) -> None: ...


@runtime_checkable
class CalibratedDecisionModel(Protocol):
    """Port for ultra-fast calibrated decision models (e.g. Jev) used by FeedDecisionGateEngine."""

    @property
    def model_id(self) -> str: ...

    @property
    def model_version(self) -> str: ...

    async def decide(self, request: DecisionModelRequest) -> DecisionModelOutput: ...
