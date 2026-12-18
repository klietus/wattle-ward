"""BaseWatcher — idempotent base class for FactQueue-native deterministic watchers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

import uuid6

from wattle_ward_core.domain.enums import MutatorPrincipal
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.facts import EnqueueReceipt, FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class BaseWatcher(ABC):
    """Scoped deterministic watcher emitting typed FactEnvelopes onto the causal FIFO FactQueue.

    Watchers NEVER mutate SymbolicGraphService or GraphStore directly; all graph state transitions
    flow strictly through FactQueue -> FactReconciler -> SymbolicGraphService.
    """

    def __init__(
        self,
        *,
        fact_queue: FactQueue,
        source_name: str,
        mutator: MutatorPrincipal,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._fact_queue = fact_queue
        self._source_name = source_name
        self._mutator = mutator
        self._reconciler = reconciler
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    @property
    def source_name(self) -> str:
        return self._source_name

    @property
    def mutator(self) -> MutatorPrincipal:
        return self._mutator

    @property
    def fact_queue(self) -> FactQueue:
        return self._fact_queue

    async def process_event(
        self,
        *,
        external_delivery_id: str,
        payload: dict[str, Any],
        already_deduped: bool = False,
    ) -> dict[str, Any]:
        """Translate external payload into typed FactEnvelope(s), enqueue onto FactQueue, and optionally drain."""
        facts, meta = self.build_facts(payload, external_delivery_id=external_delivery_id)
        if not facts:
            return {"status": "ignored", "delivery_id": external_delivery_id, **meta}

        receipts: list[EnqueueReceipt] = []
        for fact in facts:
            stamped = fact if fact.fact_hash else fact.with_computed_hash()
            receipt = await self._fact_queue.enqueue(stamped)
            receipts.append(receipt)
            self._telemetry.metrics.increment(
                MetricNames.FACTS_ENQUEUED_TOTAL,
                tags={
                    "fact_type": stamped.fact_type.value,
                    "source_watcher": self._source_name,
                    "deduplicated": str(receipt.deduplicated).lower(),
                },
            )

        if not already_deduped and all(r.deduplicated for r in receipts):
            return {
                "status": "duplicate_ignored",
                "delivery_id": external_delivery_id,
                "fact_ids": [r.fact_id for r in receipts],
                **meta,
            }

        primary_node_id = facts[0].subject_node_id
        enqueued_fact_ids = {r.fact_id for r in receipts}
        result: dict[str, Any] = {
            "status": "enqueued",
            "node_id": primary_node_id,
            "fact_ids": [r.fact_id for r in receipts],
            "sequence_numbers": [r.sequence_number for r in receipts],
            "reconciled": False,
            **meta,
        }

        if self._reconciler is not None and any(not r.deduplicated for r in receipts):
            outcomes = await self._reconciler.drain_queue(
                consumer_id=f"watcher:{self._source_name}"
            )
            matched = [o for o in outcomes if o.fact_id in enqueued_fact_ids]
            result["status"] = "processed"
            result["reconciled"] = True
            result["reconciled_count"] = len(outcomes)
            if matched:
                primary_outcome = matched[-1]
                result["reasoning_trace_id"] = primary_outcome.reasoning_trace_id
                result["rules_fired"] = [m.rule_id for m in primary_outcome.rules_fired]
                for key, val in primary_outcome.details.items():
                    result[key] = val
                if "inheritance_trace_id" in primary_outcome.details:
                    result["reasoning_trace_id"] = primary_outcome.details["inheritance_trace_id"]

        return result

    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Enqueue a payload using an explicit or freshly generated UUIDv7 delivery ID."""
        delivery_id = str(payload.get("delivery_id") or f"{self._source_name}:{uuid6.uuid7()}")
        return await self.process_event(external_delivery_id=delivery_id, payload=payload)

    @abstractmethod
    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]: ...
