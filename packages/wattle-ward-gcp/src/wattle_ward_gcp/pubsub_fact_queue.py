"""PubSubOrderedFactQueue — GCP Cloud Pub/Sub Ordered Delivery FactQueue (`google-cloud-pubsub`)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.facts import FactEnvelope, parse_fact
from wattle_ward_core.ports.facts import EnqueueReceipt, FactDeadLetter, LeasedFact

from wattle_ward_gcp._sdk import require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig


def _dedup_key(fact: FactEnvelope) -> str:
    if fact.external_delivery_id:
        return f"delivery:{fact.source_watcher}:{fact.external_delivery_id}"
    return f"hash:{fact.ordering_key}:{fact.fact_hash or fact.compute_fact_hash()}"


class PubSubOrderedFactQueue:
    """Partitioned causal FIFO FactQueue backed by Google Cloud Pub/Sub `ordering_key`."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        publisher: Any | None = None,
        subscriber: Any | None = None,
    ) -> None:
        self._config = config
        self._publisher = publisher
        self._subscriber = subscriber
        self._seen_dedup: dict[str, tuple[str, int]] = {}
        self._seq_counter: int = 0
        self._in_flight: dict[str, tuple[FactEnvelope, int]] = {}
        self._dead_letters: list[FactDeadLetter] = []
        self._acked_count: int = 0

    def _pub(self) -> Any:
        if self._publisher is None:
            pubsub_v1 = require_gcp_module(
                "google.cloud.pubsub_v1", adapter_name="PubSubOrderedFactQueue"
            )
            options = pubsub_v1.types.PublisherOptions(enable_message_ordering=True)
            self._publisher = pubsub_v1.PublisherClient(publisher_options=options)
        return self._publisher

    def _sub(self) -> Any:
        if self._subscriber is None:
            pubsub_v1 = require_gcp_module(
                "google.cloud.pubsub_v1", adapter_name="PubSubOrderedFactQueue"
            )
            self._subscriber = pubsub_v1.SubscriberClient()
        return self._subscriber

    def _topic_path(self) -> str:
        return f"projects/{self._config.project_id}/topics/{self._config.pubsub_fact_topic}"

    def _subscription_path(self) -> str:
        return (
            f"projects/{self._config.project_id}/subscriptions/"
            f"{self._config.pubsub_fact_subscription}"
        )

    async def initialize(self) -> None:
        await asyncio.to_thread(self._pub)
        await asyncio.to_thread(self._sub)

    def _enqueue_sync(self, fact: FactEnvelope) -> EnqueueReceipt:
        stamped = fact if fact.fact_hash else fact.with_computed_hash()
        key = _dedup_key(stamped)
        existing = self._seen_dedup.get(key)
        if existing is not None:
            return EnqueueReceipt(
                fact_id=existing[0],
                sequence_number=existing[1],
                ordering_key=stamped.ordering_key,
                deduplicated=True,
            )

        self._seq_counter += 1
        seq = self._seq_counter
        future = self._pub().publish(
            self._topic_path(),
            stamped.model_dump_json().encode("utf-8"),
            ordering_key=stamped.ordering_key,
            fact_id=stamped.fact_id,
            dedup_key=key,
            sequence_number=str(seq),
        )
        if hasattr(future, "result"):
            future.result(timeout=10)
        self._seen_dedup[key] = (stamped.fact_id, seq)
        return EnqueueReceipt(
            fact_id=stamped.fact_id,
            sequence_number=seq,
            ordering_key=stamped.ordering_key,
            deduplicated=False,
        )

    async def enqueue(self, fact: FactEnvelope) -> EnqueueReceipt:
        return await asyncio.to_thread(self._enqueue_sync, fact)

    def _lease_next_sync(
        self,
        *,
        consumer_id: str,
        max_items: int,
        visibility_timeout_s: float,
    ) -> list[LeasedFact]:
        if max_items <= 0:
            return []
        del consumer_id
        resp = self._sub().pull(
            request={
                "subscription": self._subscription_path(),
                "max_messages": max_items,
            }
        )
        received = getattr(resp, "received_messages", None)
        if received is None and isinstance(resp, dict):
            received = resp.get("received_messages", [])
        leased_until = datetime.now(UTC) + timedelta(seconds=visibility_timeout_s)
        results: list[LeasedFact] = []
        for item in received or []:
            ack_id = str(getattr(item, "ack_id", None) or item["ack_id"])
            msg = getattr(item, "message", None) or item["message"]
            raw_data = getattr(msg, "data", None) or msg["data"]
            payload_str = raw_data.decode("utf-8") if isinstance(raw_data, bytes) else str(raw_data)
            attrs = getattr(msg, "attributes", None) or msg.get("attributes", {})
            seq = int(attrs.get("sequence_number", 0))
            attempt = int(getattr(item, "delivery_attempt", 1) or 1)
            fact = parse_fact(payload_str)
            self._in_flight[ack_id] = (fact, attempt)
            results.append(
                LeasedFact(
                    lease_id=ack_id,
                    sequence_number=seq,
                    ordering_key=fact.ordering_key,
                    attempt=attempt,
                    leased_until=leased_until,
                    fact=fact,
                )
            )
        return results

    async def lease_next(
        self,
        *,
        consumer_id: str,
        max_items: int = 16,
        visibility_timeout_s: float = 30.0,
    ) -> list[LeasedFact]:
        return await asyncio.to_thread(
            self._lease_next_sync,
            consumer_id=consumer_id,
            max_items=max_items,
            visibility_timeout_s=visibility_timeout_s,
        )

    def _ack_sync(self, lease_id: str) -> None:
        self._sub().acknowledge(
            request={
                "subscription": self._subscription_path(),
                "ack_ids": [lease_id],
            }
        )
        self._in_flight.pop(lease_id, None)
        self._acked_count += 1

    async def ack(self, lease_id: str) -> None:
        await asyncio.to_thread(self._ack_sync, lease_id)

    def _nack_sync(
        self,
        lease_id: str,
        *,
        reason: str,
        dead_letter: bool,
        retry_delay_s: float,
    ) -> None:
        if dead_letter:
            cached = self._in_flight.pop(lease_id, None)
            if cached is not None:
                fact, attempts = cached
                self._dead_letters.append(
                    FactDeadLetter(fact=fact, reason=reason, attempts=attempts)
                )
                if self._config.pubsub_fact_dlq_topic:
                    dlq_topic = (
                        f"projects/{self._config.project_id}/topics/"
                        f"{self._config.pubsub_fact_dlq_topic}"
                    )
                    future = self._pub().publish(
                        dlq_topic,
                        json.dumps(
                            {
                                "fact": fact.model_dump(mode="json"),
                                "reason": reason,
                                "attempts": attempts,
                            }
                        ).encode("utf-8"),
                        ordering_key=fact.ordering_key,
                    )
                    if hasattr(future, "result"):
                        future.result(timeout=10)
            self._sub().acknowledge(
                request={
                    "subscription": self._subscription_path(),
                    "ack_ids": [lease_id],
                }
            )
        else:
            self._in_flight.pop(lease_id, None)
            self._sub().modify_ack_deadline(
                request={
                    "subscription": self._subscription_path(),
                    "ack_ids": [lease_id],
                    "ack_deadline_seconds": max(0, int(retry_delay_s)),
                }
            )

    async def nack(
        self,
        lease_id: str,
        *,
        reason: str,
        dead_letter: bool = False,
        retry_delay_s: float = 0.0,
    ) -> None:
        await asyncio.to_thread(
            self._nack_sync,
            lease_id,
            reason=reason,
            dead_letter=dead_letter,
            retry_delay_s=retry_delay_s,
        )

    async def list_dead_letters(self, limit: int = 100) -> list[FactDeadLetter]:
        return list(reversed(self._dead_letters))[:limit]

    async def depth(self) -> dict[str, int]:
        sub = self._sub()
        pending = int(sub.pending_count()) if hasattr(sub, "pending_count") else 0
        return {
            "pending": pending,
            "in_flight": len(self._in_flight),
            "acked": self._acked_count,
            "dead_lettered": len(self._dead_letters),
        }

    async def close(self) -> None:
        return None
