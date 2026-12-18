"""SQSFIFOFactQueue — AWS SQS FIFO FactQueue implementation (`boto3`)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.facts import FactEnvelope, parse_fact
from wattle_ward_core.ports.facts import EnqueueReceipt, FactDeadLetter, LeasedFact

from wattle_ward_aws._sdk import is_aws_error_code, require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig


def _dedup_id(fact: FactEnvelope) -> str:
    raw = (
        f"delivery:{fact.source_watcher}:{fact.external_delivery_id}"
        if fact.external_delivery_id
        else f"hash:{fact.ordering_key}:{fact.fact_hash or fact.compute_fact_hash()}"
    )
    # SQS FIFO MessageDeduplicationId max length is 128 alphanumeric chars
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class SQSFIFOFactQueue:
    """Partitioned causal FIFO FactQueue backed by Amazon SQS FIFO (`MessageGroupId`)."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._in_flight_facts: dict[str, tuple[FactEnvelope, int]] = {}
        self._dead_letters: list[FactDeadLetter] = []
        self._acked_count: int = 0

    def _sqs(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "sqs",
                region=self._config.region,
                adapter_name="SQSFIFOFactQueue",
            )
        return self._client

    def _queue_url(self) -> str:
        return self._config.sqs_fact_queue_url or (
            f"https://sqs.{self._config.region}.amazonaws.com/000000000000/wattle-ward-facts.fifo"
        )

    def _dlq_url(self) -> str:
        return self._config.sqs_fact_dlq_url

    async def initialize(self) -> None:
        await asyncio.to_thread(self._sqs)

    def _enqueue_sync(self, fact: FactEnvelope) -> EnqueueReceipt:
        stamped = fact if fact.fact_hash else fact.with_computed_hash()
        resp: dict[str, Any] = self._sqs().send_message(
            QueueUrl=self._queue_url(),
            MessageBody=stamped.model_dump_json(),
            MessageGroupId=stamped.ordering_key,
            MessageDeduplicationId=_dedup_id(stamped),
        )
        seq_raw = resp.get("SequenceNumber")
        seq_num = int(seq_raw) if seq_raw is not None else None
        dedup = bool(resp.get("Deduplicated", False))
        return EnqueueReceipt(
            fact_id=str(resp.get("FactId", stamped.fact_id)),
            sequence_number=seq_num,
            ordering_key=stamped.ordering_key,
            deduplicated=dedup,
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
        resp: dict[str, Any] = self._sqs().receive_message(
            QueueUrl=self._queue_url(),
            MaxNumberOfMessages=min(10, max_items),
            VisibilityTimeout=max(1, int(visibility_timeout_s)),
            AttributeNames=["All"],
        )
        leased_until = datetime.now(UTC) + timedelta(seconds=visibility_timeout_s)
        results: list[LeasedFact] = []
        for msg in resp.get("Messages", []):
            receipt = str(msg["ReceiptHandle"])
            attrs = msg.get("Attributes", {})
            seq = int(attrs.get("SequenceNumber", 0))
            attempt = int(attrs.get("ApproximateReceiveCount", 1))
            fact = parse_fact(str(msg["Body"]))
            self._in_flight_facts[receipt] = (fact, attempt)
            results.append(
                LeasedFact(
                    lease_id=receipt,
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
        self._sqs().delete_message(QueueUrl=self._queue_url(), ReceiptHandle=lease_id)
        self._in_flight_facts.pop(lease_id, None)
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
            cached = self._in_flight_facts.pop(lease_id, None)
            if cached is not None:
                fact, attempts = cached
                dl_entry = FactDeadLetter(fact=fact, reason=reason, attempts=attempts)
                self._dead_letters.append(dl_entry)
                if self._dlq_url():
                    self._sqs().send_message(
                        QueueUrl=self._dlq_url(),
                        MessageBody=json.dumps(
                            {
                                "fact": fact.model_dump(mode="json"),
                                "reason": reason,
                                "attempts": attempts,
                            }
                        ),
                        MessageGroupId=fact.ordering_key,
                        MessageDeduplicationId=f"dlq-{fact.fact_id}-{attempts}",
                    )
            self._sqs().delete_message(QueueUrl=self._queue_url(), ReceiptHandle=lease_id)
        else:
            self._sqs().change_message_visibility(
                QueueUrl=self._queue_url(),
                ReceiptHandle=lease_id,
                VisibilityTimeout=max(0, int(retry_delay_s)),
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

    def _depth_sync(self) -> dict[str, int]:
        try:
            resp: dict[str, Any] = self._sqs().get_queue_attributes(
                QueueUrl=self._queue_url(),
                AttributeNames=[
                    "ApproximateNumberOfMessages",
                    "ApproximateNumberOfMessagesNotVisible",
                ],
            )
            attrs = resp.get("Attributes", {})
            pending = int(attrs.get("ApproximateNumberOfMessages", 0))
            in_flight = int(attrs.get("ApproximateNumberOfMessagesNotVisible", 0))
        except Exception as exc:
            if is_aws_error_code(exc, "AWS.SimpleQueueService.NonExistentQueue"):
                pending, in_flight = 0, 0
            else:
                raise
        return {
            "pending": pending,
            "in_flight": in_flight,
            "acked": self._acked_count,
            "dead_lettered": len(self._dead_letters),
        }

    async def depth(self) -> dict[str, int]:
        return await asyncio.to_thread(self._depth_sync)

    async def close(self) -> None:
        return None
