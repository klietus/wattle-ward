"""Amazon DynamoDB LedgerStore & GateStateStore implementations (`boto3`)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import AttestationChallenge, RollbackReceipt
from wattle_ward_core.domain.ingestion import DebounceBucket, GateDecision, GateMetricsSnapshot
from wattle_ward_core.domain.traces import ReasoningTrace

from wattle_ward_aws._sdk import is_aws_error_code, require_boto3_resource
from wattle_ward_aws.config import AWSAdapterConfig

_ALLOWED_METRIC_COUNTERS: frozenset[str] = frozenset(
    {
        "total",
        "routed",
        "escalated",
        "coalesced",
        "dropped_duplicate",
        "dropped_calibrated",
        "deferred",
        "rejected",
        "bypassed",
        "model_fallback_count",
    }
)


class DynamoDBLedgerStore:
    """Append-only DynamoDB LedgerStore with conditional writes for idempotency & single-use nonces."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        table: Any | None = None,
    ) -> None:
        self._config = config
        self._table = table

    def _tbl(self) -> Any:
        if self._table is None:
            resource = require_boto3_resource(
                "dynamodb",
                region=self._config.region,
                adapter_name="DynamoDBLedgerStore",
            )
            self._table = resource.Table(self._config.dynamodb_ledger_table)
        return self._table

    def _scan_by_prefix_sync(self, prefix: str) -> list[dict[str, Any]]:
        resp = self._tbl().scan()
        items: list[dict[str, Any]] = list(resp.get("Items", []))
        return [it for it in items if str(it.get("pk", "")).startswith(prefix)]

    async def initialize(self) -> None:
        await asyncio.to_thread(lambda: self._tbl().table_status)

    async def append_event(self, event: StateChangeEvent) -> None:
        item = {
            "pk": f"EVENT#{event.event_id}",
            "sk": "EVENT",
            "entity_type": "event",
            "node_id": event.node_id,
            "published": bool(event.published),
            "timestamp": event.timestamp.astimezone(UTC).isoformat(),
            "payload_json": event.model_dump_json(),
        }
        await asyncio.to_thread(self._tbl().put_item, Item=item)

    async def mark_event_published(self, event_id: str) -> None:
        def _update() -> None:
            resp = self._tbl().get_item(Key={"pk": f"EVENT#{event_id}", "sk": "EVENT"})
            item = resp.get("Item")
            if not isinstance(item, dict):
                return
            evt = StateChangeEvent.model_validate_json(str(item["payload_json"]))
            updated = evt.model_copy(update={"published": True})
            item["published"] = True
            item["payload_json"] = updated.model_dump_json()
            self._tbl().put_item(Item=item)

        await asyncio.to_thread(_update)

    async def list_unpublished_events(self, limit: int = 100) -> list[StateChangeEvent]:
        items = await asyncio.to_thread(self._scan_by_prefix_sync, "EVENT#")
        unpublished = [it for it in items if not bool(it.get("published", False))]
        unpublished.sort(key=lambda it: str(it.get("timestamp", "")))
        return [
            StateChangeEvent.model_validate_json(str(it["payload_json"]))
            for it in unpublished[:limit]
        ]

    async def list_events(
        self,
        *,
        since: datetime | None = None,
        node_id: str | None = None,
        limit: int = 200,
    ) -> list[StateChangeEvent]:
        items = await asyncio.to_thread(self._scan_by_prefix_sync, "EVENT#")
        since_iso = since.astimezone(UTC).isoformat() if since is not None else None
        matched: list[dict[str, Any]] = []
        for it in items:
            if node_id is not None and it.get("node_id") != node_id:
                continue
            if since_iso is not None and str(it.get("timestamp", "")) < since_iso:
                continue
            matched.append(it)
        matched.sort(key=lambda it: str(it.get("timestamp", "")))
        return [
            StateChangeEvent.model_validate_json(str(it["payload_json"])) for it in matched[:limit]
        ]

    async def append_trace(self, trace: ReasoningTrace) -> None:
        item = {
            "pk": f"TRACE#{trace.decision_id}",
            "sk": "TRACE",
            "entity_type": "trace",
            "subject_node_id": trace.subject_node_id,
            "timestamp": trace.timestamp.astimezone(UTC).isoformat(),
            "payload_json": trace.model_dump_json(),
        }
        await asyncio.to_thread(self._tbl().put_item, Item=item)

    async def get_trace(self, decision_id: str) -> ReasoningTrace | None:
        resp = await asyncio.to_thread(
            self._tbl().get_item, Key={"pk": f"TRACE#{decision_id}", "sk": "TRACE"}
        )
        item = resp.get("Item")
        if not isinstance(item, dict):
            return None
        return ReasoningTrace.model_validate_json(str(item["payload_json"]))

    async def list_traces(
        self, *, subject_node_id: str | None = None, limit: int = 100
    ) -> list[ReasoningTrace]:
        items = await asyncio.to_thread(self._scan_by_prefix_sync, "TRACE#")
        if subject_node_id is not None:
            items = [it for it in items if it.get("subject_node_id") == subject_node_id]
        items.sort(key=lambda it: str(it.get("timestamp", "")), reverse=True)
        return [ReasoningTrace.model_validate_json(str(it["payload_json"])) for it in items[:limit]]

    async def record_webhook_delivery(self, source: str, external_delivery_id: str) -> bool:
        def _put_once() -> bool:
            try:
                self._tbl().put_item(
                    Item={
                        "pk": f"DELIVERY#{source}#{external_delivery_id}",
                        "sk": "DELIVERY",
                        "recorded_at": datetime.now(UTC).isoformat(),
                    },
                    ConditionExpression="attribute_not_exists(pk)",
                )
                return True
            except Exception as exc:
                if is_aws_error_code(exc, "ConditionalCheckFailedException"):
                    return False
                raise

        return await asyncio.to_thread(_put_once)

    async def record_workflow_dispatch(
        self, node_id: str, state_version_hash: str, subscription_id: str
    ) -> bool:
        def _put_once() -> bool:
            try:
                self._tbl().put_item(
                    Item={
                        "pk": f"DISPATCH#{node_id}#{state_version_hash}#{subscription_id}",
                        "sk": "DISPATCH",
                        "recorded_at": datetime.now(UTC).isoformat(),
                    },
                    ConditionExpression="attribute_not_exists(pk)",
                )
                return True
            except Exception as exc:
                if is_aws_error_code(exc, "ConditionalCheckFailedException"):
                    return False
                raise

        return await asyncio.to_thread(_put_once)

    async def store_challenge(self, challenge: AttestationChallenge) -> None:
        item = {
            "pk": f"CHALLENGE#{challenge.challenge_nonce}",
            "sk": "CHALLENGE",
            "expires_at": challenge.expires_at,
            "payload_json": challenge.model_dump_json(),
        }
        await asyncio.to_thread(self._tbl().put_item, Item=item)

    async def consume_challenge(self, challenge_nonce: str) -> AttestationChallenge | None:
        def _consume() -> AttestationChallenge | None:
            resp = self._tbl().delete_item(
                Key={"pk": f"CHALLENGE#{challenge_nonce}", "sk": "CHALLENGE"},
                ReturnValues="ALL_OLD",
            )
            old = resp.get("Attributes")
            if not isinstance(old, dict) or "payload_json" not in old:
                return None
            return AttestationChallenge.model_validate_json(str(old["payload_json"]))

        return await asyncio.to_thread(_consume)

    async def append_rollback_audit(self, receipt: RollbackReceipt) -> None:
        item = {
            "pk": f"ROLLBACK#{receipt.executed_at.astimezone(UTC).isoformat()}#{receipt.control_id}",
            "sk": "ROLLBACK",
            "control_id": receipt.control_id,
            "executed_at": receipt.executed_at.astimezone(UTC).isoformat(),
            "payload_json": receipt.model_dump_json(),
        }
        await asyncio.to_thread(self._tbl().put_item, Item=item)

    async def list_rollback_audits(
        self, *, control_id: str | None = None, since: datetime | None = None
    ) -> list[RollbackReceipt]:
        items = await asyncio.to_thread(self._scan_by_prefix_sync, "ROLLBACK#")
        since_iso = since.astimezone(UTC).isoformat() if since is not None else None
        matched: list[dict[str, Any]] = []
        for it in items:
            if control_id is not None and it.get("control_id") != control_id:
                continue
            if since_iso is not None and str(it.get("executed_at", "")) < since_iso:
                continue
            matched.append(it)
        matched.sort(key=lambda it: str(it.get("executed_at", "")))
        return [RollbackReceipt.model_validate_json(str(it["payload_json"])) for it in matched]

    async def append_gate_decision(self, decision: GateDecision) -> None:
        item = {
            "pk": f"GATE#{decision.decided_at.astimezone(UTC).isoformat()}#{decision.decision_id}",
            "sk": "GATE",
            "feed_id": decision.feed_id,
            "decided_at": decision.decided_at.astimezone(UTC).isoformat(),
            "payload_json": decision.model_dump_json(),
        }
        await asyncio.to_thread(self._tbl().put_item, Item=item)

    async def list_gate_decisions(
        self, *, feed_id: str | None = None, limit: int = 100
    ) -> list[GateDecision]:
        items = await asyncio.to_thread(self._scan_by_prefix_sync, "GATE#")
        if feed_id is not None:
            items = [it for it in items if it.get("feed_id") == feed_id]
        items.sort(key=lambda it: str(it.get("decided_at", "")), reverse=True)
        return [GateDecision.model_validate_json(str(it["payload_json"])) for it in items[:limit]]

    async def close(self) -> None:
        return None


class DynamoDBGateStateStore:
    """Amazon DynamoDB GateStateStore for semantic dedup TTLs, debounce buckets, and metrics."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        table: Any | None = None,
    ) -> None:
        self._config = config
        self._table = table

    def _tbl(self) -> Any:
        if self._table is None:
            resource = require_boto3_resource(
                "dynamodb",
                region=self._config.region,
                adapter_name="DynamoDBGateStateStore",
            )
            self._table = resource.Table(self._config.dynamodb_gate_state_table)
        return self._table

    async def initialize(self) -> None:
        await asyncio.to_thread(lambda: self._tbl().table_status)

    async def check_and_record_semantic_dedup(
        self,
        *,
        feed_id: str,
        entity_key: str,
        payload_hash: str,
        now: datetime,
        ttl_seconds: int,
    ) -> bool:
        def _check() -> bool:
            pk = f"DEDUP#{feed_id}#{entity_key}#{payload_hash}"
            now_ts = now.astimezone(UTC).timestamp()
            resp = self._tbl().get_item(Key={"pk": pk, "sk": "DEDUP"})
            existing = resp.get("Item")
            if isinstance(existing, dict) and float(existing.get("expires_at", 0.0)) > now_ts:
                return False
            self._tbl().put_item(
                Item={
                    "pk": pk,
                    "sk": "DEDUP",
                    "expires_at": now_ts + float(ttl_seconds),
                    "ttl_epoch": int(now_ts) + int(ttl_seconds),
                }
            )
            return True

        return await asyncio.to_thread(_check)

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
    ) -> DebounceBucket:
        def _upsert() -> DebounceBucket:
            pk = f"DEBOUNCE#{feed_id}#{entity_key}"
            now_utc = now.astimezone(UTC)
            resp = self._tbl().get_item(Key={"pk": pk, "sk": "DEBOUNCE"})
            existing = resp.get("Item")

            if isinstance(existing, dict) and "payload_json" in existing:
                prev = DebounceBucket.model_validate_json(str(existing["payload_json"]))
                merged = dict(prev.merged_payload)
                merged.update(payload)
                max_deadline = prev.first_seen_at + timedelta(milliseconds=max_wait_ms)
                proposed = now_utc + timedelta(milliseconds=window_ms)
                bucket = DebounceBucket(
                    feed_id=feed_id,
                    entity_key=entity_key,
                    first_seen_at=prev.first_seen_at,
                    last_seen_at=now_utc,
                    due_at=min(proposed, max_deadline),
                    event_count=prev.event_count + 1,
                    latest_delivery_id=delivery_id,
                    merged_payload=merged,
                )
            else:
                bucket = DebounceBucket(
                    feed_id=feed_id,
                    entity_key=entity_key,
                    first_seen_at=now_utc,
                    last_seen_at=now_utc,
                    due_at=now_utc + timedelta(milliseconds=min(window_ms, max_wait_ms)),
                    event_count=1,
                    latest_delivery_id=delivery_id,
                    merged_payload=dict(payload),
                )

            self._tbl().put_item(
                Item={
                    "pk": pk,
                    "sk": "DEBOUNCE",
                    "feed_id": feed_id,
                    "flush_at": bucket.due_at.astimezone(UTC).isoformat(),
                    "payload_json": bucket.model_dump_json(),
                }
            )
            return bucket

        return await asyncio.to_thread(_upsert)

    async def pop_due_debounce_buckets(
        self, *, now: datetime, feed_id: str | None = None
    ) -> list[DebounceBucket]:
        def _pop() -> list[DebounceBucket]:
            now_iso = now.astimezone(UTC).isoformat()
            resp = self._tbl().scan()
            due: list[DebounceBucket] = []
            for it in resp.get("Items", []):
                pk = str(it.get("pk", ""))
                if not pk.startswith("DEBOUNCE#"):
                    continue
                if feed_id is not None and it.get("feed_id") != feed_id:
                    continue
                if str(it.get("flush_at", "")) <= now_iso:
                    self._tbl().delete_item(Key={"pk": pk, "sk": "DEBOUNCE"})
                    due.append(DebounceBucket.model_validate_json(str(it["payload_json"])))
            return due

        return await asyncio.to_thread(_pop)

    async def increment_metric(self, feed_id: str, counter_name: str, delta: int = 1) -> None:
        if counter_name not in _ALLOWED_METRIC_COUNTERS:
            raise ValueError(f"Unknown gate metric counter '{counter_name}'")

        def _inc() -> None:
            pk = f"METRIC#{feed_id}"
            resp = self._tbl().get_item(Key={"pk": pk, "sk": "METRIC"})
            item = resp.get("Item")
            counters: dict[str, int] = (
                json.loads(str(item["counters_json"]))
                if isinstance(item, dict) and "counters_json" in item
                else {}
            )
            counters[counter_name] = int(counters.get(counter_name, 0)) + int(delta)
            self._tbl().put_item(
                Item={
                    "pk": pk,
                    "sk": "METRIC",
                    "feed_id": feed_id,
                    "counters_json": json.dumps(counters, sort_keys=True),
                }
            )

        await asyncio.to_thread(_inc)

    async def get_metrics(self, feed_id: str) -> GateMetricsSnapshot:
        def _get() -> GateMetricsSnapshot:
            resp = self._tbl().get_item(Key={"pk": f"METRIC#{feed_id}", "sk": "METRIC"})
            item = resp.get("Item")
            if not isinstance(item, dict) or "counters_json" not in item:
                return GateMetricsSnapshot(feed_id=feed_id)
            counters: dict[str, int] = json.loads(str(item["counters_json"]))
            return GateMetricsSnapshot(feed_id=feed_id, **counters)

        return await asyncio.to_thread(_get)

    async def list_all_metrics(self) -> list[GateMetricsSnapshot]:
        def _list() -> list[GateMetricsSnapshot]:
            resp = self._tbl().scan()
            out: list[GateMetricsSnapshot] = []
            for it in resp.get("Items", []):
                if str(it.get("pk", "")).startswith("METRIC#") and "counters_json" in it:
                    counters: dict[str, int] = json.loads(str(it["counters_json"]))
                    out.append(GateMetricsSnapshot(feed_id=str(it["feed_id"]), **counters))
            return sorted(out, key=lambda s: s.feed_id)

        return await asyncio.to_thread(_list)

    async def close(self) -> None:
        return None
