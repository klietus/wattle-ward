"""Amazon DynamoDB LedgerStore & GateStateStore adapter stubs."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import AttestationChallenge, RollbackReceipt
from wattle_ward_core.domain.ingestion import DebounceBucket, GateDecision, GateMetricsSnapshot

from wattle_ward_aws.config import AWSAdapterConfig


class DynamoDBLedgerStore:
    """Protocol-compliant Amazon DynamoDB append-only LedgerStore stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"DynamoDBLedgerStore.{op} requires boto3 wiring for table '{self._config.dynamodb_ledger_table}'."
        )

    async def initialize(self) -> None:
        raise self._err("initialize")

    async def append_event(self, event: StateChangeEvent) -> None:
        raise self._err("append_event")

    async def mark_event_published(self, event_id: str) -> None:
        raise self._err("mark_event_published")

    async def list_unpublished_events(self, limit: int = 100) -> list[StateChangeEvent]:
        raise self._err("list_unpublished_events")

    async def list_events(
        self, *, since: datetime | None = None, node_id: str | None = None, limit: int = 200
    ) -> list[StateChangeEvent]:
        raise self._err("list_events")

    async def append_trace(self, trace: Any) -> None:
        raise self._err("append_trace")

    async def get_trace(self, decision_id: str) -> Any:
        raise self._err("get_trace")

    async def list_traces(
        self, *, subject_node_id: str | None = None, limit: int = 100
    ) -> list[Any]:
        raise self._err("list_traces")

    async def record_webhook_delivery(self, source: str, external_delivery_id: str) -> bool:
        raise self._err("record_webhook_delivery")

    async def record_workflow_dispatch(
        self, node_id: str, state_version_hash: str, subscription_id: str
    ) -> bool:
        raise self._err("record_workflow_dispatch")

    async def store_challenge(self, challenge: AttestationChallenge) -> None:
        raise self._err("store_challenge")

    async def consume_challenge(self, challenge_nonce: str) -> AttestationChallenge | None:
        raise self._err("consume_challenge")

    async def append_rollback_audit(self, receipt: RollbackReceipt) -> None:
        raise self._err("append_rollback_audit")

    async def list_rollback_audits(
        self, *, control_id: str | None = None, since: datetime | None = None
    ) -> list[RollbackReceipt]:
        raise self._err("list_rollback_audits")

    async def append_gate_decision(self, decision: GateDecision) -> None:
        raise self._err("append_gate_decision")

    async def list_gate_decisions(
        self, *, feed_id: str | None = None, limit: int = 100
    ) -> list[GateDecision]:
        raise self._err("list_gate_decisions")

    async def close(self) -> None:
        raise self._err("close")


class DynamoDBGateStateStore:
    """Protocol-compliant Amazon DynamoDB GateStateStore stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"DynamoDBGateStateStore.{op} requires boto3 wiring for table '{self._config.dynamodb_gate_state_table}'."
        )

    async def initialize(self) -> None:
        raise self._err("initialize")

    async def check_and_record_semantic_dedup(
        self,
        *,
        feed_id: str,
        entity_key: str,
        payload_hash: str,
        now: datetime,
        ttl_seconds: int,
    ) -> bool:
        raise self._err("check_and_record_semantic_dedup")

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
        raise self._err("upsert_debounce_bucket")

    async def pop_due_debounce_buckets(
        self, *, now: datetime, feed_id: str | None = None
    ) -> list[DebounceBucket]:
        raise self._err("pop_due_debounce_buckets")

    async def increment_metric(self, feed_id: str, counter_name: str, delta: int = 1) -> None:
        raise self._err("increment_metric")

    async def get_metrics(self, feed_id: str) -> GateMetricsSnapshot:
        raise self._err("get_metrics")

    async def list_all_metrics(self) -> list[GateMetricsSnapshot]:
        raise self._err("list_all_metrics")

    async def close(self) -> None:
        raise self._err("close")
