"""LedgerStore port interface — append-only events, outbox, traces, nonces, and audits."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import AttestationChallenge, RollbackReceipt
from wattle_ward_core.domain.ingestion import GateDecision
from wattle_ward_core.domain.traces import ReasoningTrace


@runtime_checkable
class LedgerStore(Protocol):
    """Append-only durable ledger port (SQLite locally, DynamoDB on AWS, Firestore on GCP)."""

    async def initialize(self) -> None: ...

    async def append_event(self, event: StateChangeEvent) -> None: ...

    async def mark_event_published(self, event_id: str) -> None: ...

    async def list_unpublished_events(self, limit: int = 100) -> list[StateChangeEvent]: ...

    async def list_events(
        self,
        *,
        since: datetime | None = None,
        node_id: str | None = None,
        limit: int = 200,
    ) -> list[StateChangeEvent]: ...

    async def append_trace(self, trace: ReasoningTrace) -> None: ...

    async def get_trace(self, decision_id: str) -> ReasoningTrace | None: ...

    async def list_traces(
        self,
        *,
        subject_node_id: str | None = None,
        limit: int = 100,
    ) -> list[ReasoningTrace]: ...

    async def record_webhook_delivery(self, source: str, external_delivery_id: str) -> bool:
        """Return True if newly recorded, False if already seen (duplicate delivery)."""
        ...

    async def record_workflow_dispatch(
        self,
        node_id: str,
        state_version_hash: str,
        subscription_id: str,
    ) -> bool:
        """Return True if newly dispatched, False if already processed (idempotent)."""
        ...

    async def store_challenge(self, challenge: AttestationChallenge) -> None: ...

    async def consume_challenge(self, challenge_nonce: str) -> AttestationChallenge | None:
        """Atomically burn and return an unused challenge, or None if missing/already consumed."""
        ...

    async def append_rollback_audit(self, receipt: RollbackReceipt) -> None: ...

    async def list_rollback_audits(
        self,
        *,
        control_id: str | None = None,
        since: datetime | None = None,
    ) -> list[RollbackReceipt]: ...

    async def append_gate_decision(self, decision: GateDecision) -> None: ...

    async def list_gate_decisions(
        self,
        *,
        feed_id: str | None = None,
        limit: int = 100,
    ) -> list[GateDecision]: ...

    async def close(self) -> None: ...
