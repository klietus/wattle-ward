"""Google Cloud Firestore LedgerStore & GateStateStore implementations (`google-cloud-firestore`)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import AttestationChallenge, RollbackReceipt
from wattle_ward_core.domain.ingestion import DebounceBucket, GateDecision, GateMetricsSnapshot
from wattle_ward_core.domain.traces import ReasoningTrace

from wattle_ward_gcp._sdk import is_gcp_error_name, require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig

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


def _doc_id(*parts: str) -> str:
    return "__".join(p.replace("/", "_") for p in parts)


class FirestoreLedgerStore:
    """Append-only Cloud Firestore LedgerStore with atomic create() dedup & single-use challenges."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client

    def _fs(self) -> Any:
        if self._client is None:
            firestore = require_gcp_module(
                "google.cloud.firestore", adapter_name="FirestoreLedgerStore"
            )
            self._client = firestore.Client(
                project=self._config.project_id,
                database=self._config.firestore_database,
            )
        return self._client

    async def initialize(self) -> None:
        await asyncio.to_thread(lambda: self._fs().collection("wattle_events"))

    async def append_event(self, event: StateChangeEvent) -> None:
        def _put() -> None:
            self._fs().collection("wattle_events").document(event.event_id).set(
                {
                    "event_id": event.event_id,
                    "node_id": event.node_id,
                    "published": bool(event.published),
                    "timestamp": event.timestamp.astimezone(UTC).isoformat(),
                    "payload_json": event.model_dump_json(),
                }
            )

        await asyncio.to_thread(_put)

    async def mark_event_published(self, event_id: str) -> None:
        def _mark() -> None:
            doc_ref = self._fs().collection("wattle_events").document(event_id)
            snap = doc_ref.get()
            if not snap.exists:
                return
            data = snap.to_dict() or {}
            evt = StateChangeEvent.model_validate_json(str(data["payload_json"]))
            updated = evt.model_copy(update={"published": True})
            doc_ref.set({**data, "published": True, "payload_json": updated.model_dump_json()})

        await asyncio.to_thread(_mark)

    async def list_unpublished_events(self, limit: int = 100) -> list[StateChangeEvent]:
        def _list() -> list[StateChangeEvent]:
            docs = [s.to_dict() or {} for s in self._fs().collection("wattle_events").stream()]
            unpublished = [d for d in docs if not bool(d.get("published", False))]
            unpublished.sort(key=lambda d: str(d.get("timestamp", "")))
            return [
                StateChangeEvent.model_validate_json(str(d["payload_json"]))
                for d in unpublished[:limit]
            ]

        return await asyncio.to_thread(_list)

    async def list_events(
        self,
        *,
        since: datetime | None = None,
        node_id: str | None = None,
        limit: int = 200,
    ) -> list[StateChangeEvent]:
        def _list() -> list[StateChangeEvent]:
            since_iso = since.astimezone(UTC).isoformat() if since is not None else None
            matched: list[dict[str, Any]] = []
            for snap in self._fs().collection("wattle_events").stream():
                d = snap.to_dict() or {}
                if node_id is not None and d.get("node_id") != node_id:
                    continue
                if since_iso is not None and str(d.get("timestamp", "")) < since_iso:
                    continue
                matched.append(d)
            matched.sort(key=lambda d: str(d.get("timestamp", "")))
            return [
                StateChangeEvent.model_validate_json(str(d["payload_json"]))
                for d in matched[:limit]
            ]

        return await asyncio.to_thread(_list)

    async def append_trace(self, trace: ReasoningTrace) -> None:
        def _put() -> None:
            self._fs().collection("wattle_traces").document(trace.decision_id).set(
                {
                    "decision_id": trace.decision_id,
                    "subject_node_id": trace.subject_node_id,
                    "timestamp": trace.timestamp.astimezone(UTC).isoformat(),
                    "payload_json": trace.model_dump_json(),
                }
            )

        await asyncio.to_thread(_put)

    async def get_trace(self, decision_id: str) -> ReasoningTrace | None:
        def _get() -> ReasoningTrace | None:
            snap = self._fs().collection("wattle_traces").document(decision_id).get()
            if not snap.exists:
                return None
            d = snap.to_dict() or {}
            return ReasoningTrace.model_validate_json(str(d["payload_json"]))

        return await asyncio.to_thread(_get)

    async def list_traces(
        self, *, subject_node_id: str | None = None, limit: int = 100
    ) -> list[ReasoningTrace]:
        def _list() -> list[ReasoningTrace]:
            docs = [s.to_dict() or {} for s in self._fs().collection("wattle_traces").stream()]
            if subject_node_id is not None:
                docs = [d for d in docs if d.get("subject_node_id") == subject_node_id]
            docs.sort(key=lambda d: str(d.get("timestamp", "")), reverse=True)
            return [
                ReasoningTrace.model_validate_json(str(d["payload_json"])) for d in docs[:limit]
            ]

        return await asyncio.to_thread(_list)

    async def record_webhook_delivery(self, source: str, external_delivery_id: str) -> bool:
        def _create() -> bool:
            doc_ref = (
                self._fs()
                .collection("wattle_deliveries")
                .document(_doc_id(source, external_delivery_id))
            )
            try:
                doc_ref.create({"recorded_at": datetime.now(UTC).isoformat()})
                return True
            except Exception as exc:
                if is_gcp_error_name(exc, "AlreadyExists", "Conflict"):
                    return False
                raise

        return await asyncio.to_thread(_create)

    async def record_workflow_dispatch(
        self, node_id: str, state_version_hash: str, subscription_id: str
    ) -> bool:
        def _create() -> bool:
            doc_ref = (
                self._fs()
                .collection("wattle_dispatches")
                .document(_doc_id(node_id, state_version_hash, subscription_id))
            )
            try:
                doc_ref.create({"recorded_at": datetime.now(UTC).isoformat()})
                return True
            except Exception as exc:
                if is_gcp_error_name(exc, "AlreadyExists", "Conflict"):
                    return False
                raise

        return await asyncio.to_thread(_create)

    async def store_challenge(self, challenge: AttestationChallenge) -> None:
        def _put() -> None:
            self._fs().collection("wattle_challenges").document(challenge.challenge_nonce).set(
                {
                    "expires_at": challenge.expires_at,
                    "payload_json": challenge.model_dump_json(),
                }
            )

        await asyncio.to_thread(_put)

    async def consume_challenge(self, challenge_nonce: str) -> AttestationChallenge | None:
        def _consume() -> AttestationChallenge | None:
            doc_ref = self._fs().collection("wattle_challenges").document(challenge_nonce)
            snap = doc_ref.get()
            if not snap.exists:
                return None
            data = snap.to_dict() or {}
            doc_ref.delete()
            return AttestationChallenge.model_validate_json(str(data["payload_json"]))

        return await asyncio.to_thread(_consume)

    async def append_rollback_audit(self, receipt: RollbackReceipt) -> None:
        def _put() -> None:
            doc_id = _doc_id(receipt.executed_at.astimezone(UTC).isoformat(), receipt.control_id)
            self._fs().collection("wattle_rollbacks").document(doc_id).set(
                {
                    "control_id": receipt.control_id,
                    "executed_at": receipt.executed_at.astimezone(UTC).isoformat(),
                    "payload_json": receipt.model_dump_json(),
                }
            )

        await asyncio.to_thread(_put)

    async def list_rollback_audits(
        self, *, control_id: str | None = None, since: datetime | None = None
    ) -> list[RollbackReceipt]:
        def _list() -> list[RollbackReceipt]:
            since_iso = since.astimezone(UTC).isoformat() if since is not None else None
            matched: list[dict[str, Any]] = []
            for snap in self._fs().collection("wattle_rollbacks").stream():
                d = snap.to_dict() or {}
                if control_id is not None and d.get("control_id") != control_id:
                    continue
                if since_iso is not None and str(d.get("executed_at", "")) < since_iso:
                    continue
                matched.append(d)
            matched.sort(key=lambda d: str(d.get("executed_at", "")))
            return [RollbackReceipt.model_validate_json(str(d["payload_json"])) for d in matched]

        return await asyncio.to_thread(_list)

    async def append_gate_decision(self, decision: GateDecision) -> None:
        def _put() -> None:
            self._fs().collection("wattle_gate_decisions").document(decision.decision_id).set(
                {
                    "feed_id": decision.feed_id,
                    "decided_at": decision.decided_at.astimezone(UTC).isoformat(),
                    "payload_json": decision.model_dump_json(),
                }
            )

        await asyncio.to_thread(_put)

    async def list_gate_decisions(
        self, *, feed_id: str | None = None, limit: int = 100
    ) -> list[GateDecision]:
        def _list() -> list[GateDecision]:
            docs = [
                s.to_dict() or {} for s in self._fs().collection("wattle_gate_decisions").stream()
            ]
            if feed_id is not None:
                docs = [d for d in docs if d.get("feed_id") == feed_id]
            docs.sort(key=lambda d: str(d.get("decided_at", "")), reverse=True)
            return [GateDecision.model_validate_json(str(d["payload_json"])) for d in docs[:limit]]

        return await asyncio.to_thread(_list)

    async def close(self) -> None:
        return None


class FirestoreGateStateStore:
    """Cloud Firestore GateStateStore for semantic dedup TTLs, debounce buckets, and metrics."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client

    def _fs(self) -> Any:
        if self._client is None:
            firestore = require_gcp_module(
                "google.cloud.firestore", adapter_name="FirestoreGateStateStore"
            )
            self._client = firestore.Client(
                project=self._config.project_id,
                database=self._config.firestore_database,
            )
        return self._client

    async def initialize(self) -> None:
        await asyncio.to_thread(lambda: self._fs().collection("wattle_gate_metrics"))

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
            doc_ref = (
                self._fs()
                .collection("wattle_semantic_dedup")
                .document(_doc_id(feed_id, entity_key, payload_hash))
            )
            now_ts = now.astimezone(UTC).timestamp()
            snap = doc_ref.get()
            if snap.exists:
                data = snap.to_dict() or {}
                if float(data.get("expires_at", 0.0)) > now_ts:
                    return False
            doc_ref.set({"expires_at": now_ts + float(ttl_seconds)})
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
            now_utc = now.astimezone(UTC)
            doc_ref = (
                self._fs().collection("wattle_debounce").document(_doc_id(feed_id, entity_key))
            )
            snap = doc_ref.get()
            if snap.exists:
                prev = DebounceBucket.model_validate_json(
                    str((snap.to_dict() or {})["payload_json"])
                )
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
            doc_ref.set(
                {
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
            col = self._fs().collection("wattle_debounce")
            due: list[DebounceBucket] = []
            for snap in col.stream():
                d = snap.to_dict() or {}
                if feed_id is not None and d.get("feed_id") != feed_id:
                    continue
                if str(d.get("flush_at", "")) <= now_iso:
                    col.document(snap.id).delete()
                    due.append(DebounceBucket.model_validate_json(str(d["payload_json"])))
            return due

        return await asyncio.to_thread(_pop)

    async def increment_metric(self, feed_id: str, counter_name: str, delta: int = 1) -> None:
        if counter_name not in _ALLOWED_METRIC_COUNTERS:
            raise ValueError(f"Unknown gate metric counter '{counter_name}'")

        def _inc() -> None:
            doc_ref = self._fs().collection("wattle_gate_metrics").document(feed_id)
            snap = doc_ref.get()
            counters: dict[str, int] = (
                dict((snap.to_dict() or {}).get("counters", {})) if snap.exists else {}
            )
            counters[counter_name] = int(counters.get(counter_name, 0)) + int(delta)
            doc_ref.set({"feed_id": feed_id, "counters": counters})

        await asyncio.to_thread(_inc)

    async def get_metrics(self, feed_id: str) -> GateMetricsSnapshot:
        def _get() -> GateMetricsSnapshot:
            snap = self._fs().collection("wattle_gate_metrics").document(feed_id).get()
            if not snap.exists:
                return GateMetricsSnapshot(feed_id=feed_id)
            counters: dict[str, int] = dict((snap.to_dict() or {}).get("counters", {}))
            return GateMetricsSnapshot(feed_id=feed_id, **counters)

        return await asyncio.to_thread(_get)

    async def list_all_metrics(self) -> list[GateMetricsSnapshot]:
        def _list() -> list[GateMetricsSnapshot]:
            out: list[GateMetricsSnapshot] = []
            for snap in self._fs().collection("wattle_gate_metrics").stream():
                d = snap.to_dict() or {}
                counters: dict[str, int] = dict(d.get("counters", {}))
                out.append(GateMetricsSnapshot(feed_id=str(d.get("feed_id", snap.id)), **counters))
            return sorted(out, key=lambda s: s.feed_id)

        return await asyncio.to_thread(_list)

    async def close(self) -> None:
        return None
