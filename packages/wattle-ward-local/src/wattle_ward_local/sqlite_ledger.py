"""SQLiteLedgerStore — append-only events, outbox, reasoning traces, nonces, and audits."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import AttestationChallenge, RollbackReceipt
from wattle_ward_core.domain.ingestion import GateDecision
from wattle_ward_core.domain.traces import ReasoningTrace

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase


class SQLiteLedgerStore:
    """SQLite-backed append-only LedgerStore implementing transactional outbox and nonce burn."""

    def __init__(self, db: SharedSQLiteDatabase | str | Path) -> None:
        if isinstance(db, SharedSQLiteDatabase):
            self._db = db
            self._owns_db = False
        else:
            self._db = SharedSQLiteDatabase(db)
            self._owns_db = True

    async def initialize(self) -> None:
        conn = await self._db.connect()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS state_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                node_id TEXT NOT NULL,
                published INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON state_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_pub ON state_events(published);

            CREATE TABLE IF NOT EXISTS reasoning_traces (
                decision_id TEXT PRIMARY KEY,
                subject_node_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_traces_subject ON reasoning_traces(subject_node_id);

            CREATE TABLE IF NOT EXISTS webhook_deliveries (
                source TEXT NOT NULL,
                external_delivery_id TEXT NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY (source, external_delivery_id)
            );

            CREATE TABLE IF NOT EXISTS workflow_dispatches (
                node_id TEXT NOT NULL,
                state_version_hash TEXT NOT NULL,
                subscription_id TEXT NOT NULL,
                dispatched_at TEXT NOT NULL,
                PRIMARY KEY (node_id, state_version_hash, subscription_id)
            );

            CREATE TABLE IF NOT EXISTS attestation_challenges (
                challenge_nonce TEXT PRIMARY KEY,
                consumed INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rollback_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                control_id TEXT NOT NULL,
                executed_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS gate_decisions (
                decision_id TEXT PRIMARY KEY,
                feed_id TEXT NOT NULL,
                decided_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """
        )
        await conn.commit()

    async def append_event(self, event: StateChangeEvent) -> None:
        conn = await self._db.connect()
        await conn.execute(
            """
            INSERT INTO state_events (event_id, timestamp, node_id, published, payload_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.timestamp.astimezone(UTC).isoformat(),
                event.node_id,
                1 if event.published else 0,
                event.model_dump_json(),
            ),
        )
        await conn.commit()

    async def mark_event_published(self, event_id: str) -> None:
        conn = await self._db.connect()
        await conn.execute(
            "UPDATE state_events SET published = 1 WHERE event_id = ?",
            (event_id,),
        )
        await conn.commit()

    async def list_unpublished_events(self, limit: int = 100) -> list[StateChangeEvent]:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT payload_json FROM state_events WHERE published = 0 ORDER BY timestamp ASC LIMIT ?",
            (limit,),
        ) as cur:
            rows = await cur.fetchall()
        return [StateChangeEvent.model_validate_json(str(r["payload_json"])) for r in rows]

    async def list_events(
        self,
        *,
        since: datetime | None = None,
        node_id: str | None = None,
        limit: int = 200,
    ) -> list[StateChangeEvent]:
        conn = await self._db.connect()
        since_iso = since.astimezone(UTC).isoformat() if since is not None else None
        async with conn.execute(
            """
            SELECT payload_json, published FROM state_events
            WHERE (? IS NULL OR timestamp >= ?)
              AND (? IS NULL OR node_id = ?)
            ORDER BY timestamp ASC
            LIMIT ?
            """,
            (since_iso, since_iso, node_id, node_id, limit),
        ) as cur:
            rows = await cur.fetchall()
        results: list[StateChangeEvent] = []
        for r in rows:
            evt = StateChangeEvent.model_validate_json(str(r["payload_json"]))
            results.append(evt.model_copy(update={"published": bool(r["published"])}))
        return results

    async def append_trace(self, trace: ReasoningTrace) -> None:
        conn = await self._db.connect()
        await conn.execute(
            """
            INSERT INTO reasoning_traces (decision_id, subject_node_id, timestamp, payload_json)
            VALUES (?, ?, ?, ?)
            """,
            (
                trace.decision_id,
                trace.subject_node_id,
                trace.timestamp.astimezone(UTC).isoformat(),
                trace.model_dump_json(),
            ),
        )
        await conn.commit()

    async def get_trace(self, decision_id: str) -> ReasoningTrace | None:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT payload_json FROM reasoning_traces WHERE decision_id = ?",
            (decision_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return ReasoningTrace.model_validate_json(str(row["payload_json"]))

    async def list_traces(
        self,
        *,
        subject_node_id: str | None = None,
        limit: int = 100,
    ) -> list[ReasoningTrace]:
        conn = await self._db.connect()
        if subject_node_id is None:
            sql = "SELECT payload_json FROM reasoning_traces ORDER BY timestamp DESC LIMIT ?"
            params: tuple[object, ...] = (limit,)
        else:
            sql = (
                "SELECT payload_json FROM reasoning_traces "
                "WHERE subject_node_id = ? ORDER BY timestamp DESC LIMIT ?"
            )
            params = (subject_node_id, limit)
        async with conn.execute(sql, params) as cur:
            rows = await cur.fetchall()
        return [ReasoningTrace.model_validate_json(str(r["payload_json"])) for r in rows]

    async def record_webhook_delivery(self, source: str, external_delivery_id: str) -> bool:
        conn = await self._db.connect()
        res = await conn.execute(
            """
            INSERT OR IGNORE INTO webhook_deliveries (source, external_delivery_id, received_at)
            VALUES (?, ?, ?)
            """,
            (source, external_delivery_id, datetime.now(UTC).isoformat()),
        )
        await conn.commit()
        return res.rowcount == 1

    async def record_workflow_dispatch(
        self,
        node_id: str,
        state_version_hash: str,
        subscription_id: str,
    ) -> bool:
        conn = await self._db.connect()
        res = await conn.execute(
            """
            INSERT OR IGNORE INTO workflow_dispatches (
                node_id, state_version_hash, subscription_id, dispatched_at
            ) VALUES (?, ?, ?, ?)
            """,
            (node_id, state_version_hash, subscription_id, datetime.now(UTC).isoformat()),
        )
        await conn.commit()
        return res.rowcount == 1

    async def store_challenge(self, challenge: AttestationChallenge) -> None:
        conn = await self._db.connect()
        await conn.execute(
            """
            INSERT INTO attestation_challenges (challenge_nonce, consumed, payload_json)
            VALUES (?, 0, ?)
            """,
            (challenge.challenge_nonce, challenge.model_dump_json()),
        )
        await conn.commit()

    async def consume_challenge(self, challenge_nonce: str) -> AttestationChallenge | None:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT payload_json, consumed FROM attestation_challenges WHERE challenge_nonce = ?",
            (challenge_nonce,),
        ) as cur:
            row = await cur.fetchone()
        if row is None or int(row["consumed"]) == 1:
            return None

        res = await conn.execute(
            "UPDATE attestation_challenges SET consumed = 1 WHERE challenge_nonce = ? AND consumed = 0",
            (challenge_nonce,),
        )
        await conn.commit()
        if res.rowcount != 1:
            return None
        return AttestationChallenge.model_validate_json(str(row["payload_json"]))

    async def append_rollback_audit(self, receipt: RollbackReceipt) -> None:
        conn = await self._db.connect()
        await conn.execute(
            """
            INSERT INTO rollback_audits (control_id, executed_at, payload_json)
            VALUES (?, ?, ?)
            """,
            (
                receipt.control_id,
                receipt.executed_at.astimezone(UTC).isoformat(),
                receipt.model_dump_json(),
            ),
        )
        await conn.commit()

    async def list_rollback_audits(
        self,
        *,
        control_id: str | None = None,
        since: datetime | None = None,
    ) -> list[RollbackReceipt]:
        conn = await self._db.connect()
        since_iso = since.astimezone(UTC).isoformat() if since is not None else None
        async with conn.execute(
            """
            SELECT payload_json FROM rollback_audits
            WHERE (? IS NULL OR control_id = ?)
              AND (? IS NULL OR executed_at >= ?)
            ORDER BY executed_at ASC
            """,
            (control_id, control_id, since_iso, since_iso),
        ) as cur:
            rows = await cur.fetchall()
        return [RollbackReceipt.model_validate_json(str(r["payload_json"])) for r in rows]

    async def append_gate_decision(self, decision: GateDecision) -> None:
        conn = await self._db.connect()
        await conn.execute(
            """
            INSERT INTO gate_decisions (decision_id, feed_id, decided_at, payload_json)
            VALUES (?, ?, ?, ?)
            """,
            (
                decision.decision_id,
                decision.feed_id,
                decision.decided_at.astimezone(UTC).isoformat(),
                decision.model_dump_json(),
            ),
        )
        await conn.commit()

    async def list_gate_decisions(
        self,
        *,
        feed_id: str | None = None,
        limit: int = 100,
    ) -> list[GateDecision]:
        conn = await self._db.connect()
        if feed_id is None:
            sql = "SELECT payload_json FROM gate_decisions ORDER BY decided_at DESC LIMIT ?"
            params: tuple[object, ...] = (limit,)
        else:
            sql = (
                "SELECT payload_json FROM gate_decisions "
                "WHERE feed_id = ? ORDER BY decided_at DESC LIMIT ?"
            )
            params = (feed_id, limit)
        async with conn.execute(sql, params) as cur:
            rows = await cur.fetchall()
        return [GateDecision.model_validate_json(str(r["payload_json"])) for r in rows]

    async def close(self) -> None:
        await self._db.close()
