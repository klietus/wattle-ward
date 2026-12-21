"""SQLiteGateStateStore — local GateStateStore for semantic dedup, debounce, and gate metrics."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from wattle_ward_core.domain.ingestion import DebounceBucket, GateMetricsSnapshot

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase

_METRIC_UPDATE_SQL: dict[str, str] = {
    "total": "UPDATE gate_metrics SET total = total + ? WHERE feed_id = ?",
    "routed": "UPDATE gate_metrics SET routed = routed + ? WHERE feed_id = ?",
    "coalesced": "UPDATE gate_metrics SET coalesced = coalesced + ? WHERE feed_id = ?",
    "dropped_duplicate": "UPDATE gate_metrics SET dropped_duplicate = dropped_duplicate + ? WHERE feed_id = ?",
    "dropped_calibrated": "UPDATE gate_metrics SET dropped_calibrated = dropped_calibrated + ? WHERE feed_id = ?",
    "deferred": "UPDATE gate_metrics SET deferred = deferred + ? WHERE feed_id = ?",
    "rejected": "UPDATE gate_metrics SET rejected = rejected + ? WHERE feed_id = ?",
    "escalated": "UPDATE gate_metrics SET escalated = escalated + ? WHERE feed_id = ?",
    "bypassed": "UPDATE gate_metrics SET bypassed = bypassed + ? WHERE feed_id = ?",
    "model_fallback_count": "UPDATE gate_metrics SET model_fallback_count = model_fallback_count + ? WHERE feed_id = ?",
}


class SQLiteGateStateStore:
    """SQLite-backed state store for per-feed debounce buckets, semantic dedup TTLs, and metrics."""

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
            CREATE TABLE IF NOT EXISTS gate_semantic_dedup (
                feed_id TEXT NOT NULL,
                entity_key TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (feed_id, entity_key, payload_hash)
            );

            CREATE TABLE IF NOT EXISTS gate_debounce_buckets (
                feed_id TEXT NOT NULL,
                entity_key TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                due_at TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                latest_delivery_id TEXT NOT NULL,
                merged_payload_json TEXT NOT NULL,
                PRIMARY KEY (feed_id, entity_key)
            );
            CREATE INDEX IF NOT EXISTS idx_debounce_due ON gate_debounce_buckets(due_at);

            CREATE TABLE IF NOT EXISTS gate_metrics (
                feed_id TEXT PRIMARY KEY,
                total INTEGER NOT NULL DEFAULT 0,
                routed INTEGER NOT NULL DEFAULT 0,
                coalesced INTEGER NOT NULL DEFAULT 0,
                dropped_duplicate INTEGER NOT NULL DEFAULT 0,
                dropped_calibrated INTEGER NOT NULL DEFAULT 0,
                deferred INTEGER NOT NULL DEFAULT 0,
                rejected INTEGER NOT NULL DEFAULT 0,
                escalated INTEGER NOT NULL DEFAULT 0,
                bypassed INTEGER NOT NULL DEFAULT 0,
                model_fallback_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS circuit_breaker_breaches (
                control_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL
            );
            """
        )
        await conn.commit()

    async def check_and_record_semantic_dedup(
        self,
        *,
        feed_id: str,
        entity_key: str,
        payload_hash: str,
        now: datetime,
        ttl_seconds: int,
    ) -> bool:
        conn = await self._db.connect()
        now_utc = now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)
        expires_at = now_utc + timedelta(seconds=ttl_seconds)

        async with conn.execute(
            """
            SELECT expires_at FROM gate_semantic_dedup
            WHERE feed_id = ? AND entity_key = ? AND payload_hash = ?
            """,
            (feed_id, entity_key, payload_hash),
        ) as cur:
            row = await cur.fetchone()

        if row is not None:
            existing_exp = datetime.fromisoformat(str(row["expires_at"]))
            if existing_exp > now_utc:
                return False

        await conn.execute(
            """
            INSERT INTO gate_semantic_dedup (feed_id, entity_key, payload_hash, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(feed_id, entity_key, payload_hash) DO UPDATE SET
                expires_at = excluded.expires_at
            """,
            (feed_id, entity_key, payload_hash, expires_at.isoformat()),
        )
        await conn.commit()
        return True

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
        conn = await self._db.connect()
        now_utc = now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)

        async with conn.execute(
            """
            SELECT * FROM gate_debounce_buckets
            WHERE feed_id = ? AND entity_key = ?
            """,
            (feed_id, entity_key),
        ) as cur:
            row = await cur.fetchone()

        if row is None:
            first_seen = now_utc
            due_at = now_utc + timedelta(milliseconds=window_ms)
            event_count = 1
            merged_payload = dict(payload)
        else:
            first_seen = datetime.fromisoformat(str(row["first_seen_at"]))
            max_deadline = first_seen + timedelta(milliseconds=max_wait_ms)
            sliding_due = now_utc + timedelta(milliseconds=window_ms)
            due_at = min(sliding_due, max_deadline)
            event_count = int(row["event_count"]) + 1
            merged_payload = json.loads(str(row["merged_payload_json"]))
            merged_payload.update(payload)

        await conn.execute(
            """
            INSERT INTO gate_debounce_buckets (
                feed_id, entity_key, first_seen_at, last_seen_at,
                due_at, event_count, latest_delivery_id, merged_payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed_id, entity_key) DO UPDATE SET
                last_seen_at = excluded.last_seen_at,
                due_at = excluded.due_at,
                event_count = excluded.event_count,
                latest_delivery_id = excluded.latest_delivery_id,
                merged_payload_json = excluded.merged_payload_json
            """,
            (
                feed_id,
                entity_key,
                first_seen.isoformat(),
                now_utc.isoformat(),
                due_at.isoformat(),
                event_count,
                delivery_id,
                json.dumps(merged_payload, sort_keys=True),
            ),
        )
        await conn.commit()

        return DebounceBucket(
            feed_id=feed_id,
            entity_key=entity_key,
            first_seen_at=first_seen,
            last_seen_at=now_utc,
            due_at=due_at,
            event_count=event_count,
            latest_delivery_id=delivery_id,
            merged_payload=merged_payload,
        )

    async def pop_due_debounce_buckets(
        self,
        *,
        now: datetime,
        feed_id: str | None = None,
    ) -> list[DebounceBucket]:
        conn = await self._db.connect()
        now_utc = now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)

        if feed_id is None:
            sql = "SELECT * FROM gate_debounce_buckets WHERE due_at <= ? ORDER BY due_at ASC"
            params: tuple[str, ...] = (now_utc.isoformat(),)
        else:
            sql = (
                "SELECT * FROM gate_debounce_buckets "
                "WHERE feed_id = ? AND due_at <= ? ORDER BY due_at ASC"
            )
            params = (feed_id, now_utc.isoformat())

        async with conn.execute(sql, params) as cur:
            rows = await cur.fetchall()

        buckets: list[DebounceBucket] = []
        for r in rows:
            buckets.append(
                DebounceBucket(
                    feed_id=str(r["feed_id"]),
                    entity_key=str(r["entity_key"]),
                    first_seen_at=datetime.fromisoformat(str(r["first_seen_at"])),
                    last_seen_at=datetime.fromisoformat(str(r["last_seen_at"])),
                    due_at=datetime.fromisoformat(str(r["due_at"])),
                    event_count=int(r["event_count"]),
                    latest_delivery_id=str(r["latest_delivery_id"]),
                    merged_payload=json.loads(str(r["merged_payload_json"])),
                )
            )
            await conn.execute(
                "DELETE FROM gate_debounce_buckets WHERE feed_id = ? AND entity_key = ?",
                (str(r["feed_id"]), str(r["entity_key"])),
            )
        await conn.commit()
        return buckets

    async def increment_metric(self, feed_id: str, counter_name: str, delta: int = 1) -> None:
        update_sql = _METRIC_UPDATE_SQL.get(counter_name)
        if update_sql is None:
            raise ValueError(f"Unknown gate metric counter '{counter_name}'")
        conn = await self._db.connect()
        await conn.execute(
            "INSERT OR IGNORE INTO gate_metrics (feed_id) VALUES (?)",
            (feed_id,),
        )
        await conn.execute(update_sql, (delta, feed_id))
        await conn.commit()

    async def get_metrics(self, feed_id: str) -> GateMetricsSnapshot:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT * FROM gate_metrics WHERE feed_id = ?",
            (feed_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return GateMetricsSnapshot(feed_id=feed_id)
        return GateMetricsSnapshot(
            feed_id=str(row["feed_id"]),
            total=int(row["total"]),
            routed=int(row["routed"]),
            coalesced=int(row["coalesced"]),
            dropped_duplicate=int(row["dropped_duplicate"]),
            dropped_calibrated=int(row["dropped_calibrated"]),
            deferred=int(row["deferred"]),
            rejected=int(row["rejected"]),
            escalated=int(row["escalated"]),
            bypassed=int(row["bypassed"]),
            model_fallback_count=int(row["model_fallback_count"]),
        )

    async def list_all_metrics(self) -> list[GateMetricsSnapshot]:
        conn = await self._db.connect()
        async with conn.execute("SELECT * FROM gate_metrics ORDER BY feed_id ASC") as cur:
            rows = await cur.fetchall()
        return [
            GateMetricsSnapshot(
                feed_id=str(r["feed_id"]),
                total=int(r["total"]),
                routed=int(r["routed"]),
                coalesced=int(r["coalesced"]),
                dropped_duplicate=int(r["dropped_duplicate"]),
                dropped_calibrated=int(r["dropped_calibrated"]),
                deferred=int(r["deferred"]),
                rejected=int(r["rejected"]),
                escalated=int(r["escalated"]),
                bypassed=int(r["bypassed"]),
                model_fallback_count=int(r["model_fallback_count"]),
            )
            for r in rows
        ]

    async def get_breach_start(self, control_id: str) -> datetime | None:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT started_at FROM circuit_breaker_breaches WHERE control_id = ?",
            (control_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return datetime.fromisoformat(str(row["started_at"]))

    async def set_breach_start(self, control_id: str, started_at: datetime) -> None:
        conn = await self._db.connect()
        ts = started_at.astimezone(UTC) if started_at.tzinfo else started_at.replace(tzinfo=UTC)
        await conn.execute(
            """
            INSERT INTO circuit_breaker_breaches (control_id, started_at)
            VALUES (?, ?)
            ON CONFLICT(control_id) DO UPDATE SET started_at = excluded.started_at
            """,
            (control_id, ts.isoformat()),
        )
        await conn.commit()

    async def clear_breach_start(self, control_id: str) -> None:
        conn = await self._db.connect()
        await conn.execute(
            "DELETE FROM circuit_breaker_breaches WHERE control_id = ?",
            (control_id,),
        )
        await conn.commit()

    async def close(self) -> None:
        await self._db.close()
