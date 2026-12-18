"""SQLiteFIFOFactQueue — causal per-ordering_key FIFO FactQueue backed by shared SQLite."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from uuid6 import uuid7
from wattle_ward_core.domain.facts import FactEnvelope, parse_fact
from wattle_ward_core.ports.facts import EnqueueReceipt, FactDeadLetter, LeasedFact

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(raw: str) -> datetime:
    return datetime.fromisoformat(raw).astimezone(UTC)


def _dedup_key(fact: FactEnvelope) -> str:
    if fact.external_delivery_id:
        return f"delivery:{fact.source_watcher}:{fact.external_delivery_id}"
    fact_hash = fact.fact_hash or fact.compute_fact_hash()
    return f"hash:{fact.ordering_key}:{fact_hash}"


class SQLiteFIFOFactQueue:
    """Partitioned causal FIFO FactQueue backed by SQLite WAL.

    Guarantees strict head-of-line FIFO exclusivity per `ordering_key`: at most one
    in-flight lease exists per `ordering_key`, and sequence N+1 cannot be leased
    until sequence N is acked or dead-lettered.
    """

    def __init__(self, db: SharedSQLiteDatabase) -> None:
        self._db = db
        self._lock = asyncio.Lock()

    async def initialize(self) -> None:
        conn = await self._db.connect()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fact_queue (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                fact_id TEXT NOT NULL UNIQUE,
                ordering_key TEXT NOT NULL,
                dedup_key TEXT NOT NULL UNIQUE,
                fact_hash TEXT NOT NULL,
                state TEXT NOT NULL,
                lease_id TEXT,
                leased_by TEXT,
                leased_until TEXT,
                attempt INTEGER NOT NULL DEFAULT 0,
                available_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_fact_queue_order_state
                ON fact_queue (ordering_key, state, seq);

            CREATE INDEX IF NOT EXISTS idx_fact_queue_lease
                ON fact_queue (lease_id);

            CREATE TABLE IF NOT EXISTS fact_dlq (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fact_id TEXT NOT NULL,
                ordering_key TEXT NOT NULL,
                reason TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                failed_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """
        )
        await conn.commit()

    async def enqueue(self, fact: FactEnvelope) -> EnqueueReceipt:
        stamped = fact if fact.fact_hash else fact.with_computed_hash()
        dedup_key = _dedup_key(stamped)
        now_iso = _iso(datetime.now(UTC))

        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                "SELECT seq, fact_id FROM fact_queue WHERE dedup_key = ?",
                (dedup_key,),
            ) as cursor:
                existing = await cursor.fetchone()
            if existing is not None:
                return EnqueueReceipt(
                    fact_id=str(existing["fact_id"]),
                    sequence_number=int(existing["seq"]),
                    ordering_key=stamped.ordering_key,
                    deduplicated=True,
                )

            cursor = await conn.execute(
                """
                INSERT INTO fact_queue (
                    fact_id, ordering_key, dedup_key, fact_hash, state,
                    attempt, available_at, created_at, payload_json
                )
                VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?)
                """,
                (
                    stamped.fact_id,
                    stamped.ordering_key,
                    dedup_key,
                    stamped.fact_hash,
                    now_iso,
                    now_iso,
                    stamped.model_dump_json(),
                ),
            )
            seq = int(cursor.lastrowid or 0)
            await conn.commit()
            return EnqueueReceipt(
                fact_id=stamped.fact_id,
                sequence_number=seq,
                ordering_key=stamped.ordering_key,
                deduplicated=False,
            )

    async def lease_next(
        self,
        *,
        consumer_id: str,
        max_items: int = 16,
        visibility_timeout_s: float = 30.0,
    ) -> list[LeasedFact]:
        if max_items <= 0:
            return []

        now = datetime.now(UTC)
        now_iso = _iso(now)
        leased_until = now + timedelta(seconds=visibility_timeout_s)
        leased_until_iso = _iso(leased_until)

        async with self._lock:
            conn = await self._db.connect()
            # Reclaim expired leases first
            await conn.execute(
                """
                UPDATE fact_queue
                SET state = 'pending', lease_id = NULL, leased_by = NULL, leased_until = NULL
                WHERE state = 'in_flight' AND leased_until IS NOT NULL AND leased_until <= ?
                """,
                (now_iso,),
            )

            # Identify ordering keys already holding an active in-flight lease
            async with conn.execute(
                "SELECT DISTINCT ordering_key FROM fact_queue WHERE state = 'in_flight'"
            ) as cursor:
                busy_keys = {str(row["ordering_key"]) for row in await cursor.fetchall()}

            # Head-of-line pending row per ordering_key (minimum seq among pending)
            async with conn.execute(
                """
                SELECT q.seq, q.ordering_key, q.attempt, q.available_at, q.payload_json
                FROM fact_queue q
                INNER JOIN (
                    SELECT ordering_key, MIN(seq) AS min_seq
                    FROM fact_queue
                    WHERE state = 'pending'
                    GROUP BY ordering_key
                ) head
                ON q.ordering_key = head.ordering_key AND q.seq = head.min_seq
                ORDER BY q.seq ASC
                """
            ) as cursor:
                head_rows = await cursor.fetchall()

            leased: list[LeasedFact] = []
            for row in head_rows:
                if len(leased) >= max_items:
                    break
                ordering_key = str(row["ordering_key"])
                if ordering_key in busy_keys:
                    continue
                if _parse_iso(str(row["available_at"])) > now:
                    # Head-of-line is backing off; partition stays causally paused
                    continue

                seq = int(row["seq"])
                next_attempt = int(row["attempt"]) + 1
                lease_id = str(uuid7())
                await conn.execute(
                    """
                    UPDATE fact_queue
                    SET state = 'in_flight',
                        lease_id = ?,
                        leased_by = ?,
                        leased_until = ?,
                        attempt = ?
                    WHERE seq = ?
                    """,
                    (lease_id, consumer_id, leased_until_iso, next_attempt, seq),
                )
                busy_keys.add(ordering_key)
                fact = parse_fact(str(row["payload_json"]))
                leased.append(
                    LeasedFact(
                        lease_id=lease_id,
                        sequence_number=seq,
                        ordering_key=ordering_key,
                        attempt=next_attempt,
                        leased_until=leased_until,
                        fact=fact,
                    )
                )

            await conn.commit()
            return leased

    async def ack(self, lease_id: str) -> None:
        async with self._lock:
            conn = await self._db.connect()
            await conn.execute(
                """
                UPDATE fact_queue
                SET state = 'acked', lease_id = NULL, leased_by = NULL, leased_until = NULL
                WHERE lease_id = ? AND state = 'in_flight'
                """,
                (lease_id,),
            )
            await conn.commit()

    async def nack(
        self,
        lease_id: str,
        *,
        reason: str,
        dead_letter: bool = False,
        retry_delay_s: float = 0.0,
    ) -> None:
        now = datetime.now(UTC)
        now_iso = _iso(now)
        next_available = _iso(now + timedelta(seconds=max(0.0, retry_delay_s)))

        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                """
                SELECT seq, fact_id, ordering_key, attempt, payload_json
                FROM fact_queue
                WHERE lease_id = ? AND state = 'in_flight'
                """,
                (lease_id,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                return

            if dead_letter:
                await conn.execute(
                    """
                    UPDATE fact_queue
                    SET state = 'dlq', lease_id = NULL, leased_by = NULL, leased_until = NULL
                    WHERE seq = ?
                    """,
                    (int(row["seq"]),),
                )
                await conn.execute(
                    """
                    INSERT INTO fact_dlq (
                        fact_id, ordering_key, reason, attempts, failed_at, payload_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(row["fact_id"]),
                        str(row["ordering_key"]),
                        reason,
                        int(row["attempt"]),
                        now_iso,
                        str(row["payload_json"]),
                    ),
                )
            else:
                await conn.execute(
                    """
                    UPDATE fact_queue
                    SET state = 'pending',
                        lease_id = NULL,
                        leased_by = NULL,
                        leased_until = NULL,
                        available_at = ?
                    WHERE seq = ?
                    """,
                    (next_available, int(row["seq"])),
                )
            await conn.commit()

    async def list_dead_letters(self, limit: int = 100) -> list[FactDeadLetter]:
        conn = await self._db.connect()
        async with conn.execute(
            """
            SELECT reason, attempts, failed_at, payload_json
            FROM fact_dlq
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [
            FactDeadLetter(
                fact=parse_fact(str(row["payload_json"])),
                reason=str(row["reason"]),
                attempts=int(row["attempts"]),
                failed_at=_parse_iso(str(row["failed_at"])),
            )
            for row in rows
        ]

    async def depth(self) -> dict[str, int]:
        conn = await self._db.connect()
        counts: dict[str, int] = {
            "pending": 0,
            "in_flight": 0,
            "acked": 0,
            "dead_lettered": 0,
        }
        async with conn.execute(
            "SELECT state, COUNT(*) AS cnt FROM fact_queue GROUP BY state"
        ) as cursor:
            for row in await cursor.fetchall():
                st = str(row["state"])
                cnt = int(row["cnt"])
                if st == "dlq":
                    counts["dead_lettered"] = cnt
                elif st in counts:
                    counts[st] = cnt
        return counts

    async def close(self) -> None:
        await self._db.close()
