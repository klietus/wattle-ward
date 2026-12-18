"""SQLiteSchedulerLeaseStore — distributed fenced-lease store backed by shared SQLite WAL."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from wattle_ward_core.ports.scheduler import SchedulerLease

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(raw: str) -> datetime:
    return datetime.fromisoformat(raw).astimezone(UTC)


class SQLiteSchedulerLeaseStore:
    """Atomic fenced-lease store for coordinating scheduled jobs across worker processes."""

    def __init__(self, db: SharedSQLiteDatabase) -> None:
        self._db = db
        self._lock = asyncio.Lock()

    async def initialize(self) -> None:
        conn = await self._db.connect()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scheduler_leases (
                job_id TEXT PRIMARY KEY,
                holder_id TEXT NOT NULL,
                fence_token INTEGER NOT NULL DEFAULT 0,
                acquired_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            """
        )
        await conn.commit()

    async def acquire_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        expires = current + timedelta(seconds=max(1.0, ttl_seconds))

        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                "SELECT holder_id, fence_token, expires_at FROM scheduler_leases WHERE job_id = ?",
                (job_id,),
            ) as cursor:
                row = await cursor.fetchone()

            if row is not None:
                existing_exp = _parse_iso(str(row["expires_at"]))
                existing_holder = str(row["holder_id"])
                if existing_exp > current and existing_holder != holder_id:
                    return None
                next_fence = int(row["fence_token"]) + 1
                await conn.execute(
                    """
                    UPDATE scheduler_leases
                    SET holder_id = ?, fence_token = ?, acquired_at = ?, expires_at = ?
                    WHERE job_id = ?
                    """,
                    (holder_id, next_fence, _iso(current), _iso(expires), job_id),
                )
            else:
                next_fence = 1
                await conn.execute(
                    """
                    INSERT INTO scheduler_leases (
                        job_id, holder_id, fence_token, acquired_at, expires_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (job_id, holder_id, next_fence, _iso(current), _iso(expires)),
                )
            await conn.commit()
            return SchedulerLease(
                job_id=job_id,
                holder_id=holder_id,
                fence_token=next_fence,
                acquired_at=current,
                expires_at=expires,
            )

    async def renew_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        expires = current + timedelta(seconds=max(1.0, ttl_seconds))

        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                """
                SELECT holder_id, fence_token, acquired_at
                FROM scheduler_leases
                WHERE job_id = ?
                """,
                (job_id,),
            ) as cursor:
                row = await cursor.fetchone()

            if row is None:
                return None
            if str(row["holder_id"]) != holder_id or int(row["fence_token"]) != fence_token:
                return None

            await conn.execute(
                "UPDATE scheduler_leases SET expires_at = ? WHERE job_id = ?",
                (_iso(expires), job_id),
            )
            await conn.commit()
            return SchedulerLease(
                job_id=job_id,
                holder_id=holder_id,
                fence_token=fence_token,
                acquired_at=_parse_iso(str(row["acquired_at"])),
                expires_at=expires,
            )

    async def release_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
    ) -> bool:
        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                "SELECT holder_id, fence_token FROM scheduler_leases WHERE job_id = ?",
                (job_id,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                return False
            if str(row["holder_id"]) != holder_id or int(row["fence_token"]) != fence_token:
                return False
            # Expire immediately while preserving monotonic fence_token for the next acquirer!
            expired_iso = _iso(datetime(1970, 1, 1, tzinfo=UTC))
            await conn.execute(
                "UPDATE scheduler_leases SET expires_at = ? WHERE job_id = ?",
                (expired_iso, job_id),
            )
            await conn.commit()
            return True

    async def get_lease(self, job_id: str) -> SchedulerLease | None:
        conn = await self._db.connect()
        async with conn.execute(
            """
            SELECT job_id, holder_id, fence_token, acquired_at, expires_at
            FROM scheduler_leases
            WHERE job_id = ?
            """,
            (job_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return SchedulerLease(
            job_id=str(row["job_id"]),
            holder_id=str(row["holder_id"]),
            fence_token=int(row["fence_token"]),
            acquired_at=_parse_iso(str(row["acquired_at"])),
            expires_at=_parse_iso(str(row["expires_at"])),
        )

    async def list_leases(self) -> list[SchedulerLease]:
        conn = await self._db.connect()
        async with conn.execute(
            """
            SELECT job_id, holder_id, fence_token, acquired_at, expires_at
            FROM scheduler_leases
            ORDER BY job_id ASC
            """
        ) as cursor:
            rows = await cursor.fetchall()
        return [
            SchedulerLease(
                job_id=str(row["job_id"]),
                holder_id=str(row["holder_id"]),
                fence_token=int(row["fence_token"]),
                acquired_at=_parse_iso(str(row["acquired_at"])),
                expires_at=_parse_iso(str(row["expires_at"])),
            )
            for row in rows
        ]

    async def close(self) -> None:
        await self._db.close()
