"""Shared async SQLite connection helper with WAL mode and busy_timeout."""

from __future__ import annotations

from pathlib import Path

import aiosqlite


class SharedSQLiteDatabase:
    """Manages an async SQLite connection shared by local graph, ledger, and gate-state stores."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._conn: aiosqlite.Connection | None = None
        self._closed = False

    @property
    def db_path(self) -> str:
        return self._db_path

    @property
    def is_closed(self) -> bool:
        return self._closed

    async def connect(self) -> aiosqlite.Connection:
        if self._conn is None:
            self._closed = False
            if self._db_path != ":memory:":
                Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
            conn = await aiosqlite.connect(self._db_path)
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA journal_mode=WAL;")
            await conn.execute("PRAGMA foreign_keys=ON;")
            await conn.execute("PRAGMA busy_timeout=5000;")
            await conn.commit()
            self._conn = conn
        return self._conn

    async def close(self) -> None:
        self._closed = True
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
