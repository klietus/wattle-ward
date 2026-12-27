"""SQLiteAgentTaskQueue — durable local AgentTaskQueue & WorkflowRunRecord store (SQLite WAL)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import uuid6
from wattle_ward_core.domain.agent_tasks import (
    AgentTaskEnvelope,
    AgentTaskHeartbeatResponse,
    WorkflowRunRecord,
)
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    WorkflowRunStatus,
)
from wattle_ward_core.domain.errors import NodeNotFoundError, WattleWardError

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase

_ACTIVE_LEASE_STATUSES = (AgentTaskStatus.CLAIMED.value, AgentTaskStatus.RUNNING.value)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    return datetime.fromisoformat(raw).astimezone(UTC)


class SQLiteAgentTaskQueue:
    """Durable SQLite WAL adapter implementing `AgentTaskQueue` + workflow run status persistence."""

    def __init__(self, db: SharedSQLiteDatabase) -> None:
        self._db = db
        self._lock = asyncio.Lock()

    async def initialize(self) -> None:
        conn = await self._db.connect()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS agent_tasks (
                task_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                task_kind TEXT NOT NULL,
                subject_node_id TEXT NOT NULL,
                concurrency_group TEXT NOT NULL,
                idempotency_key TEXT,
                status TEXT NOT NULL,
                attempt INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                claimed_by TEXT,
                lease_id TEXT,
                leased_until TEXT,
                cancel_requested INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_tasks_idem
                ON agent_tasks(idempotency_key)
                WHERE idempotency_key IS NOT NULL AND idempotency_key != '';
            CREATE INDEX IF NOT EXISTS idx_agent_tasks_status_kind
                ON agent_tasks(status, task_kind, created_at);
            CREATE INDEX IF NOT EXISTS idx_agent_tasks_group
                ON agent_tasks(concurrency_group, status);
            CREATE INDEX IF NOT EXISTS idx_agent_tasks_run
                ON agent_tasks(run_id);

            CREATE TABLE IF NOT EXISTS workflow_runs (
                run_id TEXT PRIMARY KEY,
                workflow_name TEXT NOT NULL,
                subject_node_id TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_workflow_runs_subject
                ON workflow_runs(subject_node_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_workflow_runs_status
                ON workflow_runs(status, updated_at DESC);
            """
        )
        await conn.commit()

    async def close(self) -> None:
        await self._db.close()

    async def _save_task_locked(self, task: AgentTaskEnvelope) -> None:
        conn = await self._db.connect()
        await conn.execute(
            """
            INSERT INTO agent_tasks (
                task_id, run_id, task_kind, subject_node_id, concurrency_group,
                idempotency_key, status, attempt, max_attempts, claimed_by,
                lease_id, leased_until, cancel_requested, created_at, updated_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                status = excluded.status,
                attempt = excluded.attempt,
                claimed_by = excluded.claimed_by,
                lease_id = excluded.lease_id,
                leased_until = excluded.leased_until,
                cancel_requested = excluded.cancel_requested,
                updated_at = excluded.updated_at,
                payload_json = excluded.payload_json
            """,
            (
                task.task_id,
                task.run_id,
                task.task_kind.value,
                task.subject_node_id,
                task.concurrency_group,
                task.idempotency_key or None,
                task.status.value,
                task.attempt,
                task.max_attempts,
                task.claimed_by,
                task.lease_id,
                _iso(task.leased_until) if task.leased_until else None,
                1 if task.cancel_requested else 0,
                _iso(task.created_at),
                _iso(task.updated_at),
                task.model_dump_json(),
            ),
        )
        await conn.commit()

    async def enqueue_task(self, task: AgentTaskEnvelope) -> tuple[AgentTaskEnvelope, bool]:
        async with self._lock:
            conn = await self._db.connect()
            if task.idempotency_key:
                async with conn.execute(
                    "SELECT payload_json FROM agent_tasks WHERE idempotency_key = ?",
                    (task.idempotency_key,),
                ) as cursor:
                    row = await cursor.fetchone()
                if row is not None:
                    return AgentTaskEnvelope.model_validate_json(str(row["payload_json"])), True
            await self._save_task_locked(task)
            return task, False

    async def get_task(self, task_id: str) -> AgentTaskEnvelope | None:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT payload_json FROM agent_tasks WHERE task_id = ?", (task_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return AgentTaskEnvelope.model_validate_json(str(row["payload_json"])) if row else None

    async def list_tasks(
        self,
        *,
        status: AgentTaskStatus | None = None,
        task_kind: AgentTaskKind | None = None,
        subject_node_id: str | None = None,
        run_id: str | None = None,
        limit: int = 100,
    ) -> list[AgentTaskEnvelope]:
        conn = await self._db.connect()
        async with conn.execute(
            """
            SELECT payload_json FROM agent_tasks
            WHERE (? IS NULL OR status = ?)
              AND (? IS NULL OR task_kind = ?)
              AND (? IS NULL OR subject_node_id = ?)
              AND (? IS NULL OR run_id = ?)
            ORDER BY created_at DESC LIMIT ?
            """,
            (
                status.value if status is not None else None,
                status.value if status is not None else None,
                task_kind.value if task_kind is not None else None,
                task_kind.value if task_kind is not None else None,
                subject_node_id,
                subject_node_id,
                run_id,
                run_id,
                max(1, limit),
            ),
        ) as cursor:
            rows = await cursor.fetchall()
        return [AgentTaskEnvelope.model_validate_json(str(r["payload_json"])) for r in rows]

    async def claim_next(
        self,
        *,
        agent_id: str,
        task_kinds: list[AgentTaskKind] | None = None,
        lease_seconds: float = 120.0,
        max_items: int = 1,
        max_in_flight_per_group: int = 1,
        now: datetime | None = None,
    ) -> list[AgentTaskEnvelope]:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        lease_until = current + timedelta(seconds=max(5.0, lease_seconds))
        cap = max(1, max_in_flight_per_group)
        wanted_kinds = {k.value for k in task_kinds} if task_kinds else None

        async with self._lock:
            conn = await self._db.connect()
            # Count active (non-expired) in-flight leases per concurrency_group
            async with conn.execute(
                "SELECT concurrency_group, leased_until FROM agent_tasks WHERE status IN (?, ?)",
                _ACTIVE_LEASE_STATUSES,
            ) as cursor:
                active_rows = await cursor.fetchall()
            in_flight_by_group: dict[str, int] = {}
            for r in active_rows:
                exp = _parse_iso(r["leased_until"])
                if exp is None or exp > current:
                    grp = str(r["concurrency_group"])
                    in_flight_by_group[grp] = in_flight_by_group.get(grp, 0) + 1

            async with conn.execute(
                "SELECT payload_json FROM agent_tasks WHERE status = ? ORDER BY created_at ASC",
                (AgentTaskStatus.PENDING.value,),
            ) as cursor:
                pending_rows = await cursor.fetchall()

            claimed: list[AgentTaskEnvelope] = []
            for r in pending_rows:
                if len(claimed) >= max_items:
                    break
                candidate = AgentTaskEnvelope.model_validate_json(str(r["payload_json"]))
                if wanted_kinds is not None and candidate.task_kind.value not in wanted_kinds:
                    continue
                if candidate.deadline_at is not None and candidate.deadline_at <= current:
                    expired = candidate.model_copy(
                        update={
                            "status": AgentTaskStatus.EXPIRED,
                            "error_reason": "deadline_exceeded",
                            "updated_at": current,
                        }
                    )
                    await self._save_task_locked(expired)
                    continue
                grp_count = in_flight_by_group.get(candidate.concurrency_group, 0)
                if grp_count >= cap:
                    continue
                updated = candidate.model_copy(
                    update={
                        "status": AgentTaskStatus.CLAIMED,
                        "attempt": candidate.attempt + 1,
                        "claimed_by": agent_id,
                        "lease_id": f"lease-{uuid6.uuid7()}",
                        "leased_until": lease_until,
                        "last_heartbeat_at": current,
                        "updated_at": current,
                    }
                )
                await self._save_task_locked(updated)
                in_flight_by_group[candidate.concurrency_group] = grp_count + 1
                claimed.append(updated)
            return claimed

    async def heartbeat(
        self,
        *,
        task_id: str,
        lease_id: str,
        agent_id: str,
        extend_lease_s: float = 60.0,
        progress_message: str = "",
        progress_pct: float | None = None,
        now: datetime | None = None,
    ) -> AgentTaskHeartbeatResponse:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock:
            task = await self.get_task(task_id)
            if task is None:
                raise NodeNotFoundError(f"Agent task '{task_id}' not found")
            if task.lease_id != lease_id or task.claimed_by != agent_id:
                raise WattleWardError(
                    f"Lease mismatch for task '{task_id}' (agent '{agent_id}', lease '{lease_id}')"
                )
            if task.status not in {AgentTaskStatus.CLAIMED, AgentTaskStatus.RUNNING}:
                return AgentTaskHeartbeatResponse(
                    task_id=task.task_id,
                    lease_id=lease_id,
                    status=task.status,
                    leased_until=task.leased_until,
                    cancel_requested=task.cancel_requested
                    or task.status == AgentTaskStatus.CANCELLED,
                    cancel_reason=task.cancel_reason,
                )
            new_expiry = current + timedelta(seconds=max(5.0, extend_lease_s))
            updated = task.model_copy(
                update={
                    "status": AgentTaskStatus.RUNNING,
                    "leased_until": new_expiry,
                    "last_heartbeat_at": current,
                    "progress_message": progress_message or task.progress_message,
                    "progress_pct": (
                        max(0.0, min(100.0, progress_pct))
                        if progress_pct is not None
                        else task.progress_pct
                    ),
                    "updated_at": current,
                }
            )
            await self._save_task_locked(updated)
            return AgentTaskHeartbeatResponse(
                task_id=updated.task_id,
                lease_id=lease_id,
                status=updated.status,
                leased_until=updated.leased_until,
                cancel_requested=updated.cancel_requested,
                cancel_reason=updated.cancel_reason,
            )

    async def mark_reported(
        self,
        *,
        task_id: str,
        result_artifact_ref: str,
        result_status: str,
        status: AgentTaskStatus = AgentTaskStatus.REPORTED,
        error_reason: str = "",
        now: datetime | None = None,
    ) -> AgentTaskEnvelope:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock:
            task = await self.get_task(task_id)
            if task is None:
                raise NodeNotFoundError(f"Agent task '{task_id}' not found")
            updated = task.model_copy(
                update={
                    "status": status,
                    "result_artifact_ref": result_artifact_ref,
                    "result_status": result_status,
                    "error_reason": error_reason,
                    "leased_until": None,
                    "progress_pct": 100.0
                    if status == AgentTaskStatus.REPORTED
                    else task.progress_pct,
                    "updated_at": current,
                }
            )
            await self._save_task_locked(updated)
            return updated

    async def update_task_status(
        self,
        *,
        task_id: str,
        status: AgentTaskStatus,
        error_reason: str = "",
        now: datetime | None = None,
    ) -> AgentTaskEnvelope:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock:
            task = await self.get_task(task_id)
            if task is None:
                raise NodeNotFoundError(f"Agent task '{task_id}' not found")
            updated = task.model_copy(
                update={
                    "status": status,
                    "error_reason": error_reason or task.error_reason,
                    "leased_until": None,
                    "updated_at": current,
                }
            )
            await self._save_task_locked(updated)
            return updated

    async def request_cancel(
        self,
        *,
        task_id: str,
        reason: str,
        now: datetime | None = None,
    ) -> AgentTaskEnvelope:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock:
            task = await self.get_task(task_id)
            if task is None:
                raise NodeNotFoundError(f"Agent task '{task_id}' not found")
            if task.status == AgentTaskStatus.PENDING:
                updated = task.model_copy(
                    update={
                        "status": AgentTaskStatus.CANCELLED,
                        "cancel_requested": True,
                        "cancel_reason": reason,
                        "updated_at": current,
                    }
                )
            else:
                updated = task.model_copy(
                    update={
                        "cancel_requested": True,
                        "cancel_reason": reason,
                        "updated_at": current,
                    }
                )
            await self._save_task_locked(updated)
            return updated

    async def reap_expired(self, *, now: datetime | None = None) -> list[AgentTaskEnvelope]:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        reaped: list[AgentTaskEnvelope] = []
        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                "SELECT payload_json FROM agent_tasks WHERE status IN (?, ?)",
                _ACTIVE_LEASE_STATUSES,
            ) as cursor:
                rows = await cursor.fetchall()
            for r in rows:
                task = AgentTaskEnvelope.model_validate_json(str(r["payload_json"]))
                if task.leased_until is not None and task.leased_until <= current:
                    if task.attempt < task.max_attempts and not task.cancel_requested:
                        updated = task.model_copy(
                            update={
                                "status": AgentTaskStatus.PENDING,
                                "claimed_by": None,
                                "lease_id": None,
                                "leased_until": None,
                                "error_reason": "lease_expired_requeued",
                                "updated_at": current,
                            }
                        )
                    else:
                        final_status = (
                            AgentTaskStatus.CANCELLED
                            if task.cancel_requested
                            else AgentTaskStatus.EXPIRED
                        )
                        updated = task.model_copy(
                            update={
                                "status": final_status,
                                "claimed_by": None,
                                "lease_id": None,
                                "leased_until": None,
                                "error_reason": (
                                    task.cancel_reason or "lease_expired_max_attempts_exhausted"
                                ),
                                "updated_at": current,
                            }
                        )
                    await self._save_task_locked(updated)
                    reaped.append(updated)
        return reaped

    async def queue_depth(self) -> dict[str, int]:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM agent_tasks GROUP BY status"
        ) as cursor:
            rows = await cursor.fetchall()
        counts = {s.value: 0 for s in AgentTaskStatus}
        for r in rows:
            counts[str(r["status"])] = int(r["cnt"])
        return counts

    async def upsert_workflow_run(self, run: WorkflowRunRecord) -> WorkflowRunRecord:
        async with self._lock:
            conn = await self._db.connect()
            await conn.execute(
                """
                INSERT INTO workflow_runs (
                    run_id, workflow_name, subject_node_id, status,
                    started_at, updated_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (
                    run.run_id,
                    run.workflow_name,
                    run.subject_node_id,
                    run.status.value,
                    _iso(run.started_at),
                    _iso(run.updated_at),
                    run.model_dump_json(),
                ),
            )
            await conn.commit()
            return run

    async def get_workflow_run(self, run_id: str) -> WorkflowRunRecord | None:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT payload_json FROM workflow_runs WHERE run_id = ?", (run_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return WorkflowRunRecord.model_validate_json(str(row["payload_json"])) if row else None

    async def list_workflow_runs(
        self,
        *,
        subject_node_id: str | None = None,
        workflow_name: str | None = None,
        status: WorkflowRunStatus | None = None,
        limit: int = 100,
    ) -> list[WorkflowRunRecord]:
        conn = await self._db.connect()
        async with conn.execute(
            """
            SELECT payload_json FROM workflow_runs
            WHERE (? IS NULL OR subject_node_id = ?)
              AND (? IS NULL OR workflow_name = ?)
              AND (? IS NULL OR status = ?)
            ORDER BY started_at DESC LIMIT ?
            """,
            (
                subject_node_id,
                subject_node_id,
                workflow_name,
                workflow_name,
                status.value if status is not None else None,
                status.value if status is not None else None,
                max(1, limit),
            ),
        ) as cursor:
            rows = await cursor.fetchall()
        return [WorkflowRunRecord.model_validate_json(str(r["payload_json"])) for r in rows]
