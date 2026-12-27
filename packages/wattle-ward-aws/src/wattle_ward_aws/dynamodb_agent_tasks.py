"""DynamoDBAgentTaskQueue — AWS DynamoDB durable AgentTaskQueue & WorkflowRunRecord adapter."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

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

from wattle_ward_aws._sdk import require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig

_TASK_PK_PREFIX = "TASK#"
_RUN_PK_PREFIX = "RUN#"


class DynamoDBAgentTaskQueue:
    """Durable agent task queue & workflow run store backed by Amazon DynamoDB."""

    def __init__(self, config: AWSAdapterConfig, *, client: Any | None = None) -> None:
        self._config = config
        self._client = client
        self._lock = asyncio.Lock()

    def _ddb(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "dynamodb",
                region=self._config.region,
                adapter_name="DynamoDBAgentTaskQueue",
            )
        return self._client

    async def initialize(self) -> None:
        await asyncio.to_thread(self._ddb)

    async def close(self) -> None:
        return None

    def _scan_prefix_sync(self, prefix: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        kwargs: dict[str, Any] = {"TableName": self._config.dynamodb_agent_tasks_table}
        while True:
            resp: dict[str, Any] = self._ddb().scan(**kwargs)
            for item in resp.get("Items", []):
                pk = str(item.get("pk", {}).get("S", ""))
                if pk.startswith(prefix):
                    items.append(item)
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            kwargs["ExclusiveStartKey"] = last_key
        return items

    def _put_task_sync(self, task: AgentTaskEnvelope) -> None:
        self._ddb().put_item(
            TableName=self._config.dynamodb_agent_tasks_table,
            Item={
                "pk": {"S": f"{_TASK_PK_PREFIX}{task.task_id}"},
                "sk": {"S": "META"},
                "status": {"S": task.status.value},
                "task_kind": {"S": task.task_kind.value},
                "concurrency_group": {"S": task.concurrency_group},
                "idempotency_key": {"S": task.idempotency_key},
                "payload_json": {"S": task.model_dump_json()},
            },
        )

    def _get_task_sync(self, task_id: str) -> AgentTaskEnvelope | None:
        resp: dict[str, Any] = self._ddb().get_item(
            TableName=self._config.dynamodb_agent_tasks_table,
            Key={"pk": {"S": f"{_TASK_PK_PREFIX}{task_id}"}, "sk": {"S": "META"}},
        )
        item = resp.get("Item")
        if not item:
            return None
        return AgentTaskEnvelope.model_validate_json(str(item["payload_json"]["S"]))

    def _all_tasks_sync(self) -> list[AgentTaskEnvelope]:
        return [
            AgentTaskEnvelope.model_validate_json(str(it["payload_json"]["S"]))
            for it in self._scan_prefix_sync(_TASK_PK_PREFIX)
        ]

    async def enqueue_task(self, task: AgentTaskEnvelope) -> tuple[AgentTaskEnvelope, bool]:
        async with self._lock:
            if task.idempotency_key:
                existing = await asyncio.to_thread(self._all_tasks_sync)
                for item in existing:
                    if item.idempotency_key == task.idempotency_key:
                        return item, True
            await asyncio.to_thread(self._put_task_sync, task)
            return task, False

    async def get_task(self, task_id: str) -> AgentTaskEnvelope | None:
        return await asyncio.to_thread(self._get_task_sync, task_id)

    async def list_tasks(
        self,
        *,
        status: AgentTaskStatus | None = None,
        task_kind: AgentTaskKind | None = None,
        subject_node_id: str | None = None,
        run_id: str | None = None,
        limit: int = 100,
    ) -> list[AgentTaskEnvelope]:
        tasks = await asyncio.to_thread(self._all_tasks_sync)
        filtered = [
            t
            for t in tasks
            if (status is None or t.status == status)
            and (task_kind is None or t.task_kind == task_kind)
            and (subject_node_id is None or t.subject_node_id == subject_node_id)
            and (run_id is None or t.run_id == run_id)
        ]
        filtered.sort(key=lambda t: t.created_at, reverse=True)
        return filtered[: max(1, limit)]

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
        wanted = set(task_kinds) if task_kinds else None

        async with self._lock:
            all_tasks = await asyncio.to_thread(self._all_tasks_sync)
            in_flight: dict[str, int] = {}
            for t in all_tasks:
                if t.status in {AgentTaskStatus.CLAIMED, AgentTaskStatus.RUNNING} and (
                    t.leased_until is None or t.leased_until > current
                ):
                    in_flight[t.concurrency_group] = in_flight.get(t.concurrency_group, 0) + 1

            pending = sorted(
                (t for t in all_tasks if t.status == AgentTaskStatus.PENDING),
                key=lambda t: t.created_at,
            )
            claimed: list[AgentTaskEnvelope] = []
            for cand in pending:
                if len(claimed) >= max_items:
                    break
                if wanted is not None and cand.task_kind not in wanted:
                    continue
                if cand.deadline_at is not None and cand.deadline_at <= current:
                    expired = cand.model_copy(
                        update={
                            "status": AgentTaskStatus.EXPIRED,
                            "error_reason": "deadline_exceeded",
                            "updated_at": current,
                        }
                    )
                    await asyncio.to_thread(self._put_task_sync, expired)
                    continue
                if in_flight.get(cand.concurrency_group, 0) >= cap:
                    continue
                updated = cand.model_copy(
                    update={
                        "status": AgentTaskStatus.CLAIMED,
                        "attempt": cand.attempt + 1,
                        "claimed_by": agent_id,
                        "lease_id": f"lease-{uuid6.uuid7()}",
                        "leased_until": lease_until,
                        "last_heartbeat_at": current,
                        "updated_at": current,
                    }
                )
                await asyncio.to_thread(self._put_task_sync, updated)
                in_flight[cand.concurrency_group] = in_flight.get(cand.concurrency_group, 0) + 1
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
            task = await asyncio.to_thread(self._get_task_sync, task_id)
            if task is None:
                raise NodeNotFoundError(f"Agent task '{task_id}' not found")
            if task.lease_id != lease_id or task.claimed_by != agent_id:
                raise WattleWardError(f"Lease mismatch for task '{task_id}'")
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
            updated = task.model_copy(
                update={
                    "status": AgentTaskStatus.RUNNING,
                    "leased_until": current + timedelta(seconds=max(5.0, extend_lease_s)),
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
            await asyncio.to_thread(self._put_task_sync, updated)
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
            task = await asyncio.to_thread(self._get_task_sync, task_id)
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
            await asyncio.to_thread(self._put_task_sync, updated)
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
            task = await asyncio.to_thread(self._get_task_sync, task_id)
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
            await asyncio.to_thread(self._put_task_sync, updated)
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
            task = await asyncio.to_thread(self._get_task_sync, task_id)
            if task is None:
                raise NodeNotFoundError(f"Agent task '{task_id}' not found")
            updates: dict[str, Any] = {
                "cancel_requested": True,
                "cancel_reason": reason,
                "updated_at": current,
            }
            if task.status == AgentTaskStatus.PENDING:
                updates["status"] = AgentTaskStatus.CANCELLED
            updated = task.model_copy(update=updates)
            await asyncio.to_thread(self._put_task_sync, updated)
            return updated

    async def reap_expired(self, *, now: datetime | None = None) -> list[AgentTaskEnvelope]:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        reaped: list[AgentTaskEnvelope] = []
        async with self._lock:
            for task in await asyncio.to_thread(self._all_tasks_sync):
                if (
                    task.status in {AgentTaskStatus.CLAIMED, AgentTaskStatus.RUNNING}
                    and task.leased_until is not None
                    and task.leased_until <= current
                ):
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
                        updated = task.model_copy(
                            update={
                                "status": (
                                    AgentTaskStatus.CANCELLED
                                    if task.cancel_requested
                                    else AgentTaskStatus.EXPIRED
                                ),
                                "claimed_by": None,
                                "lease_id": None,
                                "leased_until": None,
                                "error_reason": (
                                    task.cancel_reason or "lease_expired_max_attempts_exhausted"
                                ),
                                "updated_at": current,
                            }
                        )
                    await asyncio.to_thread(self._put_task_sync, updated)
                    reaped.append(updated)
        return reaped

    async def queue_depth(self) -> dict[str, int]:
        counts = {s.value: 0 for s in AgentTaskStatus}
        for t in await asyncio.to_thread(self._all_tasks_sync):
            counts[t.status.value] = counts.get(t.status.value, 0) + 1
        return counts

    def _put_run_sync(self, run: WorkflowRunRecord) -> None:
        self._ddb().put_item(
            TableName=self._config.dynamodb_agent_tasks_table,
            Item={
                "pk": {"S": f"{_RUN_PK_PREFIX}{run.run_id}"},
                "sk": {"S": "META"},
                "status": {"S": run.status.value},
                "workflow_name": {"S": run.workflow_name},
                "subject_node_id": {"S": run.subject_node_id},
                "payload_json": {"S": run.model_dump_json()},
            },
        )

    def _get_run_sync(self, run_id: str) -> WorkflowRunRecord | None:
        resp: dict[str, Any] = self._ddb().get_item(
            TableName=self._config.dynamodb_agent_tasks_table,
            Key={"pk": {"S": f"{_RUN_PK_PREFIX}{run_id}"}, "sk": {"S": "META"}},
        )
        item = resp.get("Item")
        if not item:
            return None
        return WorkflowRunRecord.model_validate_json(str(item["payload_json"]["S"]))

    async def upsert_workflow_run(self, run: WorkflowRunRecord) -> WorkflowRunRecord:
        await asyncio.to_thread(self._put_run_sync, run)
        return run

    async def get_workflow_run(self, run_id: str) -> WorkflowRunRecord | None:
        return await asyncio.to_thread(self._get_run_sync, run_id)

    async def list_workflow_runs(
        self,
        *,
        subject_node_id: str | None = None,
        workflow_name: str | None = None,
        status: WorkflowRunStatus | None = None,
        limit: int = 100,
    ) -> list[WorkflowRunRecord]:
        items = await asyncio.to_thread(self._scan_prefix_sync, _RUN_PK_PREFIX)
        runs = [WorkflowRunRecord.model_validate_json(str(it["payload_json"]["S"])) for it in items]
        filtered = [
            r
            for r in runs
            if (subject_node_id is None or r.subject_node_id == subject_node_id)
            and (workflow_name is None or r.workflow_name == workflow_name)
            and (status is None or r.status == status)
        ]
        filtered.sort(key=lambda r: r.started_at, reverse=True)
        return filtered[: max(1, limit)]
