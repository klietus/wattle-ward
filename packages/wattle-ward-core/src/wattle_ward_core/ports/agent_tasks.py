"""AgentTaskQueue port interface — durable agent task dispatch, leasing, heartbeats, and workflow status."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable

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


@runtime_checkable
class AgentTaskQueue(Protocol):
    """Durable store & lease-managed task queue for unprivileged agents + workflow run status."""

    async def initialize(self) -> None: ...

    async def close(self) -> None: ...

    async def enqueue_task(self, task: AgentTaskEnvelope) -> tuple[AgentTaskEnvelope, bool]:
        """Persist `task` idempotently by `idempotency_key`; returns `(stored_task, deduplicated)`."""
        ...

    async def get_task(self, task_id: str) -> AgentTaskEnvelope | None: ...

    async def list_tasks(
        self,
        *,
        status: AgentTaskStatus | None = None,
        task_kind: AgentTaskKind | None = None,
        subject_node_id: str | None = None,
        run_id: str | None = None,
        limit: int = 100,
    ) -> list[AgentTaskEnvelope]: ...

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
        """Claim pending task(s) with exclusive lease, honoring per-concurrency_group caps."""
        ...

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
        """Extend an active lease and return cooperative cancellation status."""
        ...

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
        """Record a CAS-stored untrusted agent report on the task."""
        ...

    async def update_task_status(
        self,
        *,
        task_id: str,
        status: AgentTaskStatus,
        error_reason: str = "",
        now: datetime | None = None,
    ) -> AgentTaskEnvelope:
        """Transition task to a terminal deterministic verification outcome (`verified`/`rejected`/`failed`)."""
        ...

    async def request_cancel(
        self,
        *,
        task_id: str,
        reason: str,
        now: datetime | None = None,
    ) -> AgentTaskEnvelope:
        """Cancel a pending task immediately or set `cancel_requested=True` for an active leased task."""
        ...

    async def reap_expired(self, *, now: datetime | None = None) -> list[AgentTaskEnvelope]:
        """Re-queue expired leased tasks (`attempt < max_attempts`) or mark permanently `expired`."""
        ...

    async def queue_depth(self) -> dict[str, int]:
        """Return task counts keyed by `AgentTaskStatus` value."""
        ...

    async def upsert_workflow_run(self, run: WorkflowRunRecord) -> WorkflowRunRecord: ...

    async def get_workflow_run(self, run_id: str) -> WorkflowRunRecord | None: ...

    async def list_workflow_runs(
        self,
        *,
        subject_node_id: str | None = None,
        workflow_name: str | None = None,
        status: WorkflowRunStatus | None = None,
        limit: int = 100,
    ) -> list[WorkflowRunRecord]: ...
