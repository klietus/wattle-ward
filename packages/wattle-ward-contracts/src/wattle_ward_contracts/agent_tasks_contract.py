"""Reusable AgentTaskQueue & Durable Workflow Status contract test suite."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from wattle_ward_core.domain.agent_tasks import AgentTaskEnvelope, WorkflowRunRecord
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    WorkflowRunStatus,
)
from wattle_ward_core.ports.agent_tasks import AgentTaskQueue


class AgentTaskQueueContractSuite:
    """Subclass and supply a `task_queue` fixture to verify AgentTaskQueue conformance."""

    @pytest.fixture
    async def task_queue(self) -> AgentTaskQueue:  # pragma: no cover - overridden by subclasses
        raise NotImplementedError

    async def test_enqueue_dedup_concurrency_group_claim_heartbeat_cancel_and_reap(
        self, task_queue: AgentTaskQueue
    ) -> None:
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

        # 1. Enqueue + idempotency deduplication
        task1 = AgentTaskEnvelope(
            task_id="task-contract-1",
            run_id="wfrun-1",
            task_kind=AgentTaskKind.SYNTHESIZE_REPRODUCTION,
            subject_node_id="vuln:1",
            concurrency_group="env:staging-pay",
            idempotency_key="idem:repro:vuln:1:v1",
            max_attempts=2,
            created_at=t0,
            updated_at=t0,
        )
        stored1, dedup1 = await task_queue.enqueue_task(task1)
        assert dedup1 is False
        assert stored1.task_id == "task-contract-1"

        dup_task = AgentTaskEnvelope(
            task_id="task-contract-dup",
            run_id="wfrun-1",
            task_kind=AgentTaskKind.SYNTHESIZE_REPRODUCTION,
            subject_node_id="vuln:1",
            concurrency_group="env:staging-pay",
            idempotency_key="idem:repro:vuln:1:v1",
            created_at=t0,
            updated_at=t0,
        )
        stored_dup, dedup2 = await task_queue.enqueue_task(dup_task)
        assert dedup2 is True
        assert stored_dup.task_id == "task-contract-1"

        # Second task in SAME concurrency_group -> blocked while task1 is in-flight
        task2 = AgentTaskEnvelope(
            task_id="task-contract-2",
            run_id="wfrun-2",
            task_kind=AgentTaskKind.SYNTHESIZE_REPRODUCTION,
            subject_node_id="vuln:2",
            concurrency_group="env:staging-pay",
            idempotency_key="idem:repro:vuln:2:v1",
            created_at=t0 + timedelta(seconds=1),
            updated_at=t0 + timedelta(seconds=1),
        )
        await task_queue.enqueue_task(task2)

        # Third task in DIFFERENT kind/group
        task3 = AgentTaskEnvelope(
            task_id="task-contract-3",
            run_id="wfrun-3",
            task_kind=AgentTaskKind.SYNTHESIZE_MITIGATION,
            subject_node_id="vuln:3",
            concurrency_group="env:staging-orders",
            idempotency_key="idem:mit:vuln:3:v1",
            created_at=t0 + timedelta(seconds=2),
            updated_at=t0 + timedelta(seconds=2),
        )
        await task_queue.enqueue_task(task3)

        # 2. Claim respects task_kinds and max_in_flight_per_group=1
        claimed = await task_queue.claim_next(
            agent_id="decepticon-1",
            task_kinds=[AgentTaskKind.SYNTHESIZE_REPRODUCTION],
            lease_seconds=60.0,
            max_items=5,
            max_in_flight_per_group=1,
            now=t0,
        )
        assert len(claimed) == 1
        assert claimed[0].task_id == "task-contract-1"
        assert claimed[0].status == AgentTaskStatus.CLAIMED
        assert claimed[0].attempt == 1
        assert claimed[0].lease_id is not None

        # Another worker claiming same kind gets nothing because group env:staging-pay is at cap 1
        claimed_again = await task_queue.claim_next(
            agent_id="decepticon-2",
            task_kinds=[AgentTaskKind.SYNTHESIZE_REPRODUCTION],
            lease_seconds=60.0,
            max_items=5,
            max_in_flight_per_group=1,
            now=t0 + timedelta(seconds=5),
        )
        assert claimed_again == []

        # 3. Heartbeat extends lease & reports progress
        hb = await task_queue.heartbeat(
            task_id=claimed[0].task_id,
            lease_id=claimed[0].lease_id,
            agent_id="decepticon-1",
            extend_lease_s=90.0,
            progress_message="Running exploit probe",
            progress_pct=45.0,
            now=t0 + timedelta(seconds=20),
        )
        assert hb.status == AgentTaskStatus.RUNNING
        assert hb.cancel_requested is False
        assert hb.leased_until is not None
        assert hb.leased_until >= t0 + timedelta(seconds=110)

        # 4. Cooperative cancellation propagates on next heartbeat
        await task_queue.request_cancel(
            task_id=claimed[0].task_id,
            reason="pr_merged_superseded",
            now=t0 + timedelta(seconds=25),
        )
        hb_cancel = await task_queue.heartbeat(
            task_id=claimed[0].task_id,
            lease_id=claimed[0].lease_id,
            agent_id="decepticon-1",
            extend_lease_s=30.0,
            now=t0 + timedelta(seconds=30),
        )
        assert hb_cancel.cancel_requested is True
        assert hb_cancel.cancel_reason == "pr_merged_superseded"

        # 5. Mark reported + verify transition unlocks concurrency_group
        reported = await task_queue.mark_reported(
            task_id=claimed[0].task_id,
            result_artifact_ref="sha256:report-1",
            result_status="succeeded",
            now=t0 + timedelta(seconds=35),
        )
        assert reported.status == AgentTaskStatus.REPORTED
        assert reported.result_artifact_ref == "sha256:report-1"

        verified = await task_queue.update_task_status(
            task_id=claimed[0].task_id,
            status=AgentTaskStatus.VERIFIED,
            now=t0 + timedelta(seconds=40),
        )
        assert verified.status == AgentTaskStatus.VERIFIED

        # Now task2 in env:staging-pay can be claimed!
        claimed2 = await task_queue.claim_next(
            agent_id="decepticon-2",
            task_kinds=[AgentTaskKind.SYNTHESIZE_REPRODUCTION],
            lease_seconds=30.0,
            max_items=1,
            max_in_flight_per_group=1,
            now=t0 + timedelta(seconds=41),
        )
        assert len(claimed2) == 1
        assert claimed2[0].task_id == "task-contract-2"

        # 6. Expiry reaper re-queues on attempt 1 (< max_attempts=3) and expires once exhausted
        reaped1 = await task_queue.reap_expired(now=t0 + timedelta(seconds=100))
        assert len(reaped1) == 1
        assert reaped1[0].task_id == "task-contract-2"
        assert reaped1[0].status == AgentTaskStatus.PENDING

        # Cancel pending task3 directly -> immediately CANCELLED
        cancelled3 = await task_queue.request_cancel(
            task_id="task-contract-3",
            reason="operator_abort",
            now=t0 + timedelta(seconds=105),
        )
        assert cancelled3.status == AgentTaskStatus.CANCELLED

        depth = await task_queue.queue_depth()
        assert depth.get("verified", 0) >= 1
        assert depth.get("pending", 0) >= 1
        assert depth.get("cancelled", 0) >= 1

    async def test_durable_workflow_run_lifecycle_and_queries(
        self, task_queue: AgentTaskQueue
    ) -> None:
        t0 = datetime(2026, 6, 1, 13, 0, 0, tzinfo=UTC)
        run = WorkflowRunRecord(
            run_id="wfrun-contract-1",
            workflow_name="two_stage_verification",
            subject_node_id="vuln:99",
            execution_mode="async_queue",
            status=WorkflowRunStatus.AWAITING_AGENT,
            current_stage="dispatched:synthesize_reproduction",
            active_task_id="task-99",
            task_ids=["task-99"],
            started_at=t0,
            updated_at=t0,
        )
        saved = await task_queue.upsert_workflow_run(run)
        assert saved.run_id == "wfrun-contract-1"

        fetched = await task_queue.get_workflow_run("wfrun-contract-1")
        assert fetched is not None
        assert fetched.status == WorkflowRunStatus.AWAITING_AGENT
        assert fetched.active_task_id == "task-99"

        completed = fetched.model_copy(
            update={
                "status": WorkflowRunStatus.COMPLETED,
                "current_stage": "stage2_confirmed",
                "active_task_id": None,
                "outcome_summary": {"repro_status": "confirmed"},
                "updated_at": t0 + timedelta(seconds=45),
                "completed_at": t0 + timedelta(seconds=45),
            }
        )
        await task_queue.upsert_workflow_run(completed)

        by_subject = await task_queue.list_workflow_runs(subject_node_id="vuln:99")
        assert len(by_subject) == 1
        assert by_subject[0].status == WorkflowRunStatus.COMPLETED
        assert by_subject[0].outcome_summary == {"repro_status": "confirmed"}

        by_status = await task_queue.list_workflow_runs(status=WorkflowRunStatus.FAILED)
        assert by_status == []
