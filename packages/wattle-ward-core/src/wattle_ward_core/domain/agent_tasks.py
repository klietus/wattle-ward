"""Durable Agent Task Queue and Workflow Run Status domain contracts (pure Python / Pydantic v2)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

import uuid6
from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    WorkflowRunStatus,
)


class AgentCostTelemetry(BaseModel):
    """Resource and latency telemetry reported by an unprivileged neural-plane agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tokens_input: int = Field(default=0, ge=0)
    tokens_output: int = Field(default=0, ge=0)
    duration_ms: float = Field(default=0.0, ge=0.0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)


class AgentTaskEnvelope(BaseModel):
    """Durable, lease-managed task assigned from a deterministic workflow to an unprivileged agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str = Field(default_factory=lambda: f"task-{uuid6.uuid7()}")
    run_id: str
    task_kind: AgentTaskKind
    subject_node_id: str
    correlation_id: str = ""
    concurrency_group: str = "default"
    idempotency_key: str = ""
    expected_graph_version: int | None = None
    input_artifact_ref: str = ""
    input_payload: dict[str, Any] = Field(default_factory=dict)
    callback_token_hash: str = ""
    status: AgentTaskStatus = AgentTaskStatus.PENDING
    attempt: int = Field(default=0, ge=0)
    max_attempts: int = Field(default=3, ge=1, le=20)
    claimed_by: str | None = None
    lease_id: str | None = None
    leased_until: datetime | None = None
    last_heartbeat_at: datetime | None = None
    progress_message: str = ""
    progress_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    cancel_requested: bool = False
    cancel_reason: str = ""
    result_artifact_ref: str | None = None
    result_status: str | None = None
    error_reason: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    deadline_at: datetime | None = None


class AgentTaskHeartbeatResponse(BaseModel):
    """Lease renewal acknowledgement and cooperative cancellation signal returned to an agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str
    lease_id: str
    status: AgentTaskStatus
    leased_until: datetime | None = None
    cancel_requested: bool = False
    cancel_reason: str = ""


class AgentTaskReport(BaseModel):
    """Strictly typed untrusted proposal report submitted by an unprivileged agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str
    lease_id: str | None = None
    agent_id: str
    model_version: str = ""
    status: Literal["succeeded", "failed", "unable_to_repro", "cancelled"] = "succeeded"
    payload: dict[str, Any] = Field(default_factory=dict)
    error_message: str = ""
    cost: AgentCostTelemetry = Field(default_factory=AgentCostTelemetry)


class WorkflowRunRecord(BaseModel):
    """Durable workflow execution status surviving API/worker process restarts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str = Field(default_factory=lambda: f"wfrun-{uuid6.uuid7()}")
    workflow_name: str
    subject_node_id: str
    execution_mode: Literal["sync", "async_queue"] = "sync"
    correlation_id: str = ""
    triggering_fact_id: str = ""
    triggering_rule_id: str = ""
    status: WorkflowRunStatus = WorkflowRunStatus.PENDING
    current_stage: str = "initialized"
    active_task_id: str | None = None
    task_ids: list[str] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    outcome_summary: dict[str, Any] = Field(default_factory=dict)
    error_message: str = ""
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
