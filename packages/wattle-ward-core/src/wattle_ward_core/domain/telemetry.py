"""Telemetry, metrics, and distributed span domain models (pure Python / Pydantic v2)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class MetricKind(StrEnum):
    """Canonical metric instrument kinds."""

    COUNTER = "counter"
    GAUGE = "gauge"
    HISTOGRAM = "histogram"


class MetricNames:
    """Canonical `wattle_ward.*` metric names shared across all providers and dashboards."""

    # Calibrated Feed Decision Gate
    GATE_EVENTS_TOTAL = "wattle_ward.gate.events_total"
    GATE_DECISION_DURATION_MS = "wattle_ward.gate.decision_duration_ms"
    GATE_MODEL_FALLBACK_TOTAL = "wattle_ward.gate.model_fallback_total"

    # Symbolic Graph Single Write Gate
    GRAPH_MUTATIONS_TOTAL = "wattle_ward.graph.mutations_total"
    GRAPH_CONFLICTS_TOTAL = "wattle_ward.graph.conflicts_total"
    GRAPH_MUTATION_DURATION_MS = "wattle_ward.graph.mutation_duration_ms"

    # Enrichment & Dependency Reachability
    ENRICHMENT_RUNS_TOTAL = "wattle_ward.enrichment.runs_total"
    ENRICHMENT_DURATION_MS = "wattle_ward.enrichment.duration_ms"
    ENRICHMENT_PROVIDER_DURATION_MS = "wattle_ward.enrichment.provider_duration_ms"
    REACHABILITY_QUERIES_TOTAL = "wattle_ward.reachability.queries_total"

    # Two-Stage Verification
    VERIFICATION_RUNS_TOTAL = "wattle_ward.verification.runs_total"
    VERIFICATION_DURATION_MS = "wattle_ward.verification.duration_ms"

    # Mitigation & HITL Attestation
    MITIGATION_SHADOW_TOTAL = "wattle_ward.mitigation.shadow_total"
    MITIGATION_ENFORCED_TOTAL = "wattle_ward.mitigation.enforced_total"
    HITL_ATTESTATIONS_TOTAL = "wattle_ward.hitl.attestations_total"

    # Zero-Auth Rollback (<100ms SLO) & Circuit Breaker
    ROLLBACK_EXECUTIONS_TOTAL = "wattle_ward.rollback.executions_total"
    ROLLBACK_DURATION_MS = "wattle_ward.rollback.duration_ms"
    ROLLBACK_SLO_BREACH_TOTAL = "wattle_ward.rollback.slo_breach_total"
    ROLLBACK_ANOMALY_TOTAL = "wattle_ward.rollback.anomaly_total"
    CIRCUIT_BREAKER_SAMPLES_TOTAL = "wattle_ward.circuit_breaker.samples_total"
    CIRCUIT_BREAKER_TRIPS_TOTAL = "wattle_ward.circuit_breaker.trips_total"

    # HTTP API & MCP Server
    HTTP_REQUESTS_TOTAL = "wattle_ward.http.requests_total"
    HTTP_REQUEST_DURATION_MS = "wattle_ward.http.request_duration_ms"
    MCP_TOOL_CALLS_TOTAL = "wattle_ward.mcp.tool_calls_total"
    MCP_TOOL_DURATION_MS = "wattle_ward.mcp.tool_duration_ms"

    # Fact Queue, Symbolic Reconciler & Rule Pack Governance
    FACTS_ENQUEUED_TOTAL = "wattle_ward.facts.enqueued_total"
    FACTS_QUEUE_DEPTH = "wattle_ward.facts.queue_depth"
    RECONCILER_RUNS_TOTAL = "wattle_ward.reconciler.runs_total"
    RECONCILER_DURATION_MS = "wattle_ward.reconciler.duration_ms"
    RECONCILER_RULES_FIRED_TOTAL = "wattle_ward.reconciler.rules_fired_total"
    RULES_DRY_RUN_TOTAL = "wattle_ward.rules.dry_run_total"
    RULES_SHADOW_DIVERGENCE_TOTAL = "wattle_ward.rules.shadow_divergence_total"
    RULES_PROMOTIONS_TOTAL = "wattle_ward.rules.promotions_total"
    RULES_ROLLBACKS_TOTAL = "wattle_ward.rules.rollbacks_total"

    # Distributed Scheduler & Zero-Touch Watchers
    SCHEDULER_RUNS_TOTAL = "wattle_ward.scheduler.runs_total"
    SCHEDULER_LEASE_ACQUIRED_TOTAL = "wattle_ward.scheduler.lease_acquired_total"
    SCHEDULER_LEASE_SKIPPED_TOTAL = "wattle_ward.scheduler.lease_skipped_total"
    SCHEDULER_JOB_DURATION_MS = "wattle_ward.scheduler.job_duration_ms"
    WATCHER_FACTS_EMITTED_TOTAL = "wattle_ward.watcher.facts_emitted_total"

    # Durable Agent Task Queue & Workflow Runs
    AGENT_TASKS_ENQUEUED_TOTAL = "wattle_ward.agent_tasks.enqueued_total"
    AGENT_TASKS_CLAIMED_TOTAL = "wattle_ward.agent_tasks.claimed_total"
    AGENT_TASKS_REPORTED_TOTAL = "wattle_ward.agent_tasks.reported_total"
    AGENT_TASKS_REAPED_TOTAL = "wattle_ward.agent_tasks.reaped_total"
    AGENT_TASK_DURATION_MS = "wattle_ward.agent_tasks.duration_ms"
    WORKFLOW_RUNS_TOTAL = "wattle_ward.workflow_runs.total"

    # AuthN / AuthZ & OAuth -> System JWT Token Exchange
    AUTH_TOKEN_EXCHANGES_TOTAL = "wattle_ward.auth.token_exchanges_total"
    AUTH_REFRESH_TOTAL = "wattle_ward.auth.refresh_total"
    AUTH_REVOCATIONS_TOTAL = "wattle_ward.auth.revocations_total"
    AUTH_REQUESTS_TOTAL = "wattle_ward.auth.requests_total"
    AUTH_DENIALS_TOTAL = "wattle_ward.auth.denials_total"

    # Bug Bounty Multi-Platform Watcher, Prompt-Injection Gate & Dual-Pass Jev Arbiter
    BOUNTY_REPORTS_TOTAL = "wattle_ward.bounty.reports_total"
    BOUNTY_INJECTIONS_BLOCKED_TOTAL = "wattle_ward.bounty.injections_blocked_total"
    BOUNTY_DISCREPANCIES_TOTAL = "wattle_ward.bounty.discrepancies_total"
    BOUNTY_JEV_ARBITRATIONS_TOTAL = "wattle_ward.bounty.jev_arbitrations_total"


class MetricSample(BaseModel):
    """Single counter or gauge series value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    kind: MetricKind
    value: float
    tags: dict[str, str] = Field(default_factory=dict)
    unit: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class HistogramSummary(BaseModel):
    """Aggregated summary statistics for a tagged histogram series."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    tags: dict[str, str] = Field(default_factory=dict)
    unit: str = "ms"
    count: int = Field(ge=0)
    sum: float = 0.0
    min: float = 0.0
    max: float = 0.0
    p50: float = 0.0
    p95: float = 0.0
    p99: float = 0.0


class SpanRecord(BaseModel):
    """Immutable record of a completed instrumentation span."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    name: str
    status: str = "ok"
    duration_ms: float = Field(ge=0.0)
    attributes: dict[str, Any] = Field(default_factory=dict)
    error_type: str | None = None
    error_message: str | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    ended_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class MetricsSnapshot(BaseModel):
    """Point-in-time read-only snapshot of all recorded metrics for API/MCP inspection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    counters: list[MetricSample] = Field(default_factory=list)
    gauges: list[MetricSample] = Field(default_factory=list)
    histograms: list[HistogramSummary] = Field(default_factory=list)
