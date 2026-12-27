"""AgentTaskCoordinator — durable async agent task dispatch, callback verification, and workflow status."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError

from wattle_ward_core.domain.agent_tasks import (
    AgentTaskEnvelope,
    AgentTaskHeartbeatResponse,
    AgentTaskReport,
    WorkflowRunRecord,
)
from wattle_ward_core.domain.enrichment import EnrichmentResult
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    EdgeType,
    FactType,
    NodeType,
    WorkflowRunStatus,
)
from wattle_ward_core.domain.errors import (
    NodeNotFoundError,
    UnauthorizedMutationError,
    WattleWardError,
)
from wattle_ward_core.domain.facts import AgentTaskReportedFactPayload, FactEnvelope
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import (
    MitigationProposal,
    RemediationPatchProposal,
    ReportResultPayload,
    RulesOfEngagement,
)
from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.services.environment_resolver import EnvironmentTargetResolver
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.workflows.enrichment import EnrichmentWorkflow
from wattle_ward_core.workflows.mitigation import MitigationSynthesisWorkflow
from wattle_ward_core.workflows.remediation import CodeRemediationWorkflow
from wattle_ward_core.workflows.verification import TwoStageVerificationWorkflow

WORKFLOW_TO_TASK_KIND: dict[str, AgentTaskKind] = {
    "enrichment": AgentTaskKind.ENRICH_FINDING,
    "two_stage_verification": AgentTaskKind.SYNTHESIZE_REPRODUCTION,
    "mitigation_synthesis": AgentTaskKind.SYNTHESIZE_MITIGATION,
    "code_remediation": AgentTaskKind.SYNTHESIZE_PATCH,
}


def hash_callback_token(token: str) -> str:
    """Compute SHA-256 hex digest of a per-task callback token (never store raw tokens)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_callback_token(token: str | None, expected_hash: str) -> bool:
    """Constant-time verification of an agent's per-task callback token."""
    if not expected_hash:
        return True
    if not token:
        return False
    return hmac.compare_digest(hash_callback_token(token), expected_hash)


def validate_agent_report_payload(task_kind: AgentTaskKind, payload: dict[str, Any]) -> Any:
    """Validate an untrusted agent report payload against its strict frozen Pydantic contract."""
    try:
        if task_kind == AgentTaskKind.ENRICH_FINDING:
            return EnrichmentResult.model_validate(payload)
        if task_kind == AgentTaskKind.SYNTHESIZE_REPRODUCTION:
            return ReportResultPayload.model_validate(payload)
        if task_kind == AgentTaskKind.SYNTHESIZE_MITIGATION:
            return MitigationProposal.model_validate(payload)
        if task_kind == AgentTaskKind.SYNTHESIZE_PATCH:
            return RemediationPatchProposal.model_validate(payload)
    except ValidationError as exc:
        raise WattleWardError(
            f"Agent report payload failed strict schema validation for '{task_kind.value}': {exc}"
        ) from exc
    raise WattleWardError(f"Unsupported agent task kind: '{task_kind.value}'")


@dataclass(frozen=True)
class DispatchedAgentTask:
    """Result of enqueueing a durable async agent task + workflow run record."""

    task: AgentTaskEnvelope
    run: WorkflowRunRecord
    callback_token: str | None
    deduplicated: bool


class AgentTaskCoordinator:
    """Orchestrates durable async agent task dispatch, callback verification, and deterministic continuations."""

    def __init__(
        self,
        *,
        task_queue: AgentTaskQueue,
        fact_queue: FactQueue,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        enrichment_workflow: EnrichmentWorkflow,
        verification_workflow: TwoStageVerificationWorkflow,
        mitigation_workflow: MitigationSynthesisWorkflow,
        remediation_workflow: CodeRemediationWorkflow,
        environment_resolver: EnvironmentTargetResolver | None = None,
        telemetry: TelemetryProvider | None = None,
        default_deadline_seconds: float = 1800.0,
    ) -> None:
        self._tasks = task_queue
        self._facts = fact_queue
        self._graph = graph_service
        self._artifacts = artifacts
        self._enrichment = enrichment_workflow
        self._verification = verification_workflow
        self._mitigation = mitigation_workflow
        self._remediation = remediation_workflow
        self._env_resolver = environment_resolver or EnvironmentTargetResolver(graph_service)
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()
        self._default_deadline_seconds = default_deadline_seconds

    async def _build_input_context(
        self,
        *,
        task_kind: AgentTaskKind,
        subject_node_id: str,
    ) -> tuple[dict[str, Any], str, int | None]:
        """Build read-only CAS context snapshot and concurrency group for an unprivileged agent."""
        raw = await self._graph.require_node(subject_node_id)
        if not isinstance(raw, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{subject_node_id}'")
        vuln = raw

        snapshot_id, resolved_env = await self._env_resolver.resolve_snapshot_or_target(vuln)
        concurrency_group = (
            f"env:{resolved_env.environment_id}"
            if resolved_env is not None
            else f"svc:{vuln.affected_service or vuln.node_id}"
        )

        context: dict[str, Any] = {
            "task_kind": task_kind.value,
            "vulnerability": vuln.model_dump(mode="json"),
            "snapshot_id": snapshot_id,
            "environment": resolved_env.model_dump(mode="json") if resolved_env else None,
        }

        if task_kind == AgentTaskKind.SYNTHESIZE_REPRODUCTION:
            target_url = (
                resolved_env.base_url
                if resolved_env is not None and resolved_env.base_url
                else snapshot_id
            )
            roe = RulesOfEngagement(
                target_url=target_url,
                allowed_hosts=(
                    list(resolved_env.egress_allowlist) if resolved_env is not None else []
                ),
            )
            context["rules_of_engagement"] = roe.model_dump(mode="json")
        elif task_kind in {AgentTaskKind.SYNTHESIZE_MITIGATION, AgentTaskKind.SYNTHESIZE_PATCH}:
            edges = await self._graph.graph.get_edges(
                source_id=vuln.node_id, edge_type=EdgeType.VERIFIED_BY
            )
            for edge in edges:
                raw_o = await self._graph.get_node(edge.target_id)
                if isinstance(raw_o, OracleNode):
                    context["oracle"] = raw_o.model_dump(mode="json")
                    if await self._artifacts.exists(raw_o.repro_script_ref):
                        context["repro_script"] = (
                            await self._artifacts.get_bytes(raw_o.repro_script_ref)
                        ).decode("utf-8")
                    if raw_o.last_trace_ref and await self._artifacts.exists(raw_o.last_trace_ref):
                        context["trace_data"] = (
                            await self._artifacts.get_bytes(raw_o.last_trace_ref)
                        ).decode("utf-8")
                    break

        return context, concurrency_group, vuln.version

    async def dispatch_workflow_task(
        self,
        *,
        workflow_name: str,
        subject_node_id: str,
        correlation_id: str = "",
        triggering_fact_id: str = "",
        triggering_rule_id: str = "",
        idempotency_key: str | None = None,
        max_attempts: int = 3,
        deadline_seconds: float | None = None,
    ) -> DispatchedAgentTask:
        """Create a durable WorkflowRunRecord + AgentTaskEnvelope without holding the FactQueue lease."""
        if workflow_name not in WORKFLOW_TO_TASK_KIND:
            raise WattleWardError(f"Workflow '{workflow_name}' does not support async agent tasks")
        task_kind = WORKFLOW_TO_TASK_KIND[workflow_name]
        context, concurrency_group, graph_version = await self._build_input_context(
            task_kind=task_kind, subject_node_id=subject_node_id
        )
        input_ref = await self._artifacts.put_json(context)

        now = datetime.now(UTC)
        run = WorkflowRunRecord(
            workflow_name=workflow_name,
            subject_node_id=subject_node_id,
            execution_mode="async_queue",
            correlation_id=correlation_id,
            triggering_fact_id=triggering_fact_id,
            triggering_rule_id=triggering_rule_id,
            status=WorkflowRunStatus.AWAITING_AGENT,
            current_stage=f"dispatched:{task_kind.value}",
            artifact_refs=[input_ref],
            started_at=now,
            updated_at=now,
        )

        raw_token = secrets.token_urlsafe(32)
        resolved_idem = (
            idempotency_key
            or f"{task_kind.value}:{subject_node_id}:v{graph_version or 0}:{triggering_rule_id or 'manual'}"
        )
        deadline_s = (
            deadline_seconds if deadline_seconds is not None else self._default_deadline_seconds
        )
        task = AgentTaskEnvelope(
            run_id=run.run_id,
            task_kind=task_kind,
            subject_node_id=subject_node_id,
            correlation_id=correlation_id,
            concurrency_group=concurrency_group,
            idempotency_key=resolved_idem,
            expected_graph_version=graph_version,
            input_artifact_ref=input_ref,
            input_payload=context,
            callback_token_hash=hash_callback_token(raw_token),
            max_attempts=max_attempts,
            created_at=now,
            updated_at=now,
            deadline_at=now + timedelta(seconds=max(5.0, deadline_s)),
        )
        stored_task, deduplicated = await self._tasks.enqueue_task(task)
        if deduplicated:
            existing_run = await self._tasks.get_workflow_run(stored_task.run_id)
            return DispatchedAgentTask(
                task=stored_task,
                run=existing_run or run,
                callback_token=None,
                deduplicated=True,
            )

        saved_run = run.model_copy(
            update={
                "active_task_id": stored_task.task_id,
                "task_ids": [stored_task.task_id],
            }
        )
        await self._tasks.upsert_workflow_run(saved_run)
        self._telemetry.metrics.increment(
            MetricNames.AGENT_TASKS_ENQUEUED_TOTAL,
            tags={"task_kind": task_kind.value, "workflow": workflow_name},
        )
        self._telemetry.metrics.increment(
            MetricNames.WORKFLOW_RUNS_TOTAL,
            tags={
                "workflow": workflow_name,
                "mode": "async_queue",
                "status": WorkflowRunStatus.AWAITING_AGENT.value,
            },
        )
        return DispatchedAgentTask(
            task=stored_task,
            run=saved_run,
            callback_token=raw_token,
            deduplicated=False,
        )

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
        claimed = await self._tasks.claim_next(
            agent_id=agent_id,
            task_kinds=task_kinds,
            lease_seconds=lease_seconds,
            max_items=max_items,
            max_in_flight_per_group=max_in_flight_per_group,
            now=now,
        )
        for t in claimed:
            self._telemetry.metrics.increment(
                MetricNames.AGENT_TASKS_CLAIMED_TOTAL,
                tags={"task_kind": t.task_kind.value, "agent_id": agent_id},
            )
            run = await self._tasks.get_workflow_run(t.run_id)
            if run is not None:
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "current_stage": f"agent_running:{agent_id}",
                            "updated_at": now or datetime.now(UTC),
                        }
                    )
                )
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
        return await self._tasks.heartbeat(
            task_id=task_id,
            lease_id=lease_id,
            agent_id=agent_id,
            extend_lease_s=extend_lease_s,
            progress_message=progress_message,
            progress_pct=progress_pct,
            now=now,
        )

    async def submit_report(
        self,
        report: AgentTaskReport,
        *,
        callback_token: str | None = None,
        verify_token: bool = True,
    ) -> tuple[AgentTaskEnvelope, FactEnvelope]:
        """Validate callback token & strict Pydantic schema, persist to CAS, and emit AGENT_TASK_REPORTED."""
        task = await self._tasks.get_task(report.task_id)
        if task is None:
            raise NodeNotFoundError(f"Agent task '{report.task_id}' not found")
        if verify_token:
            has_valid_token = bool(
                callback_token and verify_callback_token(callback_token, task.callback_token_hash)
            )
            has_valid_lease = bool(
                report.lease_id
                and task.lease_id
                and hmac.compare_digest(report.lease_id, task.lease_id)
                and task.claimed_by == report.agent_id
            )
            if callback_token is not None and not has_valid_token:
                raise UnauthorizedMutationError(
                    f"Invalid callback token for agent task '{report.task_id}'"
                )
            if task.callback_token_hash and not (has_valid_token or has_valid_lease):
                raise UnauthorizedMutationError(
                    f"Missing valid callback token or active lease for agent task '{report.task_id}'"
                )
        if report.lease_id is not None and task.lease_id and report.lease_id != task.lease_id:
            raise WattleWardError(f"Stale lease_id '{report.lease_id}' for task '{report.task_id}'")

        if report.status == "succeeded":
            validate_agent_report_payload(task.task_kind, report.payload)

        now = datetime.now(UTC)
        report_ref = await self._artifacts.put_json(
            {
                "task_id": task.task_id,
                "run_id": task.run_id,
                "task_kind": task.task_kind.value,
                "subject_node_id": task.subject_node_id,
                "report": report.model_dump(mode="json"),
                "reported_at": now.isoformat(),
            }
        )

        if report.status == "succeeded":
            task_status = AgentTaskStatus.REPORTED
            run_status = WorkflowRunStatus.VERIFYING
        elif report.status == "cancelled":
            task_status = AgentTaskStatus.CANCELLED
            run_status = WorkflowRunStatus.CANCELLED
        else:
            task_status = AgentTaskStatus.FAILED
            run_status = WorkflowRunStatus.FAILED

        updated_task = await self._tasks.mark_reported(
            task_id=task.task_id,
            result_artifact_ref=report_ref,
            result_status=report.status,
            status=task_status,
            error_reason=report.error_message,
            now=now,
        )

        run = await self._tasks.get_workflow_run(task.run_id)
        if run is not None:
            refs = (
                [*run.artifact_refs, report_ref]
                if report_ref not in run.artifact_refs
                else list(run.artifact_refs)
            )
            await self._tasks.upsert_workflow_run(
                run.model_copy(
                    update={
                        "status": run_status,
                        "current_stage": f"reported:{report.status}",
                        "artifact_refs": refs,
                        "error_message": report.error_message,
                        "updated_at": now,
                        "completed_at": (
                            now
                            if run_status in {WorkflowRunStatus.FAILED, WorkflowRunStatus.CANCELLED}
                            else None
                        ),
                    }
                )
            )

        fact = FactEnvelope(
            fact_type=FactType.AGENT_TASK_REPORTED,
            source_watcher=f"agent:{report.agent_id}",
            external_delivery_id=f"agent-report:{task.task_id}:{task.attempt}",
            ordering_key=f"vuln:{task.subject_node_id}",
            subject_node_id=task.subject_node_id,
            subject_node_type=NodeType.VULNERABILITY,
            payload=AgentTaskReportedFactPayload(
                task_id=task.task_id,
                run_id=task.run_id,
                task_kind=task.task_kind,
                agent_id=report.agent_id,
                report_status=report.status,
                result_artifact_ref=report_ref,
                error_message=report.error_message,
            ),
        ).with_computed_hash()
        await self._facts.enqueue(fact)

        self._telemetry.metrics.increment(
            MetricNames.AGENT_TASKS_REPORTED_TOTAL,
            tags={"task_kind": task.task_kind.value, "status": report.status},
        )
        if report.cost.duration_ms > 0.0:
            self._telemetry.metrics.observe_histogram(
                MetricNames.AGENT_TASK_DURATION_MS,
                report.cost.duration_ms,
                tags={"task_kind": task.task_kind.value},
            )
        return updated_task, fact

    async def process_reported_task(self, fact: FactEnvelope) -> dict[str, Any]:
        """Deterministic continuation executed by FactReconciler on AGENT_TASK_REPORTED."""
        if not isinstance(fact.payload, AgentTaskReportedFactPayload):
            return {"status": "ignored"}
        p = fact.payload
        now = datetime.now(UTC)
        task = await self._tasks.get_task(p.task_id)
        run = await self._tasks.get_workflow_run(p.run_id)

        if p.report_status != "succeeded":
            final_run_status = (
                WorkflowRunStatus.CANCELLED
                if p.report_status == "cancelled"
                else WorkflowRunStatus.FAILED
            )
            if run is not None:
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "status": final_run_status,
                            "current_stage": f"agent_{p.report_status}",
                            "active_task_id": None,
                            "error_message": p.error_message or p.report_status,
                            "updated_at": now,
                            "completed_at": now,
                        }
                    )
                )
            return {"task_id": p.task_id, "run_id": p.run_id, "verified": False}

        stored = await self._artifacts.get_json(p.result_artifact_ref)
        report_payload = dict(stored.get("report", {}).get("payload", {}))
        typed_proposal = validate_agent_report_payload(p.task_kind, report_payload)

        try:
            summary: dict[str, Any]
            if p.task_kind == AgentTaskKind.ENRICH_FINDING:
                assert isinstance(typed_proposal, EnrichmentResult)
                enrich_out = await self._enrichment.apply_reported_result(
                    fact.subject_node_id,
                    typed_proposal,
                    triggering_event_hash=fact.fact_hash,
                )
                summary = {
                    "final_status": enrich_out.final_status.value,
                    "reachability_verdict": enrich_out.reachability_verdict.value,
                    "ready_for_repro": enrich_out.ready_for_repro,
                }
                verified_ok = enrich_out.final_status.value != "failed"
            elif p.task_kind == AgentTaskKind.SYNTHESIZE_REPRODUCTION:
                assert isinstance(typed_proposal, ReportResultPayload)
                ver_out = await self._verification.verify_reported_result(
                    fact.subject_node_id,
                    typed_proposal,
                    stage1_sandbox_id=f"agent-task:{p.task_id}",
                )
                summary = {
                    "repro_status": ver_out.vulnerability.repro_status.value,
                    "oracle_node_id": ver_out.oracle.node_id,
                    "oracle_matched": ver_out.stage2_validation.oracle_matched,
                }
                verified_ok = ver_out.stage2_validation.oracle_matched
            elif p.task_kind == AgentTaskKind.SYNTHESIZE_MITIGATION:
                assert isinstance(typed_proposal, MitigationProposal)
                mit_out = await self._mitigation.validate_and_shadow_proposal(
                    fact.subject_node_id, typed_proposal
                )
                summary = {
                    "control_id": mit_out.control.node_id,
                    "enforcement_state": mit_out.control.enforcement_state.value,
                    "false_positive_rate": mit_out.replay_result.false_positive_rate,
                }
                verified_ok = True
            elif p.task_kind == AgentTaskKind.SYNTHESIZE_PATCH:
                assert isinstance(typed_proposal, RemediationPatchProposal)
                rem_out = await self._remediation.verify_reported_patch(
                    fact.subject_node_id, typed_proposal
                )
                summary = {
                    "patch_artifact_ref": rem_out.patch_artifact_ref,
                    "repro_defeated": rem_out.repro_defeated,
                    "regression_suite_passed": rem_out.regression_suite_passed,
                    "ready_for_appsec_pr": rem_out.ready_for_appsec_pr,
                }
                verified_ok = rem_out.ready_for_appsec_pr
            else:
                raise WattleWardError(f"Unsupported task kind: {p.task_kind}")

            final_task_status = (
                AgentTaskStatus.VERIFIED if verified_ok else AgentTaskStatus.REJECTED
            )
            if task is not None:
                await self._tasks.update_task_status(
                    task_id=task.task_id,
                    status=final_task_status,
                    error_reason="" if verified_ok else "deterministic_verification_rejected",
                    now=now,
                )
            if run is not None:
                final_wf_status = (
                    WorkflowRunStatus.COMPLETED if verified_ok else WorkflowRunStatus.FAILED
                )
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "status": final_wf_status,
                            "current_stage": (
                                "verified_completed" if verified_ok else "verification_rejected"
                            ),
                            "active_task_id": None,
                            "outcome_summary": summary,
                            "updated_at": now,
                            "completed_at": now,
                        }
                    )
                )
                self._telemetry.metrics.increment(
                    MetricNames.WORKFLOW_RUNS_TOTAL,
                    tags={
                        "workflow": run.workflow_name,
                        "mode": run.execution_mode,
                        "status": final_wf_status.value,
                    },
                )
            return {
                "task_id": p.task_id,
                "run_id": p.run_id,
                "verified": verified_ok,
                "summary": summary,
            }
        except Exception as exc:
            if task is not None:
                await self._tasks.update_task_status(
                    task_id=task.task_id,
                    status=AgentTaskStatus.REJECTED,
                    error_reason=f"{type(exc).__name__}: {exc}",
                    now=now,
                )
            if run is not None:
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "status": WorkflowRunStatus.FAILED,
                            "current_stage": "verification_error",
                            "active_task_id": None,
                            "error_message": f"{type(exc).__name__}: {exc}",
                            "updated_at": now,
                            "completed_at": now,
                        }
                    )
                )
            raise

    async def execute_sync_tracked_workflow(
        self,
        *,
        workflow_name: str,
        subject_node_id: str,
        triggering_rule_id: str,
        coro_factory: Callable[[], Awaitable[Any]],
    ) -> WorkflowRunRecord:
        """Persist durable WorkflowRunRecord lifecycle around a synchronous workflow execution."""
        now = datetime.now(UTC)
        run = WorkflowRunRecord(
            workflow_name=workflow_name,
            subject_node_id=subject_node_id,
            execution_mode="sync",
            triggering_rule_id=triggering_rule_id,
            status=WorkflowRunStatus.VERIFYING,
            current_stage=f"running:{workflow_name}",
            started_at=now,
            updated_at=now,
        )
        await self._tasks.upsert_workflow_run(run)
        try:
            await coro_factory()
            done_at = datetime.now(UTC)
            completed = run.model_copy(
                update={
                    "status": WorkflowRunStatus.COMPLETED,
                    "current_stage": "completed",
                    "updated_at": done_at,
                    "completed_at": done_at,
                }
            )
            await self._tasks.upsert_workflow_run(completed)
            self._telemetry.metrics.increment(
                MetricNames.WORKFLOW_RUNS_TOTAL,
                tags={
                    "workflow": workflow_name,
                    "mode": "sync",
                    "status": WorkflowRunStatus.COMPLETED.value,
                },
            )
            return completed
        except Exception as exc:
            err_at = datetime.now(UTC)
            failed = run.model_copy(
                update={
                    "status": WorkflowRunStatus.FAILED,
                    "current_stage": "failed",
                    "error_message": f"{type(exc).__name__}: {exc}",
                    "updated_at": err_at,
                    "completed_at": err_at,
                }
            )
            await self._tasks.upsert_workflow_run(failed)
            self._telemetry.metrics.increment(
                MetricNames.WORKFLOW_RUNS_TOTAL,
                tags={
                    "workflow": workflow_name,
                    "mode": "sync",
                    "status": WorkflowRunStatus.FAILED.value,
                },
            )
            raise

    async def cancel_task(self, task_id: str, *, reason: str) -> AgentTaskEnvelope:
        """Request cancellation on a specific agent task and update its durable workflow run."""
        now = datetime.now(UTC)
        cancelled = await self._tasks.request_cancel(task_id=task_id, reason=reason, now=now)
        if cancelled.status == AgentTaskStatus.CANCELLED:
            run = await self._tasks.get_workflow_run(cancelled.run_id)
            if run is not None and run.status not in {
                WorkflowRunStatus.COMPLETED,
                WorkflowRunStatus.FAILED,
            }:
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "status": WorkflowRunStatus.CANCELLED,
                            "current_stage": "cancelled",
                            "active_task_id": None,
                            "error_message": reason,
                            "updated_at": now,
                            "completed_at": now,
                        }
                    )
                )
        return cancelled

    async def cancel_tasks_for_subject(
        self, subject_node_id: str, *, reason: str
    ) -> list[AgentTaskEnvelope]:
        """Cooperatively cancel all pending or in-flight tasks for a superseded subject node."""
        cancelled: list[AgentTaskEnvelope] = []
        for task in await self._tasks.list_tasks(subject_node_id=subject_node_id, limit=100):
            if task.status in {
                AgentTaskStatus.PENDING,
                AgentTaskStatus.CLAIMED,
                AgentTaskStatus.RUNNING,
            }:
                cancelled.append(await self.cancel_task(task.task_id, reason=reason))
        return cancelled

    async def reap_expired_tasks(self, *, now: datetime | None = None) -> list[AgentTaskEnvelope]:
        """Re-queue expired leases or fail exhausted tasks + update durable workflow runs."""
        current = now or datetime.now(UTC)
        reaped = await self._tasks.reap_expired(now=current)
        for task in reaped:
            self._telemetry.metrics.increment(
                MetricNames.AGENT_TASKS_REAPED_TOTAL,
                tags={"task_kind": task.task_kind.value, "new_status": task.status.value},
            )
            run = await self._tasks.get_workflow_run(task.run_id)
            if run is None:
                continue
            if task.status == AgentTaskStatus.EXPIRED:
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "status": WorkflowRunStatus.FAILED,
                            "current_stage": "task_expired",
                            "active_task_id": None,
                            "error_message": task.error_reason,
                            "updated_at": current,
                            "completed_at": current,
                        }
                    )
                )
            elif task.status == AgentTaskStatus.CANCELLED:
                await self._tasks.upsert_workflow_run(
                    run.model_copy(
                        update={
                            "status": WorkflowRunStatus.CANCELLED,
                            "current_stage": "cancelled_after_lease_expiry",
                            "active_task_id": None,
                            "error_message": task.error_reason,
                            "updated_at": current,
                            "completed_at": current,
                        }
                    )
                )
        return reaped
