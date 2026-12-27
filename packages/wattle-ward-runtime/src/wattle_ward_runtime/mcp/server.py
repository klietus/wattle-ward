"""FastMCP server with --mode readonly (17 query/designer/status tools) and --mode full (all 32 tools)."""

from __future__ import annotations

import time
from collections.abc import Awaitable
from datetime import datetime
from typing import Any, Literal, TypeVar

from mcp.server.mcpserver import MCPServer
from wattle_ward_core.domain.agent_tasks import AgentTaskReport
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    EnforcementState,
    NodeType,
    ReproStatus,
    WorkflowRunStatus,
)
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.domain.governance import HITLAttestationToken
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.rules import (
    RulePackManifest,
    RulePromotionAttestationToken,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import ShadowTelemetryDigest

from wattle_ward_runtime.container import WattleWardContainer

T = TypeVar("T")


def build_mcp_server(
    container: WattleWardContainer,
    *,
    mode: Literal["readonly", "full"] = "readonly",
) -> MCPServer:
    """Construct the official MCP server bound to a WattleWardContainer."""
    mcp = MCPServer("wattle-ward")

    async def _instrument(tool_name: str, coro: Awaitable[T]) -> T:
        t0 = time.perf_counter()
        outcome = "ok"
        with container.telemetry.start_span("mcp.tool", attributes={"tool": tool_name}):
            try:
                return await coro
            except Exception:
                outcome = "error"
                raise
            finally:
                duration_ms = (time.perf_counter() - t0) * 1000.0
                container.telemetry.metrics.increment(
                    MetricNames.MCP_TOOL_CALLS_TOTAL,
                    tags={"tool": tool_name, "outcome": outcome},
                )
                container.telemetry.metrics.observe_histogram(
                    MetricNames.MCP_TOOL_DURATION_MS,
                    duration_ms,
                    tags={"tool": tool_name},
                )

    # ------------------------------------------------------------------
    # Read-Only Developer & Audit Tools (enabled in both readonly & full)
    # ------------------------------------------------------------------

    @mcp.tool()
    async def list_unresolved_vulnerabilities(
        tier: str | None = None,
        min_priority: float = 0.0,
        state: str | None = None,
    ) -> list[dict[str, Any]]:
        """List unresolved canonical vulnerability records matching optional tier/priority/state."""
        vulns = await container.graph_service.list_nodes(NodeType.VULNERABILITY)
        results: list[dict[str, Any]] = []
        for node in vulns:
            if not isinstance(node, VulnerabilityNode):
                continue
            if node.repro_status == ReproStatus.RESOLVED:
                continue
            if node.priority_score < min_priority:
                continue
            if tier and node.trust_ring.value != tier and node.exposure_tier.value != tier:
                continue
            record = await container.graph_service.build_canonical_vulnerability(node.node_id)
            if state:
                if state == "shadow_complete":
                    if (
                        record.enforcement_state != EnforcementState.SHADOW
                        or not record.evidence_bundle_hash
                    ):
                        continue
                elif record.enforcement_state is None or record.enforcement_state.value != state:
                    continue
            results.append(record.model_dump(mode="json"))
        return sorted(results, key=lambda r: float(r["priority_score"]), reverse=True)

    @mcp.tool()
    async def get_evidence_bundle(vuln_id: str) -> dict[str, Any]:
        """Fetch the content-addressed EvidenceBundle JSON for a vulnerability's mitigation."""
        record = await container.graph_service.build_canonical_vulnerability(vuln_id)
        if not record.evidence_bundle_hash:
            return {"error": f"No EvidenceBundle compiled yet for '{vuln_id}'"}
        bundle = await container.artifact_store.get_json(record.evidence_bundle_hash)
        return dict(bundle)

    @mcp.tool()
    async def query_symbolic_blast_radius(
        target_symbol: str,
        depth: int = 3,
    ) -> dict[str, Any]:
        """Traverse the live Symbolic Graph around `target_symbol` up to `depth` hops."""
        traversal = await container.graph_service.query_blast_radius(target_symbol, depth=depth)
        return {
            "root_id": traversal.root_id,
            "node_count": len(traversal.nodes),
            "edge_count": len(traversal.edges),
            "nodes": {nid: n.model_dump(mode="json") for nid, n in traversal.nodes.items()},
            "edges": [e.model_dump(mode="json") for e in traversal.edges],
        }

    @mcp.tool()
    async def verify_compensating_controls(
        service_id: str,
        cwe_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return live WAF/eBPF ControlNodes shielding `service_id` (optionally filtered by CWE)."""
        controls = await container.graph_service.list_nodes(NodeType.CONTROL)
        matched: list[dict[str, Any]] = []
        for node in controls:
            if not isinstance(node, ControlNode):
                continue
            if node.target_service_id != service_id:
                continue
            if cwe_id and node.target_cwe_id != cwe_id:
                continue
            matched.append(node.model_dump(mode="json"))
        return matched

    @mcp.tool()
    async def get_deployment_lineage(commit_sha: str, env: str) -> dict[str, Any]:
        """Map a git commit SHA + environment to running deployments, PRs, and security oracles."""
        return await container.lineage_service.get_deployment_lineage(
            commit_sha=commit_sha, env=env
        )

    @mcp.tool()
    async def inspect_reasoning_trace(decision_id: str) -> dict[str, Any]:
        """Return the full deterministic graph path and proof hash for an automated decision."""
        trace = await container.ledger_store.get_trace(decision_id)
        if trace is None:
            return {"error": f"ReasoningTrace '{decision_id}' not found"}
        return trace.model_dump(mode="json")

    @mcp.tool()
    async def get_posture_changelog(since_timestamp: str | None = None) -> list[dict[str, Any]]:
        """Return recent immutable state-change events for morning standup situational awareness."""
        since_dt = (
            datetime.fromisoformat(since_timestamp.replace("Z", "+00:00"))
            if since_timestamp
            else None
        )
        events = await container.ledger_store.list_events(since=since_dt)
        return [e.model_dump(mode="json") for e in events]

    @mcp.tool()
    async def check_dependency_reachability(
        package_name: str,
        ecosystem: str | None = None,
        symbols: list[str] | None = None,
    ) -> dict[str, Any]:
        """Answer 'which repos have this dependency?' and 'is this in use?' via AST/manifest scan."""
        return await _instrument(
            "check_dependency_reachability",
            container.check_dependency_reachability(
                package_name=package_name,
                ecosystem=ecosystem,
                symbols=symbols,
            ),
        )

    @mcp.tool()
    async def get_telemetry_snapshot(span_limit: int = 25) -> dict[str, Any]:
        """Return live metrics snapshot (counters, gauges, latency histograms) and recent spans."""

        async def _run() -> dict[str, Any]:
            return container.get_telemetry_snapshot(span_limit=max(0, min(span_limit, 200)))

        return await _instrument("get_telemetry_snapshot", _run())

    @mcp.tool()
    async def list_application_environments(application_id: str) -> dict[str, Any]:
        """List all dev/qa/staging/prod EnvironmentNodes for an application and its active repro target."""
        return await _instrument(
            "list_application_environments",
            container.list_application_environments(application_id),
        )

    @mcp.tool()
    async def describe_rule_dsl() -> dict[str, Any]:
        """Return Fact schemas, operators, allowed target fields, and Mutation Matrix limits for rule authoring."""

        async def _run() -> dict[str, Any]:
            return container.rule_designer.describe_rule_dsl()

        return await _instrument("describe_rule_dsl", _run())

    @mcp.tool()
    async def list_rule_packs() -> list[dict[str, Any]]:
        """List all flat-storage rule packs with active, shadow, and previous versions plus history."""

        async def _run() -> list[dict[str, Any]]:
            pointers = await container.rule_set_provider.list_packs()
            return [p.model_dump(mode="json") for p in pointers]

        return await _instrument("list_rule_packs", _run())

    @mcp.tool()
    async def get_rule_pack(
        pack_id: str,
        version: int | None = None,
    ) -> dict[str, Any]:
        """Fetch an immutable RulePackManifest (defaults to the active version, or latest)."""

        async def _run() -> dict[str, Any]:
            target_version = version
            if target_version is None:
                ptr = await container.rule_set_provider.get_pointer(pack_id)
                if ptr is None:
                    return {"error": f"Rule pack '{pack_id}' not found"}
                target_version = ptr.active_version or ptr.latest_version
                if not target_version:
                    return {"error": f"Rule pack '{pack_id}' has no stored versions"}
            manifest = await container.rule_set_provider.get_pack_version(pack_id, target_version)
            if manifest is None:
                return {"error": f"Rule pack '{pack_id}@v{target_version}' not found"}
            return manifest.model_dump(mode="json")

        return await _instrument("get_rule_pack", _run())

    @mcp.tool()
    async def dry_run_evaluate_rule_pack(
        candidate_manifest: dict[str, Any],
        sample_facts: list[dict[str, Any]] | None = None,
        target_node_ids: list[str] | None = None,
        include_active_diff: bool = True,
    ) -> dict[str, Any]:
        """Run a proposed rule pack against the LIVE Symbolic Graph with ZERO side effects and return effective diffs."""

        async def _run() -> dict[str, Any]:
            parsed_manifest = RulePackManifest.model_validate(candidate_manifest)
            parsed_facts = (
                [FactEnvelope.model_validate(item) for item in sample_facts]
                if sample_facts
                else None
            )
            report = await container.rule_dry_run_evaluator.dry_run_evaluate(
                candidate_manifest=parsed_manifest,
                sample_facts=parsed_facts,
                target_node_ids=target_node_ids,
                include_active_diff=include_active_diff,
            )
            return report.model_dump(mode="json")

        return await _instrument("dry_run_evaluate_rule_pack", _run())

    @mcp.tool()
    async def inspect_fact_queue_status(dlq_limit: int = 20) -> dict[str, Any]:
        """Inspect FIFO FactQueue depths, recent dead letters, and passive shadow rule diffs."""
        return await _instrument(
            "inspect_fact_queue_status",
            container.inspect_fact_queue_status(dlq_limit=max(0, min(dlq_limit, 200))),
        )

    @mcp.tool()
    async def list_agent_tasks(
        status: str | None = None,
        task_kind: str | None = None,
        subject_node_id: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Inspect durable AgentTaskQueue depths and tasks (pending/claimed/running/reported/verified)."""

        async def _run() -> dict[str, Any]:
            parsed_status = AgentTaskStatus(status) if status else None
            parsed_kind = AgentTaskKind(task_kind) if task_kind else None
            tasks = await container.agent_task_queue.list_tasks(
                status=parsed_status,
                task_kind=parsed_kind,
                subject_node_id=subject_node_id,
                limit=max(1, min(limit, 200)),
            )
            depth = await container.agent_task_queue.queue_depth()
            return {"depth": depth, "tasks": [t.model_dump(mode="json") for t in tasks]}

        return await _instrument("list_agent_tasks", _run())

    @mcp.tool()
    async def list_workflow_runs(
        subject_node_id: str | None = None,
        workflow_name: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Inspect durable WorkflowRunRecord status across sync and async agent-queued executions."""

        async def _run() -> dict[str, Any]:
            parsed_status = WorkflowRunStatus(status) if status else None
            runs = await container.agent_task_queue.list_workflow_runs(
                subject_node_id=subject_node_id,
                workflow_name=workflow_name,
                status=parsed_status,
                limit=max(1, min(limit, 200)),
            )
            return {"runs": [r.model_dump(mode="json") for r in runs]}

        return await _instrument("list_workflow_runs", _run())

    # ------------------------------------------------------------------
    # Full AppSec Operational & Governance Tools (ONLY in --mode full)
    # ------------------------------------------------------------------
    if mode == "full":

        @mcp.tool()
        async def dispatch_enrichment(vuln_id: str) -> dict[str, Any]:
            """Run matching EnrichmentProviders (e.g. CVE research) and validate applicability."""
            outcome = await container.enrichment_workflow.enrich_vulnerability(vuln_id)
            return outcome.model_dump(mode="json")

        @mcp.tool()
        async def dispatch_reproduction(
            vuln_id: str,
            force_fresh: bool = True,
        ) -> dict[str, Any]:
            """Trigger isolated Stage 1 Synthesis + Stage 2 Cold-Boot Validation for `vuln_id`."""
            outcome = await container.verification_workflow.execute(vuln_id)
            return {
                "vulnerability_id": outcome.vulnerability.node_id,
                "repro_status": outcome.vulnerability.repro_status.value,
                "oracle_node_id": outcome.oracle.node_id,
                "repro_script_ref": outcome.repro_script_ref,
                "trace_artifact_ref": outcome.trace_artifact_ref,
                "stage1_sandbox_id": outcome.stage1_sandbox_id,
                "stage2_sandbox_id": outcome.stage2_sandbox_id,
                "force_fresh": force_fresh,
            }

        @mcp.tool()
        async def request_enforcement_token(bundle_hash: str) -> dict[str, Any]:
            """Validate roll-forward gates and issue a single-use Ed25519 signing challenge."""
            challenge = await container.attestation_gate.request_enforcement_token(bundle_hash)
            return challenge.model_dump(mode="json")

        @mcp.tool()
        async def submit_attestation(token: dict[str, Any]) -> dict[str, Any]:
            """Verify signed Ed25519 HITL attestation token and promote mitigation to enforced."""
            parsed = HITLAttestationToken.model_validate(token)
            ctrl, receipt = await container.attestation_gate.submit_attestation(parsed)
            return {
                "control_id": ctrl.node_id,
                "enforcement_state": ctrl.enforcement_state.value,
                "edge_mode": receipt.mode,
                "confirmed_at": receipt.confirmed_at.isoformat(),
            }

        @mcp.tool()
        async def abort_mitigation_rollback(vuln_id: str, reason: str) -> dict[str, Any]:
            """ZERO-AUTH emergency rollback: atomically unbind active mitigation in <100ms."""
            receipt = await container.rollback_engine.rollback_for_vulnerability(
                vuln_id,
                reason=reason,
                trigger_source="manual_mcp",
            )
            return receipt.model_dump(mode="json")

        @mcp.tool()
        async def propose_rule_pack(
            manifest: dict[str, Any],
            proposed_by: str,
            rationale: str = "",
        ) -> dict[str, Any]:
            """Persist a new immutable candidate RulePackManifest version in `proposed` state."""

            async def _run() -> dict[str, Any]:
                parsed = RulePackManifest.model_validate(manifest)
                proposal = await container.rule_governance.propose_pack(
                    parsed, proposed_by=proposed_by, rationale=rationale
                )
                return proposal.model_dump(mode="json")

            return await _instrument("propose_rule_pack", _run())

        @mcp.tool()
        async def validate_rule_pack_proposal(
            proposal_id: str,
            sample_facts: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            """Run static linting + live-graph dry-run replay to advance a proposal to `validated`."""

            async def _run() -> dict[str, Any]:
                parsed_facts = (
                    [FactEnvelope.model_validate(item) for item in sample_facts]
                    if sample_facts
                    else None
                )
                proposal = await container.rule_governance.validate_proposal(
                    proposal_id, sample_facts=parsed_facts
                )
                return proposal.model_dump(mode="json")

            return await _instrument("validate_rule_pack_proposal", _run())

        @mcp.tool()
        async def deploy_shadow_rule_pack(
            proposal_id: str,
            actor: str = "appsec",
        ) -> dict[str, Any]:
            """Attach a validated rule pack proposal as live passive shadow version for diff telemetry."""

            async def _run() -> dict[str, Any]:
                pointer = await container.rule_governance.deploy_shadow_pack(
                    proposal_id, actor=actor
                )
                return pointer.model_dump(mode="json")

            return await _instrument("deploy_shadow_rule_pack", _run())

        @mcp.tool()
        async def request_rule_promotion_challenge(proposal_id: str) -> dict[str, Any]:
            """Mint a single-use Ed25519 challenge-nonce payload to authorize promoting a rule pack."""

            async def _run() -> dict[str, Any]:
                challenge = await container.rule_governance.request_promotion_challenge(proposal_id)
                return challenge.model_dump(mode="json")

            return await _instrument("request_rule_promotion_challenge", _run())

        @mcp.tool()
        async def promote_rule_pack(token: dict[str, Any]) -> dict[str, Any]:
            """Verify signed Ed25519 HITL attestation token, burn nonce, and promote rule pack to ACTIVE."""

            async def _run() -> dict[str, Any]:
                parsed = RulePromotionAttestationToken.model_validate(token)
                pointer = await container.rule_governance.promote_rule_pack(parsed)
                return pointer.model_dump(mode="json")

            return await _instrument("promote_rule_pack", _run())

        @mcp.tool()
        async def compile_evidence_bundle(
            vuln_id: str,
            control_id: str,
            observation_window_hours: int = 24,
            evaluated_requests: int = 1_000_000,
            simulated_drops: int = 0,
            false_positive_probability: float = 0.0,
            p99_latency_delta_ms: float = 0.05,
        ) -> dict[str, Any]:
            """Compile shadow telemetry into a content-addressed EvidenceBundle ready for HITL sign-off."""

            async def _run() -> dict[str, Any]:
                telemetry = ShadowTelemetryDigest(
                    observation_window_hours=observation_window_hours,
                    evaluated_requests=evaluated_requests,
                    simulated_drops=simulated_drops,
                    false_positive_probability=false_positive_probability,
                    p99_latency_delta_ms=p99_latency_delta_ms,
                )
                ctrl, bundle = await container.mitigation_workflow.compile_evidence_bundle(
                    vuln_id=vuln_id,
                    control_id=control_id,
                    telemetry=telemetry,
                )
                return {
                    "control": ctrl.model_dump(mode="json"),
                    "evidence_bundle": bundle.model_dump(mode="json"),
                }

            return await _instrument("compile_evidence_bundle", _run())

        @mcp.tool()
        async def rollback_rule_pack(
            pack_id: str,
            reason: str,
            target_version: int | None = None,
        ) -> dict[str, Any]:
            """ZERO-AUTH <100ms atomic rule pack rollback to previous active version (bypasses FIFO queue)."""

            async def _run() -> dict[str, Any]:
                receipt = await container.rule_governance.rollback_rule_pack(
                    pack_id,
                    reason=reason,
                    target_version=target_version,
                    trigger_source="manual_mcp",
                )
                return receipt.model_dump(mode="json")

            return await _instrument("rollback_rule_pack", _run())

        @mcp.tool()
        async def claim_agent_task(
            agent_id: str,
            task_kinds: list[str] | None = None,
            lease_seconds: float = 120.0,
            max_items: int = 1,
        ) -> dict[str, Any]:
            """Claim pending agent task(s) from AgentTaskQueue with exclusive lease & group cap."""

            async def _run() -> dict[str, Any]:
                parsed_kinds = [AgentTaskKind(k) for k in task_kinds] if task_kinds else None
                claimed = await container.agent_task_coordinator.claim_next(
                    agent_id=agent_id,
                    task_kinds=parsed_kinds,
                    lease_seconds=lease_seconds,
                    max_items=max(1, min(max_items, 10)),
                    max_in_flight_per_group=container.settings.agent_task_max_in_flight_per_group,
                )
                return {"claimed": [t.model_dump(mode="json") for t in claimed]}

            return await _instrument("claim_agent_task", _run())

        @mcp.tool()
        async def heartbeat_agent_task(
            task_id: str,
            lease_id: str,
            agent_id: str,
            extend_lease_s: float = 60.0,
            progress_message: str = "",
            progress_pct: float | None = None,
        ) -> dict[str, Any]:
            """Extend an active agent task lease, update progress, and check cancel_requested."""

            async def _run() -> dict[str, Any]:
                resp = await container.agent_task_coordinator.heartbeat(
                    task_id=task_id,
                    lease_id=lease_id,
                    agent_id=agent_id,
                    extend_lease_s=extend_lease_s,
                    progress_message=progress_message,
                    progress_pct=progress_pct,
                )
                return resp.model_dump(mode="json")

            return await _instrument("heartbeat_agent_task", _run())

        @mcp.tool()
        async def report_agent_task_result(
            task_id: str,
            agent_id: str,
            status: str = "succeeded",
            payload: dict[str, Any] | None = None,
            lease_id: str | None = None,
            callback_token: str | None = None,
            error_message: str = "",
        ) -> dict[str, Any]:
            """Submit a typed untrusted agent proposal report for deterministic verification."""

            async def _run() -> dict[str, Any]:
                report = AgentTaskReport.model_validate(
                    {
                        "task_id": task_id,
                        "lease_id": lease_id,
                        "agent_id": agent_id,
                        "status": status,
                        "payload": payload or {},
                        "error_message": error_message,
                    }
                )
                task, fact = await container.agent_task_coordinator.submit_report(
                    report,
                    callback_token=callback_token,
                    verify_token=True,
                )
                if container.settings.watchers_auto_reconcile:
                    await container.fact_reconciler.drain_queue(consumer_id="mcp-agent-report")
                latest = await container.agent_task_queue.get_task(task.task_id) or task
                run = await container.agent_task_queue.get_workflow_run(latest.run_id)
                return {
                    "task": latest.model_dump(mode="json"),
                    "workflow_run": run.model_dump(mode="json") if run else None,
                    "fact_id": fact.fact_id,
                }

            return await _instrument("report_agent_task_result", _run())

    return mcp
