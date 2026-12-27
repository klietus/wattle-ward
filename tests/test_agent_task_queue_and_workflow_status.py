"""End-to-end tests for durable AgentTaskQueue, async agent reporting, and WorkflowRunRecord persistence."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from wattle_ward_core.domain.agent_tasks import AgentTaskReport
from wattle_ward_core.domain.enums import (
    AgentTaskKind,
    AgentTaskStatus,
    ControlType,
    DataSensitivity,
    EnforcementState,
    EnrichmentStatus,
    ExposureTier,
    NodeType,
    OracleAssertionType,
    ReachabilityVerdict,
    ReproStatus,
    TrustRing,
    VulnerabilitySourceType,
    WorkflowRunStatus,
)
from wattle_ward_core.domain.ingestion import FeedEventEnvelope
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.mcp.server import build_mcp_server


async def test_async_agent_task_queue_end_to_end_cascade_and_restart_durability(
    tmp_path: Path,
) -> None:
    """In async_queue mode, FactReconciler enqueues durable tasks without blocking; external agents
    claim, heartbeat, and report typed proposals via HTTP; deterministic workflows verify and commit
    every stage; and durable WorkflowRunRecords survive container restart."""
    data_dir = str(tmp_path / "async_e2e")
    settings = WattleWardSettings(
        data_dir=data_dir,
        enable_reactive_workflows=True,
        workflow_execution_mode="async_queue",
    )

    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle(
            {
                "kind": "environment",
                "node_id": "env:prod",
                "name": "prod",
                "tier": TrustRing.RING_0.value,
                "exposure_tier": ExposureTier.INTERNET_FACING.value,
            }
        )
        await c.deployment_watcher.handle(
            {
                "kind": "service",
                "node_id": "svc:payments",
                "name": "payments",
                "environment_id": "env:prod",
                "trust_ring": TrustRing.RING_0.value,
                "data_sensitivity": [DataSensitivity.PCI.value],
            }
        )

        # 1. Ingest CVE finding -> FactReconciler immediately enqueues ENRICH_FINDING task & ACKs!
        res = await c.ingest_feed_event(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="async-cve-1",
                entity_key="CVE-2026-0812",
                payload={
                    "external_id": "VULN-ASYNC-1",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-0812",
                    "cwe_id": "CWE-89",
                    "cwe_severity": 9.4,
                    "affected_service": "svc:payments",
                    "affected_version": "1.2.0",
                    "trust_ring": TrustRing.RING_0.value,
                },
            )
        )
        vuln_id = res["dispatched"][0]["vulnerability_id"]
        assert (await c.fact_queue.depth())["pending"] == 0

        app = create_app(container=c)
        client = TestClient(app)

        # Verify durable WorkflowRunRecord is AWAITING_AGENT & task is PENDING
        runs_resp = client.get("/workflows/runs", params={"subject_node_id": vuln_id})
        assert runs_resp.status_code == 200
        runs = runs_resp.json()["runs"]
        assert len(runs) == 1
        assert runs[0]["workflow_name"] == "enrichment"
        assert runs[0]["status"] == WorkflowRunStatus.AWAITING_AGENT.value

        # 2. Enrichment worker claims task, heartbeats, and reports EnrichmentResult
        claim1 = client.post(
            "/agent-tasks/claim",
            json={
                "agent_id": "cve-researcher-1",
                "task_kinds": [AgentTaskKind.ENRICH_FINDING.value],
            },
        )
        assert claim1.status_code == 200
        enrich_task = claim1.json()["claimed"][0]
        assert enrich_task["task_kind"] == AgentTaskKind.ENRICH_FINDING.value

        hb1 = client.post(
            f"/agent-tasks/{enrich_task['task_id']}/heartbeat",
            json={
                "lease_id": enrich_task["lease_id"],
                "agent_id": "cve-researcher-1",
                "progress_message": "Querying OSV & repo AST",
                "progress_pct": 50.0,
            },
        )
        assert hb1.status_code == 200
        assert hb1.json()["status"] == AgentTaskStatus.RUNNING.value
        assert hb1.json()["cancel_requested"] is False

        # Unauthorized report (wrong agent / missing lease & token) MUST be rejected with 403
        unauth = client.post(
            f"/agent-tasks/{enrich_task['task_id']}/report",
            json={
                "agent_id": "rogue-agent",
                "status": "succeeded",
                "payload": {},
            },
        )
        assert unauth.status_code == 403

        # Malformed report payload MUST be rejected with 422 before hitting CAS / FactQueue
        bad_schema = client.post(
            f"/agent-tasks/{enrich_task['task_id']}/report",
            json={
                "agent_id": "cve-researcher-1",
                "lease_id": enrich_task["lease_id"],
                "status": "succeeded",
                "payload": {"bogus_field": True},
            },
        )
        assert bad_schema.status_code == 422

        # Valid EnrichmentResult report -> FactQueue AGENT_TASK_REPORTED -> deterministic commit ->
        # automatically triggers SYNTHESIZE_REPRODUCTION task!
        rep1 = client.post(
            f"/agent-tasks/{enrich_task['task_id']}/report",
            json={
                "agent_id": "cve-researcher-1",
                "lease_id": enrich_task["lease_id"],
                "model_version": "researcher-v1",
                "status": "succeeded",
                "payload": {
                    "provider_id": "cve-researcher-1",
                    "status": EnrichmentStatus.VALIDATED.value,
                    "cve_id": "CVE-2026-0812",
                    "cwe_id": "CWE-89",
                    "cwe_severity": 9.4,
                    "reachability_verdict": ReachabilityVerdict.REACHABLE.value,
                    "in_use": True,
                },
                "cost": {"tokens_input": 420, "tokens_output": 180, "duration_ms": 620.0},
            },
        )
        assert rep1.status_code == 200
        assert rep1.json()["task"]["status"] == AgentTaskStatus.VERIFIED.value
        assert rep1.json()["workflow_run"]["status"] == WorkflowRunStatus.COMPLETED.value

        # 3. Red-cell agent (Decepticon) claims SYNTHESIZE_REPRODUCTION & reports ReportResultPayload
        claim2 = client.post(
            "/agent-tasks/claim",
            json={
                "agent_id": "decepticon-red-1",
                "task_kinds": [AgentTaskKind.SYNTHESIZE_REPRODUCTION.value],
            },
        )
        assert claim2.status_code == 200
        repro_task = claim2.json()["claimed"][0]
        assert "rules_of_engagement" in repro_task["input_payload"]

        repro_script = (
            "#!/bin/sh\n"
            'if [ "$WATTLE_BOUND_CONTROLS" = "1" ] || [ "$WATTLE_PATCHED" = "1" ]; then\n'
            '  echo "MITIGATED_403"\n'
            "  exit 1\n"
            "fi\n"
            'echo "EXPLOIT_CONFIRMED"\n'
            "exit 0\n"
        )
        rep2 = client.post(
            f"/agent-tasks/{repro_task['task_id']}/report",
            json={
                "agent_id": "decepticon-red-1",
                "lease_id": repro_task["lease_id"],
                "status": "succeeded",
                "payload": {
                    "repro_script": repro_script,
                    "oracle_spec": {
                        "assertion_type": OracleAssertionType.REGEX_MATCH.value,
                        "expected_value": "EXPLOIT_CONFIRMED",
                    },
                    "execution_trace": base64.b64encode(b"stage1-decepticon-trace").decode("ascii"),
                },
            },
        )
        assert rep2.status_code == 200
        assert rep2.json()["task"]["status"] == AgentTaskStatus.VERIFIED.value
        assert rep2.json()["workflow_run"]["status"] == WorkflowRunStatus.COMPLETED.value
        assert rep2.json()["workflow_run"]["outcome_summary"]["repro_status"] == "confirmed"

        vuln_confirmed = await c.graph_service.get_node(vuln_id)
        assert isinstance(vuln_confirmed, VulnerabilityNode)
        assert vuln_confirmed.repro_status == ReproStatus.CONFIRMED

        # 4. Stage 2 confirmation automatically queued BOTH mitigation + code remediation tasks!
        pending_after_confirm = client.get(
            "/agent-tasks", params={"status": AgentTaskStatus.PENDING.value}
        ).json()["tasks"]
        pending_kinds = {t["task_kind"] for t in pending_after_confirm}
        assert {
            AgentTaskKind.SYNTHESIZE_MITIGATION.value,
            AgentTaskKind.SYNTHESIZE_PATCH.value,
        }.issubset(pending_kinds)

        # Claim & report SYNTHESIZE_MITIGATION -> deterministic replay + shadow ControlNode!
        claim3 = client.post(
            "/agent-tasks/claim",
            json={
                "agent_id": "autobot-blue-1",
                "task_kinds": [AgentTaskKind.SYNTHESIZE_MITIGATION.value],
            },
        )
        mit_task = claim3.json()["claimed"][0]
        rep3 = client.post(
            f"/agent-tasks/{mit_task['task_id']}/report",
            json={
                "agent_id": "autobot-blue-1",
                "lease_id": mit_task["lease_id"],
                "status": "succeeded",
                "payload": {
                    "control_type": ControlType.WAF_RULE.value,
                    "mitigation_artifact": '{"rule":"block_sqli_payments"}',
                    "rollback_spec": '{"action":"delete_rule","rule":"block_sqli_payments"}',
                    "target_cwe_id": "CWE-89",
                },
            },
        )
        assert rep3.status_code == 200
        assert rep3.json()["task"]["status"] == AgentTaskStatus.VERIFIED.value
        assert rep3.json()["workflow_run"]["status"] == WorkflowRunStatus.COMPLETED.value

        controls = await c.graph_service.list_nodes(NodeType.CONTROL)
        assert len(controls) == 1
        assert isinstance(controls[0], ControlNode)
        assert controls[0].enforcement_state == EnforcementState.SHADOW

        # Claim & report SYNTHESIZE_PATCH via MCP tools!
        ro_mcp = build_mcp_server(c, mode="readonly")
        await ro_mcp.call_tool("list_agent_tasks", {"subject_node_id": vuln_id})
        await ro_mcp.call_tool("list_workflow_runs", {"subject_node_id": vuln_id})
        full_mcp = build_mcp_server(c, mode="full")
        await full_mcp.call_tool(
            "claim_agent_task",
            {
                "agent_id": "autobot-patch-1",
                "task_kinds": [AgentTaskKind.SYNTHESIZE_PATCH.value],
            },
        )
        claimed_patches = await c.agent_task_queue.list_tasks(
            status=AgentTaskStatus.CLAIMED, task_kind=AgentTaskKind.SYNTHESIZE_PATCH
        )
        assert len(claimed_patches) == 1
        patch_task = claimed_patches[0]
        await full_mcp.call_tool(
            "heartbeat_agent_task",
            {
                "task_id": patch_task.task_id,
                "lease_id": patch_task.lease_id,
                "agent_id": "autobot-patch-1",
                "progress_pct": 80.0,
            },
        )
        await full_mcp.call_tool(
            "report_agent_task_result",
            {
                "task_id": patch_task.task_id,
                "lease_id": patch_task.lease_id,
                "agent_id": "autobot-patch-1",
                "status": "succeeded",
                "payload": {
                    "target_files": ["src/payments/query.py"],
                    "unified_diff": "--- a/src/payments/query.py\n+++ b/src/payments/query.py\n@@ -1 +1 @@\n-raw\n+parameterized\n",
                    "summary": "Parameterize SQL query",
                    "line_churn": 2,
                },
            },
        )
        patch_done = await c.agent_task_queue.get_task(patch_task.task_id)
        assert patch_done is not None
        assert patch_done.status == AgentTaskStatus.VERIFIED

        # Inspect single workflow run endpoint
        run_detail = client.get(f"/workflows/runs/{patch_done.run_id}")
        assert run_detail.status_code == 200
        assert run_detail.json()["run"]["status"] == WorkflowRunStatus.COMPLETED.value
        assert run_detail.json()["run"]["outcome_summary"]["ready_for_appsec_pr"] is True

    # 5. Restart container against SAME SQLite data_dir -> all 4 durable WorkflowRunRecords survive!
    async with WattleWardContainer(settings) as restarted:
        persisted_runs = await restarted.agent_task_queue.list_workflow_runs(
            subject_node_id=vuln_id
        )
        assert len(persisted_runs) == 4
        assert all(r.status == WorkflowRunStatus.COMPLETED for r in persisted_runs)
        assert {r.workflow_name for r in persisted_runs} == {
            "enrichment",
            "two_stage_verification",
            "mitigation_synthesis",
            "code_remediation",
        }


async def test_agent_task_callback_token_cancel_reaper_and_sync_workflow_tracking(
    tmp_path: Path,
) -> None:
    """Verify push callback_token auth, cooperative cancellation, lease expiry reaping,
    scheduled agent_task_reaper job, and durable WorkflowRunRecord tracking in sync mode."""
    # 1. Sync mode still records durable WorkflowRunRecords!
    sync_settings = WattleWardSettings(
        data_dir=str(tmp_path / "sync_tracked"),
        enable_reactive_workflows=True,
        workflow_execution_mode="sync",
    )
    async with WattleWardContainer(sync_settings) as c_sync:
        res = await c_sync.ingest_feed_event(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="sync-track-1",
                entity_key="CVE-2026-0812",
                payload={
                    "external_id": "VULN-SYNC-1",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-0812",
                    "affected_service": "svc:billing",
                    "affected_version": "1.2.0",
                },
            )
        )
        vid = res["dispatched"][0]["vulnerability_id"]
        runs = await c_sync.agent_task_queue.list_workflow_runs(subject_node_id=vid)
        assert len(runs) == 4
        assert all(r.execution_mode == "sync" for r in runs)
        assert all(r.status == WorkflowRunStatus.COMPLETED for r in runs)

    # 2. Push callback_token auth + cooperative cancellation + reaper exhaustion
    async_settings = WattleWardSettings(
        data_dir=str(tmp_path / "reap_cancel"),
        enable_reactive_workflows=False,
        workflow_execution_mode="async_queue",
    )
    async with WattleWardContainer(async_settings) as c:
        await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:reap-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:auth",
            }
        )
        dispatched = await c.agent_task_coordinator.dispatch_workflow_task(
            workflow_name="enrichment",
            subject_node_id="vuln:reap-1",
            max_attempts=1,
        )
        assert dispatched.callback_token is not None

        # Push sidecar submits failed report authenticated strictly by X-Wattle-Callback-Token
        app = create_app(container=c)
        client = TestClient(app)
        bad_tok = client.post(
            f"/agent-tasks/{dispatched.task.task_id}/report",
            headers={"X-Wattle-Callback-Token": "wrong-token"},
            json={"agent_id": "push-agent", "status": "failed", "error_message": "boom"},
        )
        assert bad_tok.status_code == 403

        ok_push = client.post(
            f"/agent-tasks/{dispatched.task.task_id}/report",
            headers={"X-Wattle-Callback-Token": dispatched.callback_token},
            json={"agent_id": "push-agent", "status": "failed", "error_message": "upstream_503"},
        )
        assert ok_push.status_code == 200
        assert ok_push.json()["task"]["status"] == AgentTaskStatus.FAILED.value
        assert ok_push.json()["workflow_run"]["status"] == WorkflowRunStatus.FAILED.value

        # Dispatch second task, claim, expire lease -> reaper marks EXPIRED & run FAILED
        dispatched2 = await c.agent_task_coordinator.dispatch_workflow_task(
            workflow_name="two_stage_verification",
            subject_node_id="vuln:reap-1",
            idempotency_key="reap-test-2",
            max_attempts=1,
        )
        t0 = datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC)
        claimed = await c.agent_task_coordinator.claim_next(
            agent_id="stale-worker",
            lease_seconds=30.0,
            now=t0,
        )
        assert len(claimed) == 1
        reaped = await c.agent_task_coordinator.reap_expired_tasks(now=t0 + timedelta(seconds=60))
        assert len(reaped) == 1
        assert reaped[0].status == AgentTaskStatus.EXPIRED
        failed_run = await c.agent_task_queue.get_workflow_run(dispatched2.run.run_id)
        assert failed_run is not None
        assert failed_run.status == WorkflowRunStatus.FAILED

        # Dispatch third task, cancel via HTTP endpoint
        dispatched3 = await c.agent_task_coordinator.dispatch_workflow_task(
            workflow_name="enrichment",
            subject_node_id="vuln:reap-1",
            idempotency_key="cancel-test-3",
        )
        cancel_resp = client.post(
            f"/agent-tasks/{dispatched3.task.task_id}/cancel",
            json={"reason": "superseded_by_hotfix"},
        )
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["status"] == AgentTaskStatus.CANCELLED.value
        cancelled_run = await c.agent_task_queue.get_workflow_run(dispatched3.run.run_id)
        assert cancelled_run is not None
        assert cancelled_run.status == WorkflowRunStatus.CANCELLED

        # Verify `agent_task_reaper` is registered in DistributedWorkerCoordinator
        status = await c.worker_coordinator.get_status()
        assert "agent_task_reaper" in {j["job_id"] for j in status["jobs"]}

        # Verify /agent-tasks/reap HTTP endpoint, filters, error branches & cancel_tasks_for_subject
        assert client.post("/agent-tasks/reap").status_code == 200
        assert client.get(f"/agent-tasks/{dispatched3.task.task_id}").status_code == 200
        assert client.get("/agent-tasks/does-not-exist").status_code == 404
        assert client.get("/workflows/runs/does-not-exist").status_code == 404
        assert client.get("/agent-tasks", params={"status": "not-a-status"}).status_code == 422
        assert client.get("/workflows/runs", params={"status": "not-a-status"}).status_code == 422
        assert (
            client.post(
                "/agent-tasks/does-not-exist/heartbeat",
                json={"lease_id": "x", "agent_id": "a"},
            ).status_code
            == 404
        )
        assert client.post("/agent-tasks/does-not-exist/cancel").status_code == 404
        assert (
            client.get(
                "/agent-tasks",
                params={
                    "status": AgentTaskStatus.CANCELLED.value,
                    "task_kind": AgentTaskKind.ENRICH_FINDING.value,
                    "subject_node_id": "vuln:reap-1",
                    "run_id": dispatched3.run.run_id,
                },
            ).status_code
            == 200
        )

        # Cooperative subject-wide cancellation & heartbeat lease mismatch (409)
        dispatched4 = await c.agent_task_coordinator.dispatch_workflow_task(
            workflow_name="enrichment",
            subject_node_id="vuln:reap-1",
            idempotency_key="cancel-subject-4",
        )
        claimed4 = await c.agent_task_coordinator.claim_next(
            agent_id="worker-4", lease_seconds=60.0
        )
        assert len(claimed4) == 1
        assert (
            client.post(
                f"/agent-tasks/{claimed4[0].task_id}/heartbeat",
                json={"lease_id": "wrong-lease", "agent_id": "worker-4"},
            ).status_code
            == 409
        )
        cancelled_all = await c.agent_task_coordinator.cancel_tasks_for_subject(
            "vuln:reap-1", reason="vuln_superseded"
        )
        assert any(t.task_id == dispatched4.task.task_id for t in cancelled_all)
        hb_after_cancel = await c.agent_task_coordinator.heartbeat(
            task_id=claimed4[0].task_id,
            lease_id=claimed4[0].lease_id or "",
            agent_id="worker-4",
        )
        assert hb_after_cancel.cancel_requested is True
        assert hb_after_cancel.cancel_reason == "vuln_superseded"

        # Verify AgentTaskReport validation helper works directly
        _ = AgentTaskReport(task_id="t1", agent_id="a1", status="cancelled")
