"""Runtime tests: FastAPI HMAC webhooks, zero-auth rollback, MCP readonly vs full, DI, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from wattle_ward_core.domain.auth import Role, permissions_for_roles
from wattle_ward_core.domain.enums import EnforcementState, VulnerabilitySourceType
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.api.auth import compute_webhook_signature
from wattle_ward_runtime.cli import main as cli_main
from wattle_ward_runtime.cli import run_demo, run_healthcheck, run_worker_loop
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.mcp.server import build_mcp_server


async def test_fastapi_hmac_webhooks_ci_gate_and_zero_auth_rollback(tmp_path: Path) -> None:
    secret = "super-secret-webhook-key"
    settings = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path),
        webhook_secret=secret,
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/healthz")).status_code == 200
            ready = await client.get("/readyz")
            assert ready.status_code == 200
            assert ready.json()["decision_model"] == "local-calibrated-rules"

            # Unsigned webhook MUST be rejected with 401 in prod mode
            finding_body = json.dumps(
                {
                    "external_id": "VULN-API-1",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-0812",
                    "affected_service": "svc:api",
                }
            ).encode("utf-8")
            unauth = await client.post(
                "/webhooks/findings",
                content=finding_body,
                headers={"Content-Type": "application/json"},
            )
            assert unauth.status_code == 401

            # Signed webhook succeeds and routes through calibrated gate
            sig = compute_webhook_signature(secret, finding_body)
            signed_resp = await client.post(
                "/webhooks/findings",
                content=finding_body,
                headers={
                    "Content-Type": "application/json",
                    "X-Wattle-Signature-256": sig,
                    "X-Wattle-Delivery-Id": "api-del-1",
                },
            )
            assert signed_resp.status_code == 200
            vuln_id = signed_resp.json()["dispatched"][0]["vulnerability_id"]

            # Exercise remaining webhook endpoints with valid signatures
            for endpoint, payload in [
                (
                    "/webhooks/deployments",
                    {"kind": "service", "node_id": "svc:api", "name": "api"},
                ),
                (
                    "/webhooks/docs-as-code",
                    {"doc_type": "adr", "adr_id": "ADR-9", "title": "Zero Auth Rollback"},
                ),
                (
                    "/webhooks/jira",
                    {"entity_kind": "ticket", "external_key": "SEC-99", "state": "active"},
                ),
                (
                    "/webhooks/github",
                    {"repo": "org/api", "pr_number": 9, "title": "PR 9", "status": "open"},
                ),
            ]:
                raw = json.dumps(payload).encode("utf-8")
                r = await client.post(
                    endpoint,
                    content=raw,
                    headers={
                        "Content-Type": "application/json",
                        "X-Hub-Signature-256": compute_webhook_signature(secret, raw),
                    },
                )
                assert r.status_code == 200

            # Mint an authenticated System JWT for prod control-plane endpoints
            admin_pair = await container.system_token_service.issue_token_pair(
                subject="sec-ops@infra.internal",
                roles=[Role.ADMIN],
                permissions=permissions_for_roles([Role.ADMIN]),
            )
            auth_headers = {"Authorization": f"Bearer {admin_pair.access_token}"}

            metrics_resp = await client.get("/gates/metrics", headers=auth_headers)
            assert metrics_resp.status_code == 200
            assert len(metrics_resp.json()) >= 1
            assert (await client.post("/gates/flush", headers=auth_headers)).status_code == 200

            # Verify, shadow, and Ed25519 enforce a control, then trigger ZERO-AUTH rollback!
            await container.verification_workflow.execute(vuln_id)
            mit = await container.mitigation_workflow.synthesize_and_shadow(
                vuln_id,
                shadow_telemetry=ShadowTelemetryDigest(
                    observation_window_hours=24,
                    evaluated_requests=10_000_000,
                    simulated_drops=0,
                    false_positive_probability=0.0,
                    p99_latency_delta_ms=0.05,
                ),
            )
            assert mit.evidence_bundle is not None
            kp = generate_ed25519_keypair("sec@infra.internal")
            container.key_verifier.register_key(kp.authorized_key)
            chal = await container.attestation_gate.request_enforcement_token(
                mit.evidence_bundle.bundle_id
            )
            await container.attestation_gate.submit_attestation(kp.sign_challenge(chal))

            # Exercise /webhooks/controls updating health & telemetry via PolicyControlWatcher
            ctrl_payload = json.dumps(
                {
                    "control_id": mit.control.node_id,
                    "health_check_status": "healthy",
                    "active_error_budget_consumption": 0.01,
                    "shadow_telemetry_digest": {"p99_latency_delta_ms": 0.05},
                }
            ).encode("utf-8")
            ctrl_resp = await client.post(
                "/webhooks/controls",
                content=ctrl_payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Wattle-Signature-256": compute_webhook_signature(secret, ctrl_payload),
                },
            )
            assert ctrl_resp.status_code == 200

            # Emergency rollback is strictly behind AuthN (401 unauthenticated, 200 authenticated)!
            unauth_rb = await client.post(
                f"/emergency/rollback/{vuln_id}",
                json={"reason": "unauth_attempt"},
            )
            assert unauth_rb.status_code == 401

            rb_resp = await client.post(
                f"/emergency/rollback/{vuln_id}",
                headers=auth_headers,
                json={"reason": "5xx_spike"},
            )
            assert rb_resp.status_code == 200
            assert rb_resp.json()["within_slo"] is True
            assert rb_resp.json()["trigger_source"] == "auth_http:sec-ops@infra.internal"

            # CI Regression Gate endpoint
            ci_resp = await client.post(
                "/ci/regression-gate",
                headers=auth_headers,
                json={
                    "service_id": "svc:api",
                    "candidate_image_digest": "img:api:patched-v2",
                },
            )
            assert ci_resp.status_code == 200
            assert ci_resp.json()["passed"] is True

            # Dependency reachability query endpoint
            reach_resp = await client.get(
                "/reachability/dependency?package=pyyaml&symbols=load",
                headers=auth_headers,
            )
            assert reach_resp.status_code == 200
            assert reach_resp.json()["package_name"] == "pyyaml"

            # Prometheus /metrics and JSON /telemetry/snapshot endpoints
            prom_resp = await client.get("/metrics", headers=auth_headers)
            assert prom_resp.status_code == 200
            assert "text/plain" in prom_resp.headers["content-type"]
            assert "wattle_ward_http_requests_total" in prom_resp.text
            assert "wattle_ward_rollback_duration_ms_count" in prom_resp.text

            tel_resp = await client.get("/telemetry/snapshot?limit=20", headers=auth_headers)
            assert tel_resp.status_code == 200
            tel_body = tel_resp.json()
            assert tel_body["metrics"]["provider_id"] == "local"
            assert len(tel_body["recent_spans"]) >= 1

            # Multi-environment application lookup endpoint
            app_env_resp = await client.get(
                "/applications/app:checkout/environments",
                headers=auth_headers,
            )
            assert app_env_resp.status_code == 200
            assert app_env_resp.json()["application_id"] == "app:checkout"


async def test_mcp_readonly_vs_full_modes_and_tool_execution(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        ro_mcp = build_mcp_server(container, mode="readonly")
        full_mcp = build_mcp_server(container, mode="full")

        ro_tools = {t.name for t in await ro_mcp.list_tools()}
        full_tools = {t.name for t in await full_mcp.list_tools()}

        assert len(ro_tools) == 17
        assert len(full_tools) == 32
        assert "list_agent_tasks" in ro_tools
        assert "list_workflow_runs" in ro_tools
        assert "claim_agent_task" not in ro_tools
        assert "report_agent_task_result" not in ro_tools
        assert {
            "claim_agent_task",
            "heartbeat_agent_task",
            "report_agent_task_result",
        }.issubset(full_tools)
        assert "check_dependency_reachability" in ro_tools
        assert "get_telemetry_snapshot" in ro_tools
        assert "list_application_environments" in ro_tools
        assert "describe_rule_dsl" in ro_tools
        assert "dry_run_evaluate_rule_pack" in ro_tools
        assert "inspect_fact_queue_status" in ro_tools
        assert "abort_mitigation_rollback" not in ro_tools
        assert "submit_attestation" not in ro_tools
        assert "promote_rule_pack" not in ro_tools
        assert "rollback_rule_pack" not in ro_tools
        assert {
            "dispatch_enrichment",
            "dispatch_reproduction",
            "request_enforcement_token",
            "submit_attestation",
            "abort_mitigation_rollback",
            "propose_rule_pack",
            "validate_rule_pack_proposal",
            "deploy_shadow_rule_pack",
            "request_rule_promotion_challenge",
            "promote_rule_pack",
            "rollback_rule_pack",
        }.issubset(full_tools)

        # Exercise MCP tool calls through FastMCP
        intake = await container.intake_service.ingest_finding(
            {
                "node_id": "vuln:mcp1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:mcp",
            }
        )
        await full_mcp.call_tool("dispatch_enrichment", {"vuln_id": intake.vulnerability.node_id})
        await full_mcp.call_tool("dispatch_reproduction", {"vuln_id": intake.vulnerability.node_id})
        await container.mitigation_workflow.synthesize_and_shadow(
            intake.vulnerability.node_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.05,
            ),
        )

        unresolved = await ro_mcp.call_tool(
            "list_unresolved_vulnerabilities", {"state": "shadow_complete"}
        )
        assert unresolved is not None
        bundle_res = await ro_mcp.call_tool(
            "get_evidence_bundle", {"vuln_id": intake.vulnerability.node_id}
        )
        assert bundle_res is not None
        blast_res = await ro_mcp.call_tool(
            "query_symbolic_blast_radius",
            {"target_symbol": intake.vulnerability.node_id, "depth": 2},
        )
        assert blast_res is not None
        ctrl_res = await ro_mcp.call_tool("verify_compensating_controls", {"service_id": "svc:mcp"})
        assert ctrl_res is not None
        changelog = await ro_mcp.call_tool("get_posture_changelog", {})
        assert changelog is not None
        dep_lin = await ro_mcp.call_tool(
            "get_deployment_lineage", {"commit_sha": "abc", "env": "prod"}
        )
        assert dep_lin is not None
        reach_res = await ro_mcp.call_tool(
            "check_dependency_reachability", {"package_name": "pyyaml"}
        )
        assert reach_res is not None
        tel_tool_res = await ro_mcp.call_tool("get_telemetry_snapshot", {"span_limit": 10})
        assert tel_tool_res is not None
        app_envs_res = await ro_mcp.call_tool(
            "list_application_environments", {"application_id": "app:checkout"}
        )
        assert app_envs_res is not None
        missing_trace = await ro_mcp.call_tool(
            "inspect_reasoning_trace", {"decision_id": "missing"}
        )
        assert missing_trace is not None

        # Exercise request_enforcement_token + submit_attestation via MCP full mode
        canon_before = await container.graph_service.build_canonical_vulnerability(
            intake.vulnerability.node_id
        )
        assert canon_before.evidence_bundle_hash is not None
        kp_mcp = generate_ed25519_keypair("sec-mcp@infra.internal")
        container.key_verifier.register_key(kp_mcp.authorized_key)
        chal_res = await full_mcp.call_tool(
            "request_enforcement_token", {"bundle_hash": canon_before.evidence_bundle_hash}
        )
        assert chal_res is not None
        challenge_obj = await container.attestation_gate.request_enforcement_token(
            canon_before.evidence_bundle_hash
        )
        signed_tok = kp_mcp.sign_challenge(challenge_obj)
        att_res = await full_mcp.call_tool(
            "submit_attestation", {"token": signed_tok.model_dump(mode="json")}
        )
        assert att_res is not None

        # Emergency rollback via MCP full mode
        rb = await full_mcp.call_tool(
            "abort_mitigation_rollback",
            {"vuln_id": intake.vulnerability.node_id, "reason": "mcp_abort"},
        )
        assert rb is not None
        canon = await container.graph_service.build_canonical_vulnerability(
            intake.vulnerability.node_id
        )
        assert canon.enforcement_state == EnforcementState.ROLLED_BACK


async def test_di_switching_jev_backend_and_async_cli_helpers(tmp_path: Path) -> None:
    # Verify DI selects JevHTTPDecisionModel cleanly via WattleWardSettings
    jev_settings = WattleWardSettings(
        data_dir=str(tmp_path / "jev"),
        decision_model_backend="jev",
        jev_endpoint="https://api.typesafe.ai/v1/systemone",
    )
    async with WattleWardContainer(jev_settings) as c:
        assert c.decision_model.model_id == "jev-latest"

    # Run end-to-end demo & worker helpers
    summary = await run_demo()
    assert summary["status"] == "ok"
    assert summary["enrichment_status"] == "validated"
    assert summary["repro_status_confirmed"] == "confirmed"
    assert summary["remediation_ready"] is True
    assert len(summary["naked_repro_retired_controls"]) == 1
    assert summary["regression_gate_passed"] is True

    assert await run_worker_loop(interval_s=0.01, max_cycles=1) == 1
    assert run_healthcheck("http://127.0.0.1:1/unreachable") == 1


def test_cli_entrypoint_subcommands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("WATTLE_DATA_DIR", str(tmp_path / "cli"))

    assert cli_main(["demo"]) == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["regression_gate_passed"] is True

    assert cli_main(["worker", "--interval", "0.01", "--max-cycles", "1"]) == 0
    assert cli_main(["healthcheck", "--url", "http://127.0.0.1:1/unreachable"]) == 1
    assert (
        cli_main(
            [
                "regression-gate",
                "--service",
                "svc:empty",
                "--image",
                "img:patched",
            ]
        )
        == 0
    )
