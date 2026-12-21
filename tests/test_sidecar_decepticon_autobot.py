"""Tests for Decepticon (Red Cell) & AutoBot (Blue Cell) sidecar adapters and
bounded Purple-Team bypass hardening inside MitigationSynthesisWorkflow."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from wattle_ward_core.domain.enums import (
    ControlType,
    EdgeType,
    EnforcementState,
    OracleAssertionType,
    ReproStatus,
)
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_core.ports.execution import SandboxHandle
from wattle_ward_local.sidecar_agents import (
    AutoBotDefenseAgent,
    AutoBotRemediationAgent,
    DecepticonSynthesisAgent,
    SidecarAgentConfig,
    SidecarAgentError,
    build_rules_of_engagement,
    validate_sidecar_repro_script,
)
from wattle_ward_local.subprocess_sandbox import SubprocessSandboxRunner
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def test_roe_guardrails_and_offensive_script_filter() -> None:
    vuln = VulnerabilityNode(
        node_id="vuln:sqli-1",
        cve_id="CVE-2026-0812",
        cwe_id="CWE-89",
        affected_service="svc:payments",
    )
    cfg = SidecarAgentConfig(
        endpoint_url="http://decepticon.internal:8091/api/v1/repro",
        allowed_hosts=["*.staging.acme.io"],
    )

    # Allowed staging target passes RoE checks
    staging_sbx = SandboxHandle(
        sandbox_id="sbx-1",
        snapshot_id="target:https://payments.staging.acme.io",
        metadata={"target_url": "https://payments.staging.acme.io"},
    )
    roe = build_rules_of_engagement(vuln, staging_sbx, cfg)
    assert roe.target_url == "https://payments.staging.acme.io"
    assert roe.production_target_blocked is True
    assert "c2" in roe.prohibited_capabilities
    assert "lateral_movement" in roe.prohibited_capabilities

    # Production hostnames are unconditionally blocked
    for bad_url in (
        "https://payments.prod.acme.io",
        "https://prod-payments.acme.io",
        "https://production.acme.io",
    ):
        prod_sbx = SandboxHandle(
            sandbox_id="sbx-prod",
            snapshot_id=f"target:{bad_url}",
            metadata={"target_url": bad_url},
        )
        with pytest.raises(SidecarAgentError, match="production"):
            build_rules_of_engagement(vuln, prod_sbx, cfg)

    # Cloud metadata endpoints are unconditionally blocked
    meta_sbx = SandboxHandle(
        sandbox_id="sbx-meta",
        snapshot_id="target:http://169.254.169.254/latest/meta-data/",
        metadata={"target_url": "http://169.254.169.254/latest/meta-data/"},
    )
    with pytest.raises(SidecarAgentError, match="metadata"):
        build_rules_of_engagement(vuln, meta_sbx, cfg)

    # Host outside allowed_hosts rejected
    rogue_sbx = SandboxHandle(
        sandbox_id="sbx-rogue",
        snapshot_id="target:https://evil.example.org",
        metadata={"target_url": "https://evil.example.org"},
    )
    with pytest.raises(SidecarAgentError, match="allowed_hosts"):
        build_rules_of_engagement(vuln, rogue_sbx, cfg)

    # prod: snapshot prefix blocked
    prod_snap_sbx = SandboxHandle(sandbox_id="sbx-ps", snapshot_id="prod:payments:v1")
    with pytest.raises(SidecarAgentError, match="production"):
        build_rules_of_engagement(vuln, prod_snap_sbx, cfg)

    # Offensive C2/persistence script filter rejects prohibited tooling
    for bad_script in (
        "#!/bin/sh\nsliver-implant --connect 10.0.0.1\n",
        "#!/bin/sh\ncrontab -e\n",
        "#!/bin/sh\ncat /etc/shadow\n",
        "#!/bin/sh\nrm -rf /\n",
    ):
        with pytest.raises(SidecarAgentError):
            validate_sidecar_repro_script(bad_script)


async def test_decepticon_and_autobot_http_and_mcp_transports(tmp_path: Path) -> None:
    """Exercise DecepticonSynthesisAgent, AutoBotDefenseAgent, and AutoBotRemediationAgent
    over both HTTP and MCP JSON-RPC 2.0 transports plus error handling."""
    seen_mcp_methods: list[str] = []

    async def _decepticon_mcp_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == "Bearer dec-secret"
        body = json.loads(request.content.decode("utf-8"))
        seen_mcp_methods.append(body["method"])
        assert body["jsonrpc"] == "2.0"
        assert body["params"]["name"] == "synthesize_repro"
        assert body["params"]["arguments"]["rules_of_engagement"]["single_target_only"] is True
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "structuredContent": {
                        "repro_script": (
                            "#!/bin/sh\n"
                            "if [ \"$WATTLE_BOUND_CONTROLS\" = '1' ]; then echo HTTP_STATUS:403; "
                            "else echo HTTP_STATUS:500; fi\n"
                        ),
                        "assertion_type": "http_status",
                        "expected_value": "500",
                        "playbook_used": "web_app_sqli",
                        "session_summary": "Distilled standalone SQLi probe",
                    }
                },
            },
        )

    async def _autobot_mcp_text_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        tool = body["params"]["name"]
        if tool == "synthesize_mitigation":
            payload = {
                "control_type": "waf_rule",
                "mitigation_artifact": 'rule "autobot-block-sqli" { deny }',
                "rollback_spec": '{"action": "remove_rule", "rule_id": "autobot-block-sqli"}',
                "target_cwe_id": "CWE-89",
                "rationale": "Blocks SQLi union payload on /v2/webhooks",
            }
        else:
            payload = {
                "target_files": ["src/payments/webhooks.py"],
                "unified_diff": "--- a/webhooks.py\n+++ b/webhooks.py\n@@ -1 +1 @@\n-raw\n+param\n",
                "summary": "Parameterize SQL query in webhook handler",
                "line_churn": 2,
            }
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                },
            },
        )

    runner = SubprocessSandboxRunner(base_tmp_dir=tmp_path)
    sbx = await runner.provision("snap:payments:staging-v1")
    vuln = VulnerabilityNode(
        node_id="vuln:mcp-1",
        cve_id="CVE-2026-0812",
        cwe_id="CWE-89",
        affected_service="svc:payments",
    )
    oracle = OracleNode(
        node_id="oracle:mcp-1",
        vulnerability_id="vuln:mcp-1",
        service_id="svc:payments",
        assertion_type=OracleAssertionType.HTTP_STATUS,
        expected_value="500",
        repro_script_ref="sha256:abc",
        oracle_spec_hash="sha256:def",
    )

    try:
        dec = DecepticonSynthesisAgent(
            SidecarAgentConfig(
                endpoint_url="http://decepticon:8091/mcp",
                protocol="mcp",
                api_key="dec-secret",
            ),
            transport=httpx.MockTransport(_decepticon_mcp_handler),
        )
        report = await dec.synthesize_reproduction(vuln, sbx, runner)
        assert seen_mcp_methods == ["tools/call"]
        assert report.oracle_spec.expected_value == "500"
        assert "HTTP_STATUS:500" in report.repro_script

        auto_def = AutoBotDefenseAgent(
            SidecarAgentConfig(endpoint_url="http://autobot:8092/mcp", protocol="mcp"),
            transport=httpx.MockTransport(_autobot_mcp_text_handler),
        )
        mit = await auto_def.synthesize_mitigation(vuln, oracle, report.repro_script, "trace")
        assert mit.control_type == ControlType.WAF_RULE
        assert "autobot-block-sqli" in mit.mitigation_artifact
        assert mit.metadata["sidecar"] == "autobot"

        auto_rem = AutoBotRemediationAgent(
            SidecarAgentConfig(endpoint_url="http://autobot:8092/mcp", protocol="mcp"),
            transport=httpx.MockTransport(_autobot_mcp_text_handler),
        )
        patch = await auto_rem.synthesize_patch(vuln, oracle, report.repro_script, "trace")
        assert patch.target_files == ["src/payments/webhooks.py"]
        assert patch.line_churn == 2
    finally:
        await runner.destroy(sbx)

    # Error-handling paths: HTTP 502, MCP error, empty rollback_spec
    async def _http_502(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="bad gateway")

    bad_def = AutoBotDefenseAgent(
        SidecarAgentConfig(endpoint_url="http://autobot:8092/api", protocol="http"),
        transport=httpx.MockTransport(_http_502),
    )
    with pytest.raises(SidecarAgentError, match="HTTP 502"):
        await bad_def.synthesize_mitigation(vuln, oracle, "#!/bin/sh\n", "")

    async def _mcp_err(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": "1", "error": {"code": -32000}})

    bad_mcp = AutoBotRemediationAgent(
        SidecarAgentConfig(endpoint_url="http://autobot:8092/mcp", protocol="mcp"),
        transport=httpx.MockTransport(_mcp_err),
    )
    with pytest.raises(SidecarAgentError, match="MCP sidecar returned error"):
        await bad_mcp.synthesize_patch(vuln, oracle, "#!/bin/sh\n", "")

    async def _empty_rollback(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "result": {
                    "control_type": "waf_rule",
                    "mitigation_artifact": "deny",
                    "rollback_spec": "   ",
                }
            },
        )

    empty_rb_def = AutoBotDefenseAgent(
        SidecarAgentConfig(endpoint_url="http://autobot:8092/api", protocol="http"),
        transport=httpx.MockTransport(_empty_rollback),
    )
    with pytest.raises(SidecarAgentError, match="non-empty"):
        await empty_rb_def.synthesize_mitigation(vuln, oracle, "#!/bin/sh\n", "")


async def test_purple_team_decepticon_vs_autobot_bypass_hardening_loop(tmp_path: Path) -> None:
    """End-to-end Purple-Team loop inside MitigationSynthesisWorkflow:
    1. AutoBot v1 rule blocks initial Decepticon exploit.
    2. Round 1: Decepticon discovers a double-URL-encoding bypass -> Stage 2 confirms it on a
       virgin sandbox -> registers bypass OracleNode #2 -> feeds back to AutoBot.
    3. AutoBot hardens to v2 rule blocking BOTH original + bypass.
    4. Round 2: Decepticon fails to bypass v2 -> passes replay -> deploys to shadow with EvidenceBundle!
    """
    decepticon_calls: list[list[str]] = []
    autobot_calls: int = 0

    async def _decepticon_http(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        bound = list(body["arguments"]["sandbox"]["bound_controls"])
        decepticon_calls.append(bound)

        if not bound:
            # Initial Stage 1 exploit (blocked by ANY bound control)
            script = (
                "#!/bin/sh\n"
                "if [ \"$WATTLE_BOUND_CONTROLS\" = '1' ]; then echo HTTP_STATUS:403; "
                "else echo HTTP_STATUS:500; fi\n"
            )
        else:
            # Adversarial bypass probe: bypasses v1 rule, blocked by hardened v2 rule!
            script = (
                "#!/bin/sh\n"
                'case "$WATTLE_BOUND_CONTROLS_SPEC" in\n'
                "  *HARDENED_V2*) echo HTTP_STATUS:403 ;;\n"
                "  *) echo HTTP_STATUS:500 ;;\n"
                "esac\n"
            )
        return httpx.Response(
            200,
            json={
                "result": {
                    "repro_script": script,
                    "assertion_type": "http_status",
                    "expected_value": "500",
                    "playbook_used": "waf_bypass_double_encode" if bound else "web_sqli",
                }
            },
        )

    async def _autobot_http(request: httpx.Request) -> httpx.Response:
        nonlocal autobot_calls
        autobot_calls += 1
        body = json.loads(request.content.decode("utf-8"))
        trace = str(body["arguments"].get("trace_data") or "")
        if "BYPASS_ROUND_" in trace:
            artifact = 'rule "autobot-sqli-HARDENED_V2" { normalize_url_twice; deny }'
            rollback = '{"action": "remove_rule", "rule_id": "autobot-sqli-HARDENED_V2"}'
        else:
            artifact = 'rule "autobot-sqli-v1" { deny }'
            rollback = '{"action": "remove_rule", "rule_id": "autobot-sqli-v1"}'
        return httpx.Response(
            200,
            json={
                "result": {
                    "control_type": "waf_rule",
                    "mitigation_artifact": artifact,
                    "rollback_spec": rollback,
                }
            },
        )

    decepticon = DecepticonSynthesisAgent(
        SidecarAgentConfig(endpoint_url="http://decepticon:8091/api/v1/repro", protocol="http"),
        transport=httpx.MockTransport(_decepticon_http),
    )
    autobot_def = AutoBotDefenseAgent(
        SidecarAgentConfig(endpoint_url="http://autobot:8092/api/v1/blue", protocol="http"),
        transport=httpx.MockTransport(_autobot_http),
    )

    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        # Attach Decepticon & AutoBot to verification + purple-team mitigation workflow
        c.verification_workflow._agent = decepticon
        c.mitigation_workflow._defense = autobot_def
        c.mitigation_workflow._adversarial_agent = decepticon
        c.mitigation_workflow._max_bypass_rounds = 3

        await c.deployment_watcher.handle(
            {"kind": "service", "node_id": "svc:checkout", "name": "checkout"}
        )
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:purple-1",
                "cve_id": "CVE-2026-0812",
                "cwe_id": "CWE-89",
                "affected_service": "svc:checkout",
                "target_snapshot_id": "snap:checkout:staging-v1",
            }
        )

        # Stage 1 (Decepticon) + Stage 2 (Wattle Ward cold-boot) confirms exploit
        ver = await c.verification_workflow.execute(intake.vulnerability.node_id)
        assert ver.vulnerability.repro_status == ReproStatus.CONFIRMED

        # MitigationSynthesisWorkflow runs AutoBot v1 -> Decepticon bypasses -> AutoBot v2 -> resists!
        outcome = await c.mitigation_workflow.synthesize_and_shadow(
            intake.vulnerability.node_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.04,
            ),
        )
        assert outcome.control.enforcement_state == EnforcementState.SHADOW
        assert outcome.evidence_bundle is not None
        assert autobot_calls == 2
        assert len(outcome.bypass_rounds) == 2
        assert outcome.bypass_rounds[0].bypass_found is True
        assert outcome.bypass_rounds[0].bypass_oracle_id is not None
        assert outcome.bypass_rounds[1].bypass_found is False
        assert len(outcome.extra_oracle_ids) == 1

        # Verify BOTH original OracleNode and Bypass OracleNode are linked via VERIFIED_BY
        verified_edges = await c.graph_service.graph.get_edges(
            source_id=intake.vulnerability.node_id, edge_type=EdgeType.VERIFIED_BY
        )
        assert len(verified_edges) == 2

        # Verify hardened mitigation artifact was persisted to CAS
        stored_mit = (
            await c.artifact_store.get_bytes(outcome.control.mitigation_artifact_ref)
        ).decode("utf-8")
        assert "HARDENED_V2" in stored_mit


async def test_purple_team_exhausted_rounds_blocks_shadow_and_runtime_di(tmp_path: Path) -> None:
    """If a mitigation remains bypassable after max_bypass_rounds, Wattle Ward refuses shadow
    deployment. Also verifies per-role runtime DI wiring for decepticon + autobot."""
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        enable_reactive_workflows=False,
        synthesis_backend="decepticon",
        defense_backend="autobot",
        remediation_backend="autobot",
        decepticon_protocol="mcp",
        autobot_protocol="mcp",
        purple_team_max_bypass_rounds=1,
    )
    async with WattleWardContainer(settings) as c:
        assert isinstance(c.synthesis_agent, DecepticonSynthesisAgent)
        assert isinstance(c.defense_agent, AutoBotDefenseAgent)
        assert isinstance(c.remediation_agent, AutoBotRemediationAgent)
        assert c.mitigation_workflow._adversarial_agent is c.synthesis_agent
        assert c.mitigation_workflow._max_bypass_rounds == 1

        # Simulate a mitigation that NEVER stops a persistent bypass -> fails closed!
        async def _always_bypass_decepticon(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            bound = list(body["arguments"]["sandbox"]["bound_controls"])
            script = (
                "#!/bin/sh\necho HTTP_STATUS:500\n"
                if bound
                else (
                    "#!/bin/sh\n"
                    "if [ \"$WATTLE_BOUND_CONTROLS\" = '1' ]; then echo HTTP_STATUS:403; "
                    "else echo HTTP_STATUS:500; fi\n"
                )
            )
            return httpx.Response(
                200,
                json={
                    "result": {
                        "repro_script": script,
                        "assertion_type": "http_status",
                        "expected_value": "500",
                    }
                },
            )

        async def _weak_autobot(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "result": {
                        "control_type": "waf_rule",
                        "mitigation_artifact": 'rule "weak-v1" { deny }',
                        "rollback_spec": '{"action": "remove_rule"}',
                    }
                },
            )

        dec = DecepticonSynthesisAgent(
            SidecarAgentConfig(endpoint_url="http://dec/api", protocol="http"),
            transport=httpx.MockTransport(_always_bypass_decepticon),
        )
        weak_auto = AutoBotDefenseAgent(
            SidecarAgentConfig(endpoint_url="http://auto/api", protocol="http"),
            transport=httpx.MockTransport(_weak_autobot),
        )
        c.verification_workflow._agent = dec
        c.mitigation_workflow._defense = weak_auto
        c.mitigation_workflow._adversarial_agent = dec

        await c.deployment_watcher.handle(
            {"kind": "service", "node_id": "svc:weak", "name": "weak"}
        )
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:weak-1",
                "cwe_id": "CWE-89",
                "affected_service": "svc:weak",
                "target_snapshot_id": "snap:weak:staging",
            }
        )
        await c.verification_workflow.execute(intake.vulnerability.node_id)

        with pytest.raises(WattleWardError, match="failed lower-env validation"):
            await c.mitigation_workflow.synthesize_and_shadow(intake.vulnerability.node_id)
