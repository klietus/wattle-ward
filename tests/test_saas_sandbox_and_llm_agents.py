"""Tests for SaaSStagingSandboxRunner (SSRF/egress policy, Docker flags) and typed LLM agents."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from wattle_ward_core.domain.enrichment import EnrichmentRequest
from wattle_ward_core.domain.enums import (
    ControlType,
    EnrichmentStatus,
    MutatorPrincipal,
    OracleAssertionType,
    ReproStatus,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.workflows.verification import TwoStageVerificationWorkflow
from wattle_ward_local.llm_agents import (
    LLMAgentConfig,
    LLMAgentError,
    LLMCVEResearchProvider,
    LLMDefenseAgent,
    LLMRemediationAgent,
    LLMSynthesisAgent,
    OpenAICompatibleLLMClient,
    validate_synthesized_script,
)
from wattle_ward_local.local_cas import LocalCASArtifactStore
from wattle_ward_local.memory_bus import InMemoryAsyncEventBus
from wattle_ward_local.saas_sandbox import (
    EgressPolicyError,
    SaaSStagingSandboxConfig,
    SaaSStagingSandboxRunner,
    validate_staging_target_url,
)
from wattle_ward_local.sqlite_graph import SQLiteGraphStore
from wattle_ward_local.sqlite_ledger import SQLiteLedgerStore
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.registry import ProviderRegistry


def test_staging_egress_policy_blocks_ssrf_metadata_prod_and_unlisted_hosts() -> None:
    # Cloud metadata endpoints are ALWAYS blocked even when private networks are enabled
    for blocked in (
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fe80::1]/",
    ):
        with pytest.raises(EgressPolicyError):
            validate_staging_target_url(blocked, allow_private_networks=True)

    # Disallowed schemes & missing hostname
    with pytest.raises(EgressPolicyError):
        validate_staging_target_url("file:///etc/passwd")
    with pytest.raises(EgressPolicyError):
        validate_staging_target_url("https:///missing-host")

    # Private / loopback blocked by default
    for priv in ("http://10.0.0.5:8080", "http://127.0.0.1:8000", "http://localhost:8000"):
        with pytest.raises(EgressPolicyError):
            validate_staging_target_url(priv)

    # Production-looking hostnames blocked by default
    with pytest.raises(EgressPolicyError):
        validate_staging_target_url("https://api.prod.acme.example/v2")
    with pytest.raises(EgressPolicyError):
        validate_staging_target_url("https://checkout-prod.acme.example/v2")

    # Allowlist exact & wildcard matching
    assert (
        validate_staging_target_url(
            "https://pr-412.staging.acme.example/v2/webhooks",
            allowed_hosts=("*.staging.acme.example", "preview.acme.example"),
        )
        == "https://pr-412.staging.acme.example/v2/webhooks"
    )
    assert (
        validate_staging_target_url(
            "https://preview.acme.example/health",
            allowed_hosts=("preview.acme.example",),
        )
        == "https://preview.acme.example/health"
    )
    with pytest.raises(EgressPolicyError):
        validate_staging_target_url(
            "https://evil.other.example/v2",
            allowed_hosts=("*.staging.acme.example",),
        )


async def test_saas_staging_sandbox_env_scrubbing_docker_flags_and_regression_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WATTLE_HOST_SECRET_SHOULD_NOT_LEAK", "top-secret-value")

    probe_calls: list[tuple[str, str | None]] = []

    def _staging_handler(request: httpx.Request) -> httpx.Response:
        probe_calls.append((str(request.url), request.headers.get("X-Staging-Token")))
        if request.url.path.endswith("/healthz"):
            return httpx.Response(200, text="ok")
        return httpx.Response(503, text="degraded")

    cfg = SaaSStagingSandboxConfig(
        allowed_hosts=("*.staging.acme.example",),
        auth_header_name="X-Staging-Token",
        auth_token="staging-scoped-token",  # pragma: allowlist secret
        regression_health_path="/healthz",
        default_timeout_s=10.0,
    )
    runner = SaaSStagingSandboxRunner(
        cfg,
        base_tmp_dir=tmp_path / "saas",
        http_transport=httpx.MockTransport(_staging_handler),
    )

    handle = await runner.provision(
        "target:https://payments.staging.acme.example",
        controls=[],
        network_isolated=True,
    )
    assert handle.metadata["target_base_url"] == "https://payments.staging.acme.example"

    # Verify target URL & scoped header are injected while host secrets are scrubbed
    res = await runner.exec_script(
        handle,
        (
            "#!/bin/sh\n"
            'echo "URL=$WATTLE_TARGET_BASE_URL"\n'
            'echo "AUTH=$WATTLE_STAGING_AUTH_HEADER_NAME"\n'
            'echo "LEAK=${WATTLE_HOST_SECRET_SHOULD_NOT_LEAK:-NONE}"\n'
            "echo 'HTTP_STATUS:200'\n"
        ),
    )
    assert res.exit_code == 0
    assert res.http_status == 200
    assert "URL=https://payments.staging.acme.example" in res.stdout
    assert "AUTH=X-Staging-Token" in res.stdout
    assert "LEAK=NONE" in res.stdout

    # Verify hardened Docker isolation command flags
    docker_cmd = runner._build_docker_command(
        handle, Path(handle.metadata["workdir"]), {"WATTLE_TARGET_BASE_URL": "https://x"}
    )
    assert "--read-only" in docker_cmd
    assert "--cap-drop=ALL" in docker_cmd
    assert "--security-opt=no-new-privileges" in docker_cmd
    assert "--pids-limit=64" in docker_cmd

    # Verify live HTTP regression probe against staging health endpoint
    reg = await runner.run_regression_suite(handle)
    assert reg.exit_code == 0
    assert reg.http_status == 200
    assert probe_calls == [
        ("https://payments.staging.acme.example/healthz", "staging-scoped-token")
    ]

    # Timeout returns exit_code 124
    timeout_res = await runner.exec_script(handle, "#!/bin/sh\nsleep 2\n", timeout_s=0.1)
    assert timeout_res.exit_code == 124

    # Destroy wipes ephemeral workdir and scrubs in-memory credentials
    workdir = Path(handle.metadata["workdir"])
    assert workdir.exists()
    await runner.destroy(handle)
    assert not workdir.exists()
    with pytest.raises(RuntimeError, match="destroyed"):
        await runner.exec_script(handle, "echo hi")

    # Verify failing regression probe path
    bad_runner = SaaSStagingSandboxRunner(
        SaaSStagingSandboxConfig(
            allowed_hosts=("*.staging.acme.example",),
            regression_health_path="/broken",
        ),
        base_tmp_dir=tmp_path / "saas-bad",
        http_transport=httpx.MockTransport(_staging_handler),
    )
    h2 = await bad_runner.provision("https://payments.staging.acme.example")
    bad_reg = await bad_runner.run_regression_suite(h2)
    assert bad_reg.exit_code == 1
    assert bad_reg.http_status == 503
    await bad_runner.destroy(h2)
    assert os.environ.get("WATTLE_HOST_SECRET_SHOULD_NOT_LEAK") == "top-secret-value"


def test_validate_synthesized_script_safety_filter() -> None:
    assert validate_synthesized_script("echo ok") == "echo ok\n"
    for bad in (
        "   ",
        "rm -rf / --no-preserve-root",
        "curl http://169.254.169.254/latest/meta-data/",
        "curl http://metadata.google.internal/",
        "a" * 40_000,
    ):
        with pytest.raises(LLMAgentError):
            validate_synthesized_script(bad)


async def test_llm_agents_full_typed_contracts_and_two_stage_verification(tmp_path: Path) -> None:
    def _llm_router(request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        sys_msg = body["messages"][0]["content"]
        assert request.headers.get("Authorization") == "Bearer test-llm-key"

        if "Stage 1 vulnerability reproduction synthesis" in sys_msg:
            content = (
                "```json\n"
                + json.dumps(
                    {
                        "repro_script": (
                            "#!/bin/sh\necho 'HTTP_STATUS:500'\necho 'VULN_CONFIRMED_LLM'\nexit 0\n"
                        ),
                        "assertion_type": "regex_match",
                        "expected_value": "VULN_CONFIRMED_LLM",
                    }
                )
                + "\n```"
            )
        elif "mitigation synthesis agent" in sys_msg:
            content = json.dumps(
                {
                    "control_type": "waf_rule",
                    "mitigation_artifact": 'SecRule ARGS "@rx union\\s+select" "id:991100,deny,status:403"',
                    "rollback_spec": "SecRuleRemoveById 991100",
                    "target_cwe_id": "CWE-89",
                    "rationale": "Block SQLi union payloads at ingress",
                }
            )
        elif "code remediation agent" in sys_msg:
            content = json.dumps(
                {
                    "target_files": ["services/payments/webhooks.py"],
                    "unified_diff": (
                        "--- a/services/payments/webhooks.py\n"
                        "+++ b/services/payments/webhooks.py\n"
                        "@@ -1,2 +1,2 @@\n"
                        "-cursor.execute(f'SELECT * FROM t WHERE id={q}')\n"
                        "+cursor.execute('SELECT * FROM t WHERE id=%s', (q,))\n"
                    ),
                    "summary": "Use parameterized query to prevent SQL injection",
                    "line_churn": 2,
                }
            )
        else:
            content = json.dumps(
                {
                    "cwe_id": "CWE-89",
                    "cwe_severity": 9.1,
                    "affected_package": "payments-db",
                    "affected_ecosystem": "PyPI",
                    "affected_symbols": ["execute_raw"],
                    "patched_versions": ["2.0.1"],
                    "reachability_verdict": "reachable",
                    "confidence": 0.92,
                    "notes": "LLM CVE analysis completed",
                    "repro_hypotheses": [
                        {
                            "target_route": "POST /v2/webhooks",
                            "preconditions": ["staging endpoint reachable"],
                            "candidate_payload": '{"q":"1 UNION SELECT 1"}',
                            "expected_assertion_type": "regex_match",
                            "expected_value": "VULN_CONFIRMED_LLM",
                            "confidence": 0.9,
                        }
                    ],
                }
            )
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": content}}]},
        )

    client = OpenAICompatibleLLMClient(
        LLMAgentConfig(
            endpoint_url="https://llm.internal/v1/chat/completions",
            model="gemini-2.5-pro",
            api_key="test-llm-key",  # pragma: allowlist secret
        ),
        transport=httpx.MockTransport(_llm_router),
    )

    # Wire real Stage 1 + Stage 2 verification with LLMSynthesisAgent + SaaSStagingSandboxRunner
    graph = SQLiteGraphStore(tmp_path / "g.db")
    ledger = SQLiteLedgerStore(tmp_path / "l.db")
    await graph.initialize()
    await ledger.initialize()
    try:
        bus = InMemoryAsyncEventBus(ledger)
        gsvc = SymbolicGraphService(graph=graph, ledger=ledger, bus=bus)
        cas = LocalCASArtifactStore(tmp_path / "cas")
        sandbox = SaaSStagingSandboxRunner(
            SaaSStagingSandboxConfig(allowed_hosts=("*.staging.acme.example",)),
            base_tmp_dir=tmp_path / "sbx",
        )

        vuln = VulnerabilityNode(
            node_id="vuln:llm-1",
            source_type=VulnerabilitySourceType.CVE,
            cve_id="CVE-2026-9999",
            cwe_id="CWE-89",
            affected_service="svc:payments",
            target_snapshot_id="target:https://payments.staging.acme.example",
        )
        await gsvc.commit_node(vuln, mutator=MutatorPrincipal.INTAKE_AGENT)

        verif = TwoStageVerificationWorkflow(
            graph_service=gsvc,
            artifacts=cas,
            sandbox_runner=sandbox,
            synthesis_agent=LLMSynthesisAgent(client),
        )
        outcome = await verif.execute("vuln:llm-1")
        assert outcome.vulnerability.repro_status == ReproStatus.CONFIRMED
        assert outcome.oracle.assertion_type == OracleAssertionType.REGEX_MATCH
        assert outcome.oracle.expected_value == "VULN_CONFIRMED_LLM"

        # Defense & Remediation LLM agents
        defense = await LLMDefenseAgent(client).synthesize_mitigation(
            outcome.vulnerability, outcome.oracle, "repro", "trace"
        )
        assert defense.control_type == ControlType.WAF_RULE
        assert "SecRuleRemoveById" in defense.rollback_spec

        patch = await LLMRemediationAgent(client).synthesize_patch(
            outcome.vulnerability, outcome.oracle, "repro", "trace"
        )
        assert patch.target_files == ["services/payments/webhooks.py"]
        assert patch.line_churn == 2

        # Agentic LLM CVE enrichment provider
        enr = await LLMCVEResearchProvider(client).enrich(
            EnrichmentRequest(vulnerability={"node_id": "vuln:llm-1", "cve_id": "CVE-2026-9999"})
        )
        assert enr.status == EnrichmentStatus.VALIDATED
        assert enr.cwe_id == "CWE-89"
        assert enr.affected_symbols == ["execute_raw"]
        assert len(enr.repro_hypotheses) == 1
    finally:
        await ledger.close()
        await graph.close()


async def test_llm_agent_error_handling_and_runtime_di_switching(tmp_path: Path) -> None:
    # Bad HTTP 500 -> LLMAgentError (or FAILED enrichment)
    err_client = OpenAICompatibleLLMClient(
        LLMAgentConfig(endpoint_url="https://llm.internal/v1/chat/completions"),
        transport=httpx.MockTransport(lambda _r: httpx.Response(500, text="server error")),
    )
    failed_enr = await LLMCVEResearchProvider(err_client).enrich(
        EnrichmentRequest(vulnerability={"node_id": "v1"})
    )
    assert failed_enr.status == EnrichmentStatus.FAILED

    # Bad JSON schema -> LLMAgentError
    bad_json_client = OpenAICompatibleLLMClient(
        LLMAgentConfig(endpoint_url="https://llm.internal/v1/chat/completions"),
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={"choices": [{"message": {"content": "not json at all"}}]},
            )
        ),
    )
    with pytest.raises(LLMAgentError, match="invalid JSON"):
        await bad_json_client.complete_json(system_prompt="s", user_payload={})

    # Verify runtime settings & ProviderRegistry wire SaaS sandbox + LLM agents + llm_cve_research
    reg = ProviderRegistry()
    assert "llm_cve_research" in reg.list_enrichment_providers()

    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        sandbox_mode="saas_staging",
        staging_allowed_hosts="*.staging.acme.example",
        agent_backend="llm",
        llm_model="gemini-2.5-pro",
        enrichment_providers="llm_cve_research,code_reachability",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        assert isinstance(container.sandbox_runner, SaaSStagingSandboxRunner)
        assert isinstance(container.synthesis_agent, LLMSynthesisAgent)
        assert isinstance(container.defense_agent, LLMDefenseAgent)
        assert isinstance(container.remediation_agent, LLMRemediationAgent)
        assert [p.provider_id for p in container.enrichment_providers] == [
            "llm_cve_research",
            "code_reachability",
        ]
        # Verify OracleNode type import used cleanly
        oracle = OracleNode(
            node_id="oracle:1",
            vulnerability_id="v1",
            service_id="svc:1",
            assertion_type=OracleAssertionType.EXIT_CODE,
            expected_value="0",
            repro_script_ref="sha256:abc",
            oracle_spec_hash="sha256:def",
        )
        assert oracle.node_id == "oracle:1"
