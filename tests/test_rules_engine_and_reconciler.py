"""End-to-end tests for Fact Contracts, FIFO Queue, Symbolic Rules Engine, Designer, Dry-Run,
Ed25519 Authenticated Promotion, <100ms Zero-Auth Rollback, HTTP routes, and MCP tools.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from wattle_ward_core.domain.auth import Role, permissions_for_roles
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnvironmentKind,
    ExposureTier,
    FactType,
    MutatorPrincipal,
    NodeType,
    PRStatus,
    RolloutState,
    RuleActionType,
    RulePackState,
    TicketState,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import (
    ArtifactIntegrityError,
    AttestationVerificationError,
    WattleWardError,
)
from wattle_ward_core.domain.facts import (
    ApplicationFactPayload,
    DeploymentFactPayload,
    EndpointFactPayload,
    EnvironmentFactPayload,
    FactEnvelope,
    PullRequestFactPayload,
    ServiceFactPayload,
    TicketFactPayload,
    VulnerabilityFactPayload,
    clear_fact_upcasters,
    parse_fact,
    register_fact_upcaster,
)
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.rules import (
    EffectiveWorkflowTrigger,
    FieldPredicate,
    NeighborQueryPredicate,
    PredicateGroup,
    RuleAction,
    RulePackManifest,
    RuleWhen,
    SymbolicRule,
)
from wattle_ward_core.rules.evaluator import default_core_posture_pack, lint_rule_pack
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.mcp.server import build_mcp_server


def _prod_escalation_pack(
    *,
    pack_id: str = "prod-escalation",
    version: int = 1,
    priority_delta: float = 35.0,
) -> RulePackManifest:
    return RulePackManifest(
        pack_id=pack_id,
        version=version,
        description="Escalate open vulnerabilities when a service deploys to prod_100",
        owner_team="appsec",
        rules=[
            SymbolicRule(
                rule_id="prod-deploy-escalates-vulns",
                stratum=0,
                priority=100,
                description="Boost priority and open exposure alert on prod_100 deploy",
                when=RuleWhen(
                    fact_types=[FactType.DEPLOYMENT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.rollout_state",
                                op="eq",
                                value="prod_100",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.ADJUST_PRIORITY_SCORE,
                        target="linked_open_vulnerabilities",
                        delta=priority_delta,
                        floor=85.0,
                        reason="Production rollout detected",
                    ),
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="linked_open_vulnerabilities",
                        fields={"exposure_alert_open": True},
                    ),
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        target="linked_open_vulnerabilities",
                        workflow="re_score",
                    ),
                ],
            )
        ],
    ).with_computed_hash()


def _extract_mcp_json(result: Any) -> Any:
    """Decode FastMCP CallToolResult / tuple return into Python data."""
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        if "result" in result[1]:
            return result[1]["result"]
        return result[1]
    if isinstance(result, list) and result and hasattr(result[0], "text"):
        if len(result) == 1:
            return json.loads(result[0].text)
        return [json.loads(item.text) for item in result]
    if hasattr(result, "content") and result.content:
        return json.loads(result.content[0].text)
    return result


def test_fact_schema_upcaster_and_rule_lint_guards() -> None:
    # 1. Fact schema upcaster transparently migrates v1 -> v2
    clear_fact_upcasters()
    try:

        def _upcast_v1_to_v2(raw: dict[str, Any]) -> dict[str, Any]:
            migrated = dict(raw)
            migrated["schema_version"] = 2
            payload = dict(migrated["payload"])
            payload.setdefault("rollout_state", RolloutState.CANARY.value)
            migrated["payload"] = payload
            return migrated

        register_fact_upcaster(FactType.DEPLOYMENT_OBSERVED, 1, _upcast_v1_to_v2)
        fact = parse_fact(
            {
                "schema_version": 1,
                "fact_type": FactType.DEPLOYMENT_OBSERVED.value,
                "source_watcher": "deployments",
                "external_delivery_id": "upcast-1",
                "ordering_key": "app:checkout",
                "subject_node_id": "dep:upcast-1",
                "subject_node_type": NodeType.DEPLOYMENT.value,
                "payload": {
                    "fact_kind": "deployment_observed",
                    "service_id": "svc:checkout",
                    "environment_id": "env:stg",
                },
            }
        )
        assert fact.schema_version == 2
        assert fact.fact_hash.startswith("sha256:")
    finally:
        clear_fact_upcasters()

    # 2. Rule linter catches duplicate IDs, ReDoS nested quantifiers, and Mutation Matrix violations
    bad_pack = RulePackManifest(
        pack_id="bad-pack",
        version=1,
        rules=[
            SymbolicRule(
                rule_id="dup-rule",
                when=RuleWhen(
                    fact_types=[FactType.DEPLOYMENT_OBSERVED],
                    predicates=PredicateGroup(
                        all=[
                            FieldPredicate(
                                field="fact.payload.service_id",
                                op="regex",
                                value="(a+)+$",
                            )
                        ]
                    ),
                ),
                then=[
                    RuleAction(
                        action=RuleActionType.SET_NODE_FIELDS,
                        target="linked_open_vulnerabilities",
                        fields={"repro_status": "confirmed"},
                    )
                ],
            ),
            SymbolicRule(
                rule_id="dup-rule",
                when=RuleWhen(fact_types=[FactType.DEPLOYMENT_OBSERVED]),
                then=[
                    RuleAction(
                        action=RuleActionType.DISPATCH_WORKFLOW,
                        workflow="re_score",
                    )
                ],
            ),
        ],
    )
    diags = lint_rule_pack(bad_pack)
    messages = " | ".join(d.message for d in diags)
    assert "Duplicate rule_id" in messages
    assert "nested-quantifier" in messages.lower() or "redos" in messages.lower()
    assert "repro_status" in messages

    # 3. Default core posture pack lints cleanly with zero errors
    core_pack = default_core_posture_pack()
    assert not any(d.severity == "error" for d in lint_rule_pack(core_pack))


async def test_live_graph_dry_run_side_effect_free_and_full_governance_lifecycle(
    tmp_path: Path,
) -> None:
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        preload_default_rules=False,
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        # Seed live Symbolic Graph: Application -> Environment + Service + Open Vulnerability
        await container.graph_service.commit_node(
            ApplicationNode(node_id="app:checkout", name="checkout"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_node(
            EnvironmentNode(
                node_id="env:checkout-prod",
                name="checkout-prod",
                environment_kind=EnvironmentKind.PRODUCTION,
                application_id="app:checkout",
                tier=TrustRing.RING_0,
                exposure_tier=ExposureTier.INTERNET_FACING,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_node(
            ServiceNode(
                node_id="svc:checkout",
                name="checkout-api",
                repo_url="https://github.com/acme/checkout",
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_edge(
            edge_type=EdgeType.HOSTS,
            source_id="env:checkout-prod",
            target_id="svc:checkout",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        vuln, _ = await container.graph_service.commit_node(
            VulnerabilityNode(
                node_id="vuln:checkout-1",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-9999",
                cwe_id="CWE-89",
                affected_service="svc:checkout",
                priority_score=40.0,
                exposure_alert_open=False,
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )
        initial_version = vuln.version

        # 1. Designer introspection describes DSL & forbidden fields
        dsl = container.rule_designer.describe_rule_dsl()
        assert "deployment_observed" in dsl["fact_types"]
        assert "VulnerabilityNode.repro_status" in dsl["strictly_forbidden_fields"]

        # 2. Dry-run evaluate candidate v1 against LIVE graph with a hypothetical prod_100 deploy fact
        prod_fact = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="dep-dry-1",
            ordering_key="app:checkout",
            subject_node_id="dep:checkout-1",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:checkout",
                environment_id="env:checkout-prod",
                rollout_state=RolloutState.PROD_100,
                image_digest="sha256:abc123",
            ),
        ).with_computed_hash()

        v1_pack = _prod_escalation_pack(version=1, priority_delta=35.0)
        dry_report = await container.rule_dry_run_evaluator.dry_run_evaluate(
            candidate_manifest=v1_pack,
            sample_facts=[prod_fact],
            include_active_diff=True,
        )
        assert dry_report.side_effects_committed is False
        assert dry_report.safe_to_propose is True
        assert len(dry_report.rules_fired) == 1
        assert len(dry_report.effective_priority_deltas) == 1
        assert dry_report.effective_priority_deltas[0].vulnerability_id == "vuln:checkout-1"
        assert dry_report.effective_priority_deltas[0].old_score == 40.0
        assert dry_report.effective_priority_deltas[0].new_score == 85.0
        assert len(dry_report.effective_node_diffs) == 1
        assert dry_report.effective_node_diffs[0].after["exposure_alert_open"] is True
        assert dry_report.baseline_diff_vs_active is not None
        assert "vuln:checkout-1" in dry_report.baseline_diff_vs_active.newly_affected_node_ids

        # CRITICAL INVARIANT: Live GraphStore MUST be 100% untouched after dry-run!
        live_after_dry = await container.graph_service.get_node("vuln:checkout-1")
        assert isinstance(live_after_dry, VulnerabilityNode)
        assert live_after_dry.version == initial_version
        assert live_after_dry.priority_score == 40.0
        assert live_after_dry.exposure_alert_open is False

        # 3. Propose -> Validate -> Shadow -> Request Ed25519 Challenge -> Promote v1
        prop1 = await container.rule_governance.propose_pack(
            v1_pack, proposed_by="sec-eng@acme.io", rationale="Escalate prod rollouts"
        )
        assert prop1.state == RulePackState.PROPOSED
        validated1 = await container.rule_governance.validate_proposal(
            prop1.proposal_id, sample_facts=[prod_fact]
        )
        assert validated1.state == RulePackState.VALIDATED
        assert validated1.validation_report is not None and validated1.validation_report.passed

        shadow_ptr = await container.rule_governance.deploy_shadow_pack(
            prop1.proposal_id, actor="sec-eng@acme.io"
        )
        assert shadow_ptr.shadow_version == 1

        # Enqueue a real deployment fact while v1 is in SHADOW -> shadow divergence recorded, no active mutation!
        shadow_run = await container.enqueue_and_reconcile_fact(prod_fact, auto_drain=True)
        assert len(shadow_run["reconciled"]) == 1
        assert len(shadow_run["reconciled"][0]["shadow_diffs"]) == 1
        assert shadow_run["reconciled"][0]["shadow_diffs"][0]["diverged"] is True

        vuln_during_shadow = await container.graph_service.get_node("vuln:checkout-1")
        assert isinstance(vuln_during_shadow, VulnerabilityNode)
        assert vuln_during_shadow.priority_score == 40.0  # shadow did NOT mutate live graph

        # Register authorized Ed25519 key and promote v1
        kp = generate_ed25519_keypair("appsec-lead@acme.io")
        container.key_verifier.register_key(kp.authorized_key)
        chal1 = await container.rule_governance.request_promotion_challenge(prop1.proposal_id)

        # Bad signature MUST be rejected
        bad_token = kp.sign_rule_promotion_challenge(chal1).model_copy(
            update={"signature": "00" * 64}
        )
        with pytest.raises(AttestationVerificationError):
            await container.rule_governance.promote_rule_pack(bad_token)

        # Valid signature promotes v1 to ACTIVE
        good_token1 = kp.sign_rule_promotion_challenge(chal1)
        active_ptr1 = await container.rule_governance.promote_rule_pack(good_token1)
        assert active_ptr1.active_version == 1
        assert active_ptr1.shadow_version is None

        # Replay of same single-use challenge nonce MUST fail
        with pytest.raises(AttestationVerificationError):
            await container.rule_governance.promote_rule_pack(good_token1)

        # 4. Now enqueue a fresh prod deployment fact -> ACTIVE v1 mutates live graph & writes ReasoningTrace!
        live_fact = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="dep-live-2",
            ordering_key="app:checkout",
            subject_node_id="dep:checkout-2",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:checkout",
                environment_id="env:checkout-prod",
                rollout_state=RolloutState.PROD_100,
                image_digest="sha256:def456",
            ),
        ).with_computed_hash()
        active_run = await container.enqueue_and_reconcile_fact(live_fact, auto_drain=True)
        assert len(active_run["reconciled"]) == 1
        trace_id = active_run["reconciled"][0]["reasoning_trace_id"]
        trace = await container.ledger_store.get_trace(trace_id)
        assert trace is not None
        assert trace.verdict == "RECONCILED:1_RULES_FIRED"
        assert trace.rationale["rules_fired"][0]["rule_id"] == "prod-deploy-escalates-vulns"

        vuln_after_active = await container.graph_service.get_node("vuln:checkout-1")
        assert isinstance(vuln_after_active, VulnerabilityNode)
        assert vuln_after_active.priority_score == 85.0
        assert vuln_after_active.exposure_alert_open is True

        # 5. Propose, validate, promote v2 -> then ZERO-AUTH <100ms rollback to v1!
        v2_pack = _prod_escalation_pack(version=2, priority_delta=50.0)
        prop2 = await container.rule_governance.propose_pack(
            v2_pack, proposed_by="sec-eng@acme.io", rationale="More aggressive boost"
        )
        await container.rule_governance.validate_proposal(
            prop2.proposal_id, sample_facts=[live_fact]
        )
        chal2 = await container.rule_governance.request_promotion_challenge(prop2.proposal_id)
        active_ptr2 = await container.rule_governance.promote_rule_pack(
            kp.sign_rule_promotion_challenge(chal2)
        )
        assert active_ptr2.active_version == 2
        assert active_ptr2.previous_active_version == 1

        # ZERO-AUTH rollback restores v1 in <100ms
        rb = await container.rule_governance.rollback_rule_pack(
            "prod-escalation",
            reason="noisy_alerts",
            trigger_source="operator_emergency",
        )
        assert rb.reverted_from_version == 2
        assert rb.restored_to_version == 1
        assert rb.within_slo is True

        ptr_after_rb = await container.rule_set_provider.get_pointer("prod-escalation")
        assert ptr_after_rb is not None
        assert ptr_after_rb.active_version == 1
        assert ptr_after_rb.version_states["2"] == RulePackState.ROLLED_BACK

        # Rolled-back v2 CANNOT re-promote directly (must submit a new proposal version!)
        with pytest.raises(AttestationVerificationError):
            await container.rule_governance.request_promotion_challenge(prop2.proposal_id)

        # Flat-storage SHA-256 tamper detection
        pack_file = tmp_path / "rules" / "packs" / "prod-escalation" / "v1.json"
        tampered = json.loads(pack_file.read_text(encoding="utf-8"))
        tampered["rules"][0]["priority"] = 999
        pack_file.write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(ArtifactIntegrityError):
            await container.rule_set_provider.get_pack_version("prod-escalation", 1)


async def test_rules_http_endpoints_and_mcp_tools_end_to_end(tmp_path: Path) -> None:
    settings = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path),
        webhook_secret="secret-key",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        kp = generate_ed25519_keypair("mcp-approver@acme.io")
        container.key_verifier.register_key(kp.authorized_key)

        # Seed a service & vulnerability via container
        await container.graph_service.commit_node(
            ServiceNode(node_id="svc:billing", name="billing"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_node(
            VulnerabilityNode(
                node_id="vuln:billing-1",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-1234",
                affected_service="svc:billing",
                priority_score=30.0,
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )

        # 1. Exercise ALL new MCP tools (readonly + full)
        ro_mcp = build_mcp_server(container, mode="readonly")
        full_mcp = build_mcp_server(container, mode="full")

        dsl_res = _extract_mcp_json(await ro_mcp.call_tool("describe_rule_dsl", {}))
        assert "environment_observed" in dsl_res["fact_types"]

        pack_dict = _prod_escalation_pack(pack_id="billing-rules", version=1).model_dump(
            mode="json"
        )
        sample_fact_dict = (
            FactEnvelope(
                fact_type=FactType.DEPLOYMENT_OBSERVED,
                source_watcher="deployments",
                external_delivery_id="mcp-dep-1",
                ordering_key="app:billing",
                subject_node_id="dep:billing-1",
                subject_node_type=NodeType.DEPLOYMENT,
                payload=DeploymentFactPayload(
                    service_id="svc:billing",
                    environment_id="env:billing-prod",
                    rollout_state=RolloutState.PROD_100,
                ),
            )
            .with_computed_hash()
            .model_dump(mode="json")
        )

        dry_res = _extract_mcp_json(
            await ro_mcp.call_tool(
                "dry_run_evaluate_rule_pack",
                {
                    "candidate_manifest": pack_dict,
                    "sample_facts": [sample_fact_dict],
                    "include_active_diff": True,
                },
            )
        )
        assert dry_res["safe_to_propose"] is True
        assert dry_res["side_effects_committed"] is False
        assert dry_res["effective_priority_deltas"][0]["vulnerability_id"] == "vuln:billing-1"

        prop_res = _extract_mcp_json(
            await full_mcp.call_tool(
                "propose_rule_pack",
                {
                    "manifest": pack_dict,
                    "proposed_by": "agent@acme.io",
                    "rationale": "MCP proposal",
                },
            )
        )
        proposal_id = prop_res["proposal_id"]

        val_res = _extract_mcp_json(
            await full_mcp.call_tool(
                "validate_rule_pack_proposal",
                {"proposal_id": proposal_id, "sample_facts": [sample_fact_dict]},
            )
        )
        assert val_res["state"] == "validated"

        shadow_res = _extract_mcp_json(
            await full_mcp.call_tool(
                "deploy_shadow_rule_pack",
                {"proposal_id": proposal_id, "actor": "mcp-approver@acme.io"},
            )
        )
        assert shadow_res["shadow_version"] == 1

        chal_res = _extract_mcp_json(
            await full_mcp.call_tool(
                "request_rule_promotion_challenge", {"proposal_id": proposal_id}
            )
        )
        from wattle_ward_core.domain.rules import RulePromotionChallenge

        signed_tok = kp.sign_rule_promotion_challenge(
            RulePromotionChallenge.model_validate(chal_res)
        )
        prom_res = _extract_mcp_json(
            await full_mcp.call_tool(
                "promote_rule_pack", {"token": signed_tok.model_dump(mode="json")}
            )
        )
        assert prom_res["active_version"] == 1

        packs_list = _extract_mcp_json(await ro_mcp.call_tool("list_rule_packs", {}))
        if isinstance(packs_list, list):
            assert any(p["pack_id"] == "billing-rules" for p in packs_list)
        else:
            assert packs_list["pack_id"] == "billing-rules"
        fetched_pack = _extract_mcp_json(
            await ro_mcp.call_tool("get_rule_pack", {"pack_id": "billing-rules"})
        )
        assert fetched_pack["pack_id"] == "billing-rules"

        queue_status = _extract_mcp_json(await ro_mcp.call_tool("inspect_fact_queue_status", {}))
        assert queue_status["depth"]["pending"] == 0

        # Rollback via MCP full tool
        rb_res = _extract_mcp_json(
            await full_mcp.call_tool(
                "rollback_rule_pack",
                {"pack_id": "billing-rules", "reason": "mcp_emergency_revert"},
            )
        )
        assert rb_res["reverted_from_version"] == 1
        assert rb_res["restored_to_version"] is None
        assert rb_res["within_slo"] is True

        # 2. Exercise FastAPI HTTP endpoints (with System JWT AuthN/AuthZ in prod mode!)
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        admin_pair = await container.system_token_service.issue_token_pair(
            subject="appsec-http@acme.io",
            roles=[Role.ADMIN],
            permissions=permissions_for_roles([Role.ADMIN]),
        )
        auth_headers = {"Authorization": f"Bearer {admin_pair.access_token}"}
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test", headers=auth_headers
        ) as client:
            assert (await client.get("/rules/dsl")).status_code == 200
            assert (await client.get("/rules/packs")).status_code == 200
            assert (await client.get("/rules/packs/billing-rules/versions/1")).status_code == 200
            assert (await client.get("/rules/packs/billing-rules/versions/99")).status_code == 404

            http_dry = await client.post(
                "/rules/dry-run",
                json={"candidate_manifest": pack_dict, "sample_facts": [sample_fact_dict]},
            )
            assert http_dry.status_code == 200
            assert http_dry.json()["safe_to_propose"] is True

            http_prop = await client.post(
                "/rules/proposals",
                json={"manifest": pack_dict, "proposed_by": "http-user", "rationale": "v2"},
            )
            assert http_prop.status_code == 200
            pid2 = http_prop.json()["proposal_id"]

            assert (
                await client.post(
                    f"/rules/proposals/{pid2}/validate",
                    json={"sample_facts": [sample_fact_dict]},
                )
            ).status_code == 200
            assert (
                await client.post(f"/rules/proposals/{pid2}/shadow", json={"actor": "sec"})
            ).status_code == 200
            chal_http = await client.post(f"/rules/proposals/{pid2}/challenge")
            assert chal_http.status_code == 200
            tok_http = kp.sign_rule_promotion_challenge(
                RulePromotionChallenge.model_validate(chal_http.json())
            )
            prom_http = await client.post(
                f"/rules/proposals/{pid2}/promote",
                json=tok_http.model_dump(mode="json"),
            )
            assert prom_http.status_code == 200
            assert prom_http.json()["active_version"] == 2

            # Rule rollback requires AuthN (401 unauth, 200 authenticated, no HITL needed!)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as anon:
                assert (
                    await anon.post(
                        "/emergency/rules/rollback/billing-rules",
                        json={"reason": "unauth_rule_revert"},
                    )
                ).status_code == 401
            rb_http = await client.post(
                "/emergency/rules/rollback/billing-rules",
                json={"reason": "http_emergency"},
            )
            assert rb_http.status_code == 200
            assert rb_http.json()["within_slo"] is True

            # Queue stats & drain endpoints
            env_fact = FactEnvelope(
                fact_type=FactType.ENVIRONMENT_OBSERVED,
                source_watcher="infra",
                external_delivery_id="env-http-1",
                ordering_key="app:billing",
                subject_node_id="env:billing-staging",
                subject_node_type=NodeType.ENVIRONMENT,
                payload=EnvironmentFactPayload(
                    name="billing-staging",
                    environment_kind=EnvironmentKind.STAGING,
                    application_id="app:billing",
                    base_url="https://billing.staging.example",
                    repro_target_eligible=True,
                ),
            ).with_computed_hash()
            await container.fact_queue.enqueue(env_fact)
            stats_before = await client.get("/facts/queue/stats")
            assert stats_before.status_code == 200
            assert stats_before.json()["depth"]["pending"] == 1

            drain_resp = await client.post("/facts/reconcile/drain", json={})
            assert drain_resp.status_code == 200
            assert drain_resp.json()["reconciled_count"] == 1
            assert await container.graph_service.get_node("env:billing-staging") is not None


async def test_symbolic_evaluator_operators_neighbor_queries_and_stratified_derived_facts(
    tmp_path: Path,
) -> None:
    """Exercise all DSL operators, neighbor traversal predicates, and multi-stratum derived facts."""
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        await container.graph_service.commit_node(
            EnvironmentNode(
                node_id="env:edge-prod",
                name="edge-prod",
                environment_kind=EnvironmentKind.PRODUCTION,
                tier=TrustRing.RING_0,
                exposure_tier=ExposureTier.INTERNET_FACING,
                compliance_domains=["PCI-DSS", "SOC2"],
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_node(
            ServiceNode(
                node_id="svc:payments",
                name="payments-core",
                repo_url="https://github.com/acme/payments",
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_edge(
            edge_type=EdgeType.HOSTS,
            source_id="env:edge-prod",
            target_id="svc:payments",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_node(
            VulnerabilityNode(
                node_id="vuln:pay-1",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-4444",
                cwe_id="CWE-89",
                affected_service="svc:payments",
                priority_score=50.0,
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )

        # Stratified 2-stage pack using all comparison operators + neighbor query + derived fact
        stratified_pack = RulePackManifest(
            pack_id="stratified-eval",
            version=1,
            rules=[
                SymbolicRule(
                    rule_id="s0-detect-ring0-neighbor",
                    stratum=0,
                    when=RuleWhen(
                        fact_types=[FactType.SERVICE_OBSERVED],
                        predicates=PredicateGroup(
                            all=[
                                FieldPredicate(
                                    field="fact.payload.name", op="startswith", value="pay"
                                ),
                                FieldPredicate(
                                    field="fact.payload.name", op="contains", value="core"
                                ),
                                FieldPredicate(field="fact.payload.name", op="ne", value="other"),
                                FieldPredicate(
                                    field="fact.payload.name", op="regex", value="^payments-[a-z]+$"
                                ),
                                FieldPredicate(field="fact.payload.repo_url", op="not_empty"),
                                FieldPredicate(
                                    field="fact.payload.repo_url", op="exists", value=True
                                ),
                                FieldPredicate(
                                    field="fact.subject_node_id",
                                    op="in",
                                    value=["svc:payments", "svc:auth"],
                                ),
                                FieldPredicate(
                                    field="fact.subject_node_id",
                                    op="not_in",
                                    value=["svc:sandbox"],
                                ),
                                NeighborQueryPredicate(
                                    edge_type=EdgeType.HOSTS,
                                    direction="in",
                                    node_type=NodeType.ENVIRONMENT,
                                    where=[
                                        FieldPredicate(field="tier", op="eq", value="ring_0"),
                                        FieldPredicate(
                                            field="compliance_domains",
                                            op="contains",
                                            value="PCI-DSS",
                                        ),
                                    ],
                                    min_matches=1,
                                ),
                            ],
                            any=[
                                FieldPredicate(field="subject.version", op="gte", value=1),
                                FieldPredicate(field="subject.version", op="gt", value=0),
                            ],
                            not_=[
                                FieldPredicate(field="subject.version", op="lt", value=0),
                                FieldPredicate(field="subject.version", op="lte", value=-1),
                            ],
                        ),
                    ),
                    then=[
                        RuleAction(
                            action=RuleActionType.EMIT_DERIVED_FACT,
                            derived_kind="ring0_pci_service",
                            derived_attributes={"risk_tier": "critical"},
                        )
                    ],
                ),
                SymbolicRule(
                    rule_id="s1-consume-derived-fact",
                    stratum=1,
                    when=RuleWhen(
                        fact_types=[FactType.DERIVED_FACT],
                        predicates=PredicateGroup(
                            all=[
                                FieldPredicate(
                                    field="fact.payload.derived_kind",
                                    op="eq",
                                    value="ring0_pci_service",
                                )
                            ]
                        ),
                    ),
                    then=[
                        RuleAction(
                            action=RuleActionType.ADJUST_PRIORITY_SCORE,
                            target="linked_open_vulnerabilities",
                            delta=30.0,
                            ceiling=95.0,
                            reason="Derived Ring-0 PCI exposure",
                        ),
                        RuleAction(
                            action=RuleActionType.UPSERT_EDGE,
                            target="linked_open_vulnerabilities",
                            edge_type=EdgeType.AFFECTS,
                            edge_target_field="fact.subject_node_id",
                        ),
                    ],
                ),
            ],
        ).with_computed_hash()

        svc_fact = FactEnvelope(
            fact_type=FactType.SERVICE_OBSERVED,
            source_watcher="infra",
            external_delivery_id="svc-1",
            ordering_key="svc:payments",
            subject_node_id="svc:payments",
            subject_node_type=NodeType.SERVICE,
            payload=ServiceFactPayload(
                name="payments-core",
                repo_url="https://github.com/acme/payments",
            ),
        ).with_computed_hash()

        report = await container.rule_dry_run_evaluator.dry_run_evaluate(
            candidate_manifest=stratified_pack,
            sample_facts=[svc_fact],
            include_active_diff=True,
        )
        assert report.safe_to_propose is True
        fired_ids = {m.rule_id for m in report.rules_fired}
        assert fired_ids == {"s0-detect-ring0-neighbor", "s1-consume-derived-fact"}
        assert len(report.effective_derived_facts) == 1
        assert len(report.effective_edges_added) == 1
        assert report.effective_priority_deltas[0].new_score == 80.0

        # Check lint catches invalid regex, backward stratification cycle, and forbidden target
        cyclic_pack = RulePackManifest(
            pack_id="cyclic",
            version=1,
            rules=[
                SymbolicRule(
                    rule_id="bad-regex-and-cycle",
                    stratum=1,
                    when=RuleWhen(
                        fact_types=[FactType.DERIVED_FACT],
                        predicates=PredicateGroup(
                            all=[
                                FieldPredicate(
                                    field="fact.payload.derived_kind", op="regex", value="[unclosed"
                                ),
                                NeighborQueryPredicate(
                                    edge_type=EdgeType.HOSTS,
                                    direction="in",
                                    where=[
                                        FieldPredicate(field="name", op="regex", value="(x+)+$")
                                    ],
                                ),
                            ]
                        ),
                    ),
                    then=[
                        RuleAction(
                            action=RuleActionType.EMIT_DERIVED_FACT,
                            derived_kind="loop_tag",
                        )
                    ],
                ),
                SymbolicRule(
                    rule_id="earlier-stratum-consumer",
                    stratum=0,
                    when=RuleWhen(
                        fact_types=[FactType.DERIVED_FACT],
                        predicates=PredicateGroup(
                            all=[
                                FieldPredicate(
                                    field="fact.payload.derived_kind", op="eq", value="loop_tag"
                                )
                            ]
                        ),
                    ),
                    then=[
                        RuleAction(
                            action=RuleActionType.DISPATCH_WORKFLOW,
                            workflow="re_score",
                        )
                    ],
                ),
            ],
        )
        diags = container.rule_designer.lint_rule_pack(cyclic_pack)
        assert any("Invalid regex" in d.message for d in diags)
        assert any("nested-quantifier" in d.message.lower() for d in diags)
        assert any("stratum" in d.message.lower() for d in diags)


async def test_live_graph_sweep_dry_run_all_fact_types_and_reconciler_dlq(
    tmp_path: Path,
) -> None:
    """Exercise full live-graph dry-run sweep (no sample_facts), all fact payload materializers,
    workflow dispatcher hook, and reconciler retry/DLQ + governance error paths.
    """
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        dispatched_triggers: list[EffectiveWorkflowTrigger] = []

        async def _capture_trigger(trig: EffectiveWorkflowTrigger) -> None:
            dispatched_triggers.append(trig)

        container.fact_reconciler._dispatcher = _capture_trigger

        # Enqueue one fact for each domain payload family so FactReconciler materializes every node type
        all_facts = [
            FactEnvelope(
                fact_type=FactType.APPLICATION_OBSERVED,
                source_watcher="infra",
                external_delivery_id="all-app-1",
                ordering_key="app:core",
                subject_node_id="app:core",
                subject_node_type=NodeType.APPLICATION,
                payload=ApplicationFactPayload(name="core-app", owner_team="platform"),
            ),
            FactEnvelope(
                fact_type=FactType.ENVIRONMENT_OBSERVED,
                source_watcher="infra",
                external_delivery_id="all-env-1",
                ordering_key="app:core",
                subject_node_id="env:core-prod",
                subject_node_type=NodeType.ENVIRONMENT,
                payload=EnvironmentFactPayload(
                    name="core-prod",
                    environment_kind=EnvironmentKind.PRODUCTION,
                    application_id="app:core",
                    tier=TrustRing.RING_0,
                    exposure_tier=ExposureTier.INTERNET_FACING,
                ),
            ),
            FactEnvelope(
                fact_type=FactType.SERVICE_OBSERVED,
                source_watcher="infra",
                external_delivery_id="all-svc-1",
                ordering_key="app:core",
                subject_node_id="svc:core-api",
                subject_node_type=NodeType.SERVICE,
                payload=ServiceFactPayload(
                    name="core-api",
                    application_id="app:core",
                    environment_id="env:core-prod",
                ),
            ),
            FactEnvelope(
                fact_type=FactType.ENDPOINT_OBSERVED,
                source_watcher="infra",
                external_delivery_id="all-ep-1",
                ordering_key="app:core",
                subject_node_id="ep:core-pay",
                subject_node_type=NodeType.ENDPOINT,
                payload=EndpointFactPayload(
                    path="/v1/pay",
                    method="POST",
                    service_id="svc:core-api",
                    ingress=ExposureTier.INTERNET_FACING,
                ),
            ),
            FactEnvelope(
                fact_type=FactType.PR_OBSERVED,
                source_watcher="github",
                external_delivery_id="all-pr-1",
                ordering_key="app:core",
                subject_node_id="pr:core-42",
                subject_node_type=NodeType.PR,
                payload=PullRequestFactPayload(
                    repo="acme/core",
                    pr_number=42,
                    status=PRStatus.OPEN,
                    author="dev@acme.io",
                ),
            ),
            FactEnvelope(
                fact_type=FactType.TICKET_OBSERVED,
                source_watcher="jira",
                external_delivery_id="all-tkt-1",
                ordering_key="app:core",
                subject_node_id="tkt:SEC-101",
                subject_node_type=NodeType.TICKET,
                payload=TicketFactPayload(
                    ticket_key="SEC-101",
                    state=TicketState.ACTIVE,
                    feature_flag_key="ff_strict_waf",
                ),
            ),
            FactEnvelope(
                fact_type=FactType.VULNERABILITY_OBSERVED,
                source_watcher="intake",
                external_delivery_id="all-vuln-1",
                ordering_key="app:core",
                subject_node_id="vuln:core-1",
                subject_node_type=NodeType.VULNERABILITY,
                payload=VulnerabilityFactPayload(
                    source_type=VulnerabilitySourceType.CVE,
                    cve_id="CVE-2026-5555",
                    cwe_id="CWE-89",
                    affected_service="svc:core-api",
                ),
            ),
            FactEnvelope(
                fact_type=FactType.DEPLOYMENT_OBSERVED,
                source_watcher="deployments",
                external_delivery_id="all-dep-1",
                ordering_key="app:core",
                subject_node_id="dep:core-1",
                subject_node_type=NodeType.DEPLOYMENT,
                payload=DeploymentFactPayload(
                    service_id="svc:core-api",
                    environment_id="env:core-prod",
                    rollout_state=RolloutState.PROD_100,
                ),
            ),
        ]
        for f in all_facts:
            await container.fact_queue.enqueue(f.with_computed_hash())

        outcomes = await container.fact_reconciler.drain_queue(consumer_id="sweep-worker")
        assert len(outcomes) == len(all_facts)
        assert isinstance(await container.graph_service.get_node("app:core"), ApplicationNode)
        assert isinstance(await container.graph_service.get_node("ep:core-pay"), EndpointNode)
        assert isinstance(await container.graph_service.get_node("pr:core-42"), PRNode)
        assert isinstance(await container.graph_service.get_node("tkt:SEC-101"), TicketNode)
        assert isinstance(await container.graph_service.get_node("dep:core-1"), DeploymentNode)

        # Full live-graph dry-run sweep (NO sample_facts -> synthesizes facts from every node in graph!)
        sweep_report = await container.rule_dry_run_evaluator.dry_run_evaluate(
            candidate_manifest=_prod_escalation_pack(pack_id="sweep-pack"),
            sample_facts=None,
            include_active_diff=True,
        )
        assert sweep_report.evaluation_mode == "live_graph_sweep"
        assert sweep_report.facts_evaluated >= 6
        assert len(sweep_report.effective_priority_deltas) == 1

        # Scoped dry-run with explicit target_node_ids
        scoped_report = await container.rule_dry_run_evaluator.dry_run_evaluate(
            candidate_manifest=_prod_escalation_pack(pack_id="sweep-pack"),
            target_node_ids=["dep:core-1"],
            include_active_diff=False,
        )
        assert scoped_report.evaluation_mode == "scoped_live_graph_sweep"
        assert scoped_report.baseline_diff_vs_active is None

        # Governance error guards: unknown proposal, unvalidated shadow/challenge, missing rollback pack
        with pytest.raises(WattleWardError):
            await container.rule_governance.validate_proposal("nonexistent-prop")
        with pytest.raises(WattleWardError):
            await container.rule_governance.deploy_shadow_pack("nonexistent-prop")
        with pytest.raises(AttestationVerificationError):
            await container.rule_governance.request_promotion_challenge("nonexistent-prop")
        with pytest.raises(WattleWardError):
            await container.rule_governance.rollback_rule_pack("nonexistent-pack", reason="test")

        unvalidated = await container.rule_governance.propose_pack(
            _prod_escalation_pack(pack_id="guard-pack"),
            proposed_by="sec@acme.io",
        )
        with pytest.raises(WattleWardError):
            await container.rule_governance.deploy_shadow_pack(unvalidated.proposal_id)
        with pytest.raises(AttestationVerificationError):
            await container.rule_governance.request_promotion_challenge(unvalidated.proposal_id)

        # Promote active pack and verify workflow_dispatcher callback fires on live reconcile
        await container.rule_governance.validate_proposal(unvalidated.proposal_id)
        kp = generate_ed25519_keypair("sec-guard@acme.io")
        container.key_verifier.register_key(kp.authorized_key)
        chal = await container.rule_governance.request_promotion_challenge(unvalidated.proposal_id)
        await container.rule_governance.promote_rule_pack(kp.sign_rule_promotion_challenge(chal))

        trigger_fact = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="all-dep-2",
            ordering_key="app:core",
            subject_node_id="dep:core-2",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:core-api",
                environment_id="env:core-prod",
                rollout_state=RolloutState.PROD_100,
            ),
        ).with_computed_hash()
        await container.enqueue_and_reconcile_fact(trigger_fact, auto_drain=True)
        assert any(t.workflow == "re_score" for t in dispatched_triggers)


async def test_dry_run_mutation_violation_reconciler_retry_dlq_and_http_errors(
    tmp_path: Path,
) -> None:
    """Verify dry-run catches Mutation Matrix violations, reconciler retries to DLQ, and HTTP errors return 403/404/422."""
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        await container.graph_service.commit_node(
            ServiceNode(node_id="svc:err", name="err-svc"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await container.graph_service.commit_node(
            VulnerabilityNode(
                node_id="vuln:err-1",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-0001",
                affected_service="svc:err",
                priority_score=20.0,
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )

        # Dry-run with forbidden VulnerabilityNode.repro_status mutation -> safe_to_propose=False
        illegal_pack = RulePackManifest(
            pack_id="illegal-pack",
            version=1,
            rules=[
                SymbolicRule(
                    rule_id="illegal-repro-mutation",
                    when=RuleWhen(fact_types=[FactType.DEPLOYMENT_OBSERVED]),
                    then=[
                        RuleAction(
                            action=RuleActionType.SET_NODE_FIELDS,
                            target="linked_open_vulnerabilities",
                            fields={"repro_status": "confirmed"},
                        )
                    ],
                )
            ],
        ).with_computed_hash()

        dep_fact = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="err-dep-1",
            ordering_key="app:err",
            subject_node_id="dep:err-1",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:err",
                environment_id="env:err-prod",
                rollout_state=RolloutState.PROD_100,
            ),
        ).with_computed_hash()

        bad_dry = await container.rule_dry_run_evaluator.dry_run_evaluate(
            candidate_manifest=illegal_pack,
            sample_facts=[dep_fact],
            include_active_diff=False,
        )
        assert bad_dry.safe_to_propose is False
        assert len(bad_dry.mutation_matrix_violations) >= 1

        # Reconciler retry -> DLQ when workflow_dispatcher raises repeatedly
        async def _boom(_trig: EffectiveWorkflowTrigger) -> None:
            raise RuntimeError("transient_downstream_failure")

        # Promote a valid pack that dispatches a workflow
        valid_pack = _prod_escalation_pack(pack_id="dlq-pack")
        prop = await container.rule_governance.propose_pack(valid_pack, proposed_by="sec@acme.io")
        await container.rule_governance.validate_proposal(prop.proposal_id, sample_facts=[dep_fact])
        kp = generate_ed25519_keypair("dlq-approver@acme.io")
        container.key_verifier.register_key(kp.authorized_key)
        chal = await container.rule_governance.request_promotion_challenge(prop.proposal_id)
        await container.rule_governance.promote_rule_pack(kp.sign_rule_promotion_challenge(chal))

        container.fact_reconciler._dispatcher = _boom
        container.fact_reconciler._max_attempts = 2
        await container.fact_queue.enqueue(dep_fact)
        # First drain: attempt 1 fails -> nacked for retry
        await container.fact_reconciler.drain_queue(consumer_id="dlq-worker", max_batches=1)
        # Second drain: attempt 2 reaches max_attempts -> dead-lettered
        await container.fact_reconciler.drain_queue(consumer_id="dlq-worker", max_batches=1)
        status = await container.inspect_fact_queue_status()
        assert status["depth"]["dead_lettered"] == 1
        assert len(status["dead_letters"]) == 1

        # HTTP error codes (422, 403, 404) & MCP missing pack path
        ro_mcp = build_mcp_server(container, mode="readonly")
        missing_pack_res = _extract_mcp_json(
            await ro_mcp.call_tool("get_rule_pack", {"pack_id": "no-such-pack"})
        )
        assert "error" in missing_pack_res

        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (
                await client.post("/rules/dry-run", json={"candidate_manifest": {"bad": True}})
            ).status_code == 422
            assert (
                await client.post(
                    "/rules/proposals",
                    json={"manifest": {"bad": True}, "proposed_by": "u"},
                )
            ).status_code == 422
            assert (
                await client.post("/rules/proposals/missing/validate", json={})
            ).status_code == 422
            assert (
                await client.post("/rules/proposals/missing/shadow", json={})
            ).status_code == 422
            assert (await client.post("/rules/proposals/missing/challenge")).status_code == 403
            assert (
                await client.post("/rules/proposals/missing/promote", json={"bad": True})
            ).status_code == 422
            assert (
                await client.post("/emergency/rules/rollback/missing-pack", json={})
            ).status_code == 404


async def test_default_lifecycle_rule_pack_preloads_idempotently_and_reconciles(
    tmp_path: Path,
) -> None:
    """Verify `core-lifecycle-rules` v1 preloads automatically, respects rollbacks across restarts,
    and executes lifecycle rules on incoming facts out of the box.
    """
    from wattle_ward_core.domain.enums import EnrichmentStatus, ReachabilityVerdict, ReproStatus
    from wattle_ward_core.domain.facts import (
        ControlTelemetryFactPayload,
        DocsInvariantFactPayload,
    )
    from wattle_ward_core.rules.defaults import (
        DEFAULT_LIFECYCLE_PACK_ID,
        default_lifecycle_rule_pack,
    )

    # 1. Built-in pack lints cleanly with all 15 lifecycle rules covering every core workflow
    built_in = default_lifecycle_rule_pack()
    assert len(built_in.rules) == 15
    assert not any(d.severity == "error" for d in lint_rule_pack(built_in))
    declared_workflows = {
        action.workflow
        for rule in built_in.rules
        for action in rule.then
        if action.action == RuleActionType.DISPATCH_WORKFLOW
    }
    assert declared_workflows == {
        "enrichment",
        "two_stage_verification",
        "mitigation_synthesis",
        "code_remediation",
        "regression_gate",
        "re_score",
        "pr_context_inheritance",
        "naked_repro_gate",
        "check_broken_invariants",
        "zero_auth_rollback",
    }

    # 2. Preload disabled leaves rule store empty
    empty_settings = WattleWardSettings(
        data_dir=str(tmp_path / "empty"),
        preload_default_rules=False,
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(empty_settings) as empty_c:
        assert await empty_c.rule_set_provider.list_packs() == []

    # 3. Default startup automatically preloads `core-lifecycle-rules` v1 as ACTIVE
    data_dir = str(tmp_path / "preloaded")
    settings = WattleWardSettings(data_dir=data_dir, enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        ptr = await container.rule_set_provider.get_pointer(DEFAULT_LIFECYCLE_PACK_ID)
        assert ptr is not None
        assert ptr.active_version == 1
        assert ptr.updated_by == "system_preload"

        # Enqueue lifecycle facts and verify preloaded rules fire automatically!
        crit_vuln_fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="github_org",
            external_delivery_id="pre-crit-1",
            ordering_key="svc:api",
            subject_node_id="vuln:pre-crit-1",
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-9901",
                cwe_id="CWE-89",
                cwe_severity=9.8,
                affected_service="svc:api",
                enrichment_status=EnrichmentStatus.PENDING,
            ),
        ).with_computed_hash()
        res1 = await container.enqueue_and_reconcile_fact(crit_vuln_fact, auto_drain=True)
        fired1 = {m["rule_id"] for m in res1["reconciled"][0]["rules_fired"]}
        assert "vuln_detected_dispatch_enrichment" in fired1
        assert "vuln_critical_cvss_escalate" in fired1
        v_node = await container.graph_service.get_node("vuln:pre-crit-1")
        assert isinstance(v_node, VulnerabilityNode)
        assert v_node.priority_score >= 90.0
        assert v_node.exposure_alert_open is True

        # Unused dependency fact gets deprioritized to 5.0 automatically
        unused_fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="repo_out_of_band",
            external_delivery_id="pre-unused-1",
            ordering_key="svc:api",
            subject_node_id="vuln:pre-unused-1",
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-9902",
                cwe_severity=7.5,
                affected_service="svc:api",
                enrichment_status=EnrichmentStatus.NOT_APPLICABLE,
                dependency_in_use=False,
                reachability_verdict=ReachabilityVerdict.UNREACHABLE,
            ),
        ).with_computed_hash()
        res2 = await container.enqueue_and_reconcile_fact(unused_fact, auto_drain=True)
        fired2 = {m["rule_id"] for m in res2["reconciled"][0]["rules_fired"]}
        assert "vuln_unused_dependency_deprioritize" in fired2
        v_unused = await container.graph_service.get_node("vuln:pre-unused-1")
        assert isinstance(v_unused, VulnerabilityNode)
        assert v_unused.priority_score == 5.0

        # Merged PR + degraded control telemetry fire their preloaded lifecycle rules
        pr_fact = FactEnvelope(
            fact_type=FactType.PR_OBSERVED,
            source_watcher="github_org",
            external_delivery_id="pre-pr-1",
            ordering_key="svc:api",
            subject_node_id="pr:acme/api#99",
            subject_node_type=NodeType.PR,
            payload=PullRequestFactPayload(
                repo="acme/api",
                pr_number=99,
                status=PRStatus.MERGED,
                remediates_vuln_ids=["vuln:pre-crit-1"],
            ),
        ).with_computed_hash()
        res3 = await container.enqueue_and_reconcile_fact(pr_fact, auto_drain=True)
        wfs3 = {w["workflow"] for w in res3["reconciled"][0]["workflows_dispatched"]}
        assert "naked_repro_gate" in wfs3

        ctrl_fact = FactEnvelope(
            fact_type=FactType.CONTROL_TELEMETRY_OBSERVED,
            source_watcher="edge_telemetry",
            external_delivery_id="pre-ctrl-1",
            ordering_key="ctrl:edge-1",
            subject_node_id="ctrl:edge-1",
            subject_node_type=NodeType.CONTROL,
            payload=ControlTelemetryFactPayload(
                control_id="ctrl:edge-1",
                health_check_status="degraded",
                error_5xx_delta_pct=0.2,
                p99_latency_delta_ms=1.0,
            ),
        ).with_computed_hash()
        res4 = await container.enqueue_and_reconcile_fact(ctrl_fact, auto_drain=True)
        fired4 = {m["rule_id"] for m in res4["reconciled"][0]["rules_fired"]}
        wfs4 = {w["workflow"] for w in res4["reconciled"][0]["workflows_dispatched"]}
        assert "control_degraded_telemetry_emits_anomaly" in fired4
        assert {"zero_auth_rollback", "re_score"}.issubset(wfs4)

        # Validated + unverified vuln dispatches two_stage_verification (and NOT mitigation/remediation)
        validated_fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="enrichment_workflow",
            external_delivery_id="pre-val-1",
            ordering_key="svc:api",
            subject_node_id="vuln:pre-val-1",
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-9904",
                cwe_severity=8.2,
                affected_service="svc:api",
                enrichment_status=EnrichmentStatus.VALIDATED,
                repro_status=ReproStatus.UNVERIFIED,
            ),
        ).with_computed_hash()
        res_val = await container.enqueue_and_reconcile_fact(validated_fact, auto_drain=True)
        wfs_val = {w["workflow"] for w in res_val["reconciled"][0]["workflows_dispatched"]}
        assert "two_stage_verification" in wfs_val
        assert "mitigation_synthesis" not in wfs_val

        # Confirmed vuln dispatches BOTH mitigation_synthesis & code_remediation (and NOT two_stage_verification)
        confirmed_fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="verification_workflow",
            external_delivery_id="pre-conf-1",
            ordering_key="svc:api",
            subject_node_id="vuln:pre-conf-1",
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-9903",
                cwe_severity=8.2,
                affected_service="svc:api",
                enrichment_status=EnrichmentStatus.VALIDATED,
                repro_status=ReproStatus.CONFIRMED,
            ),
        ).with_computed_hash()
        res5 = await container.enqueue_and_reconcile_fact(confirmed_fact, auto_drain=True)
        wfs5 = {w["workflow"] for w in res5["reconciled"][0]["workflows_dispatched"]}
        assert {"mitigation_synthesis", "code_remediation"}.issubset(wfs5)
        assert "two_stage_verification" not in wfs5

        # Canary deploy -> regression_gate; open PR -> pr_context_inheritance; docs -> check_broken_invariants
        canary_fact = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="deployments",
            external_delivery_id="pre-canary-1",
            ordering_key="svc:api",
            subject_node_id="dep:api-canary",
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id="svc:api",
                environment_id="env:api-stg",
                rollout_state=RolloutState.CANARY,
                image_digest="sha256:canary999",
            ),
        ).with_computed_hash()
        res6 = await container.enqueue_and_reconcile_fact(canary_fact, auto_drain=True)
        assert {w["workflow"] for w in res6["reconciled"][0]["workflows_dispatched"]} == {
            "regression_gate"
        }

        open_pr_fact = FactEnvelope(
            fact_type=FactType.PR_OBSERVED,
            source_watcher="github_org",
            external_delivery_id="pre-pr-open-1",
            ordering_key="svc:api",
            subject_node_id="pr:acme/api#100",
            subject_node_type=NodeType.PR,
            payload=PullRequestFactPayload(repo="acme/api", pr_number=100, status=PRStatus.OPEN),
        ).with_computed_hash()
        res7 = await container.enqueue_and_reconcile_fact(open_pr_fact, auto_drain=True)
        assert {w["workflow"] for w in res7["reconciled"][0]["workflows_dispatched"]} == {
            "pr_context_inheritance"
        }

        docs_fact = FactEnvelope(
            fact_type=FactType.DOCS_INVARIANT_OBSERVED,
            source_watcher="docs",
            external_delivery_id="pre-docs-1",
            ordering_key="svc:api",
            subject_node_id="adr:ADR-42",
            subject_node_type=NodeType.ADR,
            payload=DocsInvariantFactPayload(
                doc_kind="adr",
                title="Zero-Auth Rollback",
                invariants=["no_auth_on_rollback"],
            ),
        ).with_computed_hash()
        res8 = await container.enqueue_and_reconcile_fact(docs_fact, auto_drain=True)
        assert {w["workflow"] for w in res8["reconciled"][0]["workflows_dispatched"]} == {
            "check_broken_invariants"
        }

        # Verify container._dispatch_reconciler_workflow routes intents cleanly
        await container._dispatch_reconciler_workflow(
            EffectiveWorkflowTrigger(
                workflow="check_broken_invariants",
                target_node_id="adr:ADR-42",
                rule_id="docs_invariant_changed_checks_broken_invariants",
                pack_id=DEFAULT_LIFECYCLE_PACK_ID,
            )
        )
        await container._dispatch_reconciler_workflow(
            EffectiveWorkflowTrigger(
                workflow="pr_context_inheritance",
                target_node_id="pr:acme/api#100",
                rule_id="pr_opened_triggers_context_inheritance",
                pack_id=DEFAULT_LIFECYCLE_PACK_ID,
            )
        )
        await container._dispatch_reconciler_workflow(
            EffectiveWorkflowTrigger(
                workflow="re_score",
                target_node_id="vuln:pre-crit-1",
                rule_id="prod_ring0_rollout_escalates_open_vulns",
                pack_id=DEFAULT_LIFECYCLE_PACK_ID,
            )
        )
        await container._dispatch_reconciler_workflow(
            EffectiveWorkflowTrigger(
                workflow="regression_gate",
                target_node_id="dep:api-canary",
                rule_id="canary_deployment_triggers_regression_gate",
                pack_id=DEFAULT_LIFECYCLE_PACK_ID,
            )
        )

        # Roll back the preloaded pack -> restarting container MUST NOT clobber the rollback!
        await container.rule_governance.rollback_rule_pack(
            DEFAULT_LIFECYCLE_PACK_ID, reason="operator_override"
        )

    async with WattleWardContainer(settings) as restarted:
        ptr_after = await restarted.rule_set_provider.get_pointer(DEFAULT_LIFECYCLE_PACK_ID)
        assert ptr_after is not None
        assert ptr_after.active_version is None
        assert ptr_after.version_states["1"] == RulePackState.ROLLED_BACK
