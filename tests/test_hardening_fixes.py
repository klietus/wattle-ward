"""Regression tests covering every production-hardening fix across workflows, rules, replay,
multi-oracle verification, multi-control rollback, shared circuit breaker, and startup key loading."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from wattle_ward_core.domain.enrichment import EnrichmentRequest, EnrichmentResult
from wattle_ward_core.domain.enums import (
    ControlType,
    EdgeType,
    EnforcementState,
    EnrichmentStatus,
    FactType,
    MutatorPrincipal,
    NodeType,
    OracleAssertionType,
    PRStatus,
    ReachabilityVerdict,
    RuleActionType,
    RulePackState,
    TrustRing,
    ValidationStatus,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.facts import FactEnvelope, VulnerabilityFactPayload
from wattle_ward_core.domain.governance import GatewayTelemetrySample
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.rules import (
    EffectiveWorkflowTrigger,
    FieldPredicate,
    PredicateGroup,
    RuleAction,
    RulePackManifest,
    RulePackPointer,
    RuleWhen,
    SymbolicRule,
)
from wattle_ward_core.governance.circuit_breaker import CircuitBreakerMonitor
from wattle_ward_core.workflows.enrichment import _is_version_patched
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_local.traffic_replay import HTTPTrafficReplayConfig, HTTPTrafficReplayEngine
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


async def test_reconciler_upsert_edge_dispatch_idempotency_vuln_dedup_and_rescore_traversal(
    tmp_path: Path,
) -> None:
    """Verify:
    1. FactReconciler executes RuleActionType.UPSERT_EDGE in live reconciliation.
    2. Reconciler workflow dispatches are deduplicated via LedgerStore on fact replay.
    3. VulnerabilityFactPayload deduplicates structurally and links AFFECTS edge to service.
    4. `_dispatch_reconciler_workflow(re_score)` traverses from Environment/Ticket to linked vulns.
    """
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        enable_reactive_workflows=False,
        preload_default_rules=False,
    )
    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle(
            {
                "kind": "environment",
                "node_id": "env:prod",
                "name": "prod",
                "tier": TrustRing.RING_0.value,
            }
        )
        await c.deployment_watcher.handle(
            {
                "kind": "service",
                "node_id": "svc:orders",
                "name": "orders",
                "environment_id": "env:prod",
                "trust_ring": TrustRing.RING_0.value,
            }
        )

        # Promote a custom rule pack using UPSERT_EDGE + DISPATCH_WORKFLOW
        pack = RulePackManifest(
            pack_id="edge-test-pack",
            version=1,
            rules=[
                SymbolicRule(
                    rule_id="link-vuln-to-service",
                    stratum=0,
                    when=RuleWhen(
                        fact_types=[FactType.VULNERABILITY_OBSERVED],
                        predicates=PredicateGroup(
                            all=[
                                FieldPredicate(
                                    field="fact.payload.affected_service", op="not_empty"
                                )
                            ]
                        ),
                    ),
                    then=[
                        RuleAction(
                            action=RuleActionType.UPSERT_EDGE,
                            target="subject",
                            edge_type=EdgeType.AFFECTS,
                            edge_target_field="affected_service",
                            edge_properties={"linked_by": "symbolic_rule"},
                        ),
                        RuleAction(
                            action=RuleActionType.DISPATCH_WORKFLOW,
                            target="subject",
                            workflow="re_score",
                        ),
                    ],
                )
            ],
        ).with_computed_hash()
        await c.rule_set_provider.save_pack_version(pack)
        await c.rule_set_provider.commit_pointer(
            RulePackPointer(
                pack_id=pack.pack_id,
                active_version=1,
                active_content_hash=pack.content_hash,
                latest_version=1,
                version_states={"1": RulePackState.ACTIVE},
            )
        )

        dispatched: list[str] = []

        async def _track_dispatch(trig: EffectiveWorkflowTrigger) -> None:
            dispatched.append(f"{trig.workflow}:{trig.target_node_id}")

        c.fact_reconciler._dispatcher = _track_dispatch

        vuln_fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="cartography",
            external_delivery_id="v-1",
            ordering_key="svc:orders",
            subject_node_id="vuln:CVE-2026-5555",
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-5555",
                cwe_id="CWE-89",
                cwe_severity=9.2,
                affected_service="svc:orders",
                affected_package="orders-orm",
            ),
        ).with_computed_hash()

        # Reconcile once -> UPSERT_EDGE commits edge with properties, workflow dispatches once
        await c.fact_reconciler.reconcile_fact(vuln_fact)
        affects_edges = await c.graph_service.graph.get_edges(
            source_id="vuln:CVE-2026-5555", edge_type=EdgeType.AFFECTS
        )
        assert len(affects_edges) == 1
        assert affects_edges[0].properties.get("linked_by") == "symbolic_rule"
        assert dispatched == ["re_score:vuln:CVE-2026-5555"]

        # Reconciling same fact_hash again MUST NOT double-dispatch workflow (idempotent ledger)
        await c.fact_reconciler.reconcile_fact(vuln_fact)
        assert dispatched == ["re_score:vuln:CVE-2026-5555"]

        # Structural dedup: second VulnerabilityFactPayload with different node_id deduplicates!
        dup_fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher="github_org",
            external_delivery_id="v-2",
            ordering_key="svc:orders",
            subject_node_id="vuln:dup-id-999",
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-5555",
                cwe_id="CWE-89",
                cwe_severity=9.2,
                affected_service="svc:orders",
                affected_package="orders-orm",
            ),
        ).with_computed_hash()
        dup_outcome = await c.fact_reconciler.reconcile_fact(dup_fact)
        assert dup_outcome.details["deduplicated_vulnerability_id"] == "vuln:CVE-2026-5555"
        assert await c.graph_service.get_node("vuln:dup-id-999") is None

        # `_dispatch_reconciler_workflow(re_score)` on EnvironmentNode traverses to linked vuln!
        before = await c.graph_service.get_node("vuln:CVE-2026-5555")
        assert isinstance(before, VulnerabilityNode)
        assert before.priority_score == 0.0
        await c._dispatch_reconciler_workflow(
            EffectiveWorkflowTrigger(
                workflow="re_score",
                target_node_id="env:prod",
                rule_id="env_ring0_prod_triggers_rescore",
                pack_id="core-lifecycle-rules",
            )
        )
        after = await c.graph_service.get_node("vuln:CVE-2026-5555")
        assert isinstance(after, VulnerabilityNode)
        assert after.priority_score > 0.0


async def test_enrichment_semver_patching_and_reachable_precedence(tmp_path: Path) -> None:
    """Semver >= patched version marks NOT_APPLICABLE; proven REACHABLE beats UNREACHABLE."""
    assert _is_version_patched("v1.2.5", {"1.2.1"}) is True
    assert _is_version_patched("1.2.1", {"v1.2.1"}) is True
    assert _is_version_patched("1.2.0", {"1.2.1"}) is False
    assert _is_version_patched("2.0.0-beta1", {"1.9.9"}) is True

    class _ReachableProvider:
        provider_id = "live_reachable"
        supported_sources = frozenset({VulnerabilitySourceType.CVE})

        async def enrich(self, _req: EnrichmentRequest) -> EnrichmentResult:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.VALIDATED,
                reachability_verdict=ReachabilityVerdict.REACHABLE,
                in_use=True,
                confidence=0.95,
            )

    class _UnreachableProvider:
        provider_id = "partial_scanner_miss"
        supported_sources = frozenset({VulnerabilitySourceType.CVE})

        async def enrich(self, _req: EnrichmentRequest) -> EnrichmentResult:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.NOT_APPLICABLE,
                reachability_verdict=ReachabilityVerdict.UNREACHABLE,
                in_use=False,
                confidence=0.6,
            )

    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle({"kind": "service", "node_id": "svc:pay", "name": "pay"})
        # 1. Patched semver v1.2.5 > 1.2.1 -> deterministically NOT_APPLICABLE
        patched_in = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:semver-patched",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:pay",
                "affected_version": "v1.2.5",
            }
        )
        patched_out = await c.enrichment_workflow.enrich_vulnerability(
            patched_in.vulnerability.node_id
        )
        assert patched_out.final_status == EnrichmentStatus.NOT_APPLICABLE

        # 2. Proven REACHABLE is NOT suppressed by another provider claiming UNREACHABLE
        c.enrichment_workflow._providers = [_ReachableProvider(), _UnreachableProvider()]
        live_in = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:live-reach",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-7777",
                "affected_service": "svc:pay",
                "affected_version": "1.0.0",
            }
        )
        live_out = await c.enrichment_workflow.enrich_vulnerability(live_in.vulnerability.node_id)
        assert live_out.final_status == EnrichmentStatus.VALIDATED
        assert live_out.reachability_verdict == ReachabilityVerdict.REACHABLE


async def test_multi_oracle_naked_repro_fail_closed_and_isolated_regression_sandboxes(
    tmp_path: Path,
) -> None:
    """Verify:
    1. NakedReproGateWorkflow fails closed when PR has no candidate_image_digest (never fakes 'patched:').
    2. NakedReproGateWorkflow checks ALL linked OracleNodes (locks control if bypass oracle #2 fails).
    3. RegressionGateWorkflow provisions a distinct isolated sandbox per OracleNode.
    """
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle(
            {"kind": "service", "node_id": "svc:vault", "name": "vault"}
        )
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:multi-oracle",
                "cve_id": "CVE-2026-0812",
                "cwe_id": "CWE-89",
                "affected_service": "svc:vault",
                "target_snapshot_id": "snap:vault:v1",
            }
        )
        vuln_id = intake.vulnerability.node_id
        await c.verification_workflow.execute(vuln_id)
        mit = await c.mitigation_workflow.synthesize_and_shadow(vuln_id)

        # Enforce control via compile_evidence_bundle + Ed25519
        from wattle_ward_core.domain.verification import ShadowTelemetryDigest

        ctrl, bundle = await c.mitigation_workflow.compile_evidence_bundle(
            vuln_id=vuln_id,
            control_id=mit.control.node_id,
            telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.02,
            ),
        )
        kp = generate_ed25519_keypair("lead@acme.io")
        c.key_verifier.register_key(kp.authorized_key)
        chal = await c.attestation_gate.request_enforcement_token(bundle.bundle_id)
        await c.attestation_gate.submit_attestation(kp.sign_challenge(chal))

        # 1. PR merged WITHOUT candidate_image_digest -> MUST fail closed (NOT falsely retire!)
        await c.github_watcher.handle(
            {
                "repo": "acme/vault",
                "pr_number": 10,
                "status": PRStatus.MERGED.value,
                "commit_sha": "abc999",
                "remediates_vuln_ids": [vuln_id],
            }
        )
        no_img_outcomes = await c.naked_repro_workflow.evaluate_merged_pr("pr:acme/vault#10")
        assert len(no_img_outcomes) == 1
        assert no_img_outcomes[0].repro_defeated is False
        assert ctrl.node_id in no_img_outcomes[0].locked_control_ids

        # 2. Attach a second (bypass) OracleNode that STILL triggers even on 'patched-v1'
        bypass_script = "#!/bin/sh\necho HTTP_STATUS:500\n"
        bypass_ref = await c.artifact_store.put_bytes(bypass_script.encode("utf-8"))
        bypass_oracle = OracleNode(
            node_id="oracle:vuln:multi-oracle:bypass-2",
            vulnerability_id=vuln_id,
            service_id="svc:vault",
            assertion_type=OracleAssertionType.HTTP_STATUS,
            expected_value="500",
            repro_script_ref=bypass_ref,
            oracle_spec_hash="sha256:bypass2",
            last_validation_status=ValidationStatus.PASS,
            regression_test_registered=True,
        )
        await c.graph_service.commit_node(bypass_oracle, mutator=MutatorPrincipal.ORACLE_RUNNER)
        await c.graph_service.commit_edge(
            edge_type=EdgeType.VERIFIED_BY,
            source_id=vuln_id,
            target_id=bypass_oracle.node_id,
            mutator=MutatorPrincipal.ORACLE_RUNNER,
        )

        # PR with 'patched-v1' defeats oracle #1, but bypass oracle #2 STILL triggers -> LOCKED!
        await c.github_watcher.handle(
            {
                "repo": "acme/vault",
                "pr_number": 11,
                "status": PRStatus.MERGED.value,
                "commit_sha": "fix11",
                "candidate_image_digest": "img:vault:patched-v1",
                "remediates_vuln_ids": [vuln_id],
            }
        )
        partial_fix = await c.naked_repro_workflow.evaluate_merged_pr("pr:acme/vault#11")
        assert partial_fix[0].repro_defeated is False
        assert ctrl.node_id in partial_fix[0].locked_control_ids

        # 3. RegressionGateWorkflow provisions one fresh sandbox per OracleNode (2 distinct calls)
        provisioned_ids: list[str] = []
        orig_provision = c.sandbox_runner.provision

        async def _spy_provision(*args: object, **kwargs: object) -> object:
            h = await orig_provision(*args, **kwargs)  # type: ignore[arg-type]
            provisioned_ids.append(h.sandbox_id)
            return h

        c.sandbox_runner.provision = _spy_provision  # type: ignore[method-assign]
        reg_report = await c.regression_gate_workflow.evaluate_release_candidate(
            service_id="svc:vault",
            candidate_image_digest="img:vault:patched-v1",
        )
        assert len(reg_report.checks) == 2
        assert reg_report.passed is False
        assert len(provisioned_ids) == 2
        assert len(set(provisioned_ids)) == 2


async def test_replay_fail_closed_evidence_bundle_api_key_loader_rollback_and_shared_cb(
    tmp_path: Path,
) -> None:
    """Verify:
    1. HTTPTrafficReplayEngine fails closed when corpus is missing (never passes 1 /healthz).
    2. WATTLE_AUTHORIZED_KEYS_PATH loads authorized Ed25519 public keys on startup.
    3. POST /mitigations/{control_id}/evidence-bundle compiles EvidenceBundle via HTTP.
    4. ZeroAuthRollbackEngine rolls back ALL active controls for a vulnerability.
    5. Two CircuitBreakerMonitor instances sharing SQLiteGateStateStore trip across replicas.
    """
    # 1. Fail-closed replay when corpus missing or unconfigured
    missing_replay = HTTPTrafficReplayEngine(
        HTTPTrafficReplayConfig(target_base_url="http://shadow.local", corpus_dir=str(tmp_path))
    )
    with pytest.raises(WattleWardError, match="refusing to fail open"):
        await missing_replay.evaluate(mitigation_artifact="rule", corpus_id="does-not-exist")

    unconfigured_replay = HTTPTrafficReplayEngine(
        HTTPTrafficReplayConfig(target_base_url="http://shadow.local")
    )
    with pytest.raises(WattleWardError, match="No replay corpus configured"):
        await unconfigured_replay.evaluate(mitigation_artifact="rule", corpus_id="none")

    # 2. Startup Ed25519 authorized keys file loader
    kp = generate_ed25519_keypair("appsec-oncall@acme.io", key_id="yubikey-99")
    keys_file = tmp_path / "authorized_keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "signer_identity": kp.authorized_key.signer_identity,
                        "key_id": kp.authorized_key.key_id,
                        "public_key_hex": kp.authorized_key.public_key_bytes.hex(),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    settings = WattleWardSettings(
        data_dir=str(tmp_path / "db"),
        authorized_keys_path=str(keys_file),
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle(
            {"kind": "service", "node_id": "svc:edge", "name": "edge"}
        )
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:edge-1",
                "cve_id": "CVE-2026-0812",
                "cwe_id": "CWE-89",
                "affected_service": "svc:edge",
            }
        )
        vuln_id = intake.vulnerability.node_id
        await c.verification_workflow.execute(vuln_id)
        mit = await c.mitigation_workflow.synthesize_and_shadow(vuln_id)

        # 3. Compile EvidenceBundle via POST /mitigations/{control_id}/evidence-bundle
        app = create_app(container=c)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            resp = await client.post(
                f"/mitigations/{mit.control.node_id}/evidence-bundle",
                json={
                    "vuln_id": vuln_id,
                    "observation_window_hours": 24,
                    "evaluated_requests": 12_000_000,
                    "simulated_drops": 0,
                    "false_positive_probability": 0.0,
                    "p99_latency_delta_ms": 0.03,
                },
            )
            assert resp.status_code == 200
            bundle_id = resp.json()["evidence_bundle"]["bundle_id"]

        # Sign using key loaded automatically from WATTLE_AUTHORIZED_KEYS_PATH!
        chal = await c.attestation_gate.request_enforcement_token(bundle_id)
        enforced_1, _ = await c.attestation_gate.submit_attestation(kp.sign_challenge(chal))
        assert enforced_1.enforcement_state == EnforcementState.ENFORCED

        # 4. Bind a second active control (eBPF) to the SAME vuln -> rollback reverts BOTH!
        rb_ref = await c.artifact_store.put_bytes(b'{"action":"detach_ebpf"}')
        ebpf_ctrl = ControlNode(
            node_id="ctrl:ebpf-second",
            control_type=ControlType.EBPF_FILTER,
            enforcement_state=EnforcementState.SHADOW,
            rollback_spec_ref=rb_ref,
            rollback_spec_hash=rb_ref,
            target_service_id="svc:edge",
        )
        await c.graph_service.commit_node(ebpf_ctrl, mutator=MutatorPrincipal.MITIGATION_ENGINE)
        await c.graph_service.commit_edge(
            edge_type=EdgeType.MITIGATES,
            source_id=ebpf_ctrl.node_id,
            target_id=vuln_id,
            mutator=MutatorPrincipal.MITIGATION_ENGINE,
        )

        # 5. Multi-replica CircuitBreakerMonitor: replica A sees t=0s, replica B sees t=35s -> TRIPS!
        cb_replica_a = CircuitBreakerMonitor(c.rollback_engine, state_store=c.gate_state_store)
        cb_replica_b = CircuitBreakerMonitor(c.rollback_engine, state_store=c.gate_state_store)
        t0 = datetime.now(UTC)
        assert (
            await cb_replica_a.observe(
                GatewayTelemetrySample(
                    control_id=ebpf_ctrl.node_id,
                    timestamp=t0,
                    error_5xx_delta_pct=0.25,
                    p99_latency_delta_ms=1.0,
                )
            )
            is None
        )
        tripped = await cb_replica_b.observe(
            GatewayTelemetrySample(
                control_id=ebpf_ctrl.node_id,
                timestamp=t0 + timedelta(seconds=35),
                error_5xx_delta_pct=0.25,
                p99_latency_delta_ms=1.0,
            )
        )
        assert tripped is not None
        assert tripped.control_id == ebpf_ctrl.node_id

        # Re-add second active control and verify rollback_all_for_vulnerability reverts ALL controls
        ebpf_ctrl_3 = ControlNode(
            node_id="ctrl:ebpf-third",
            control_type=ControlType.EBPF_FILTER,
            enforcement_state=EnforcementState.SHADOW,
            rollback_spec_ref=rb_ref,
            rollback_spec_hash=rb_ref,
            target_service_id="svc:edge",
        )
        await c.graph_service.commit_node(ebpf_ctrl_3, mutator=MutatorPrincipal.MITIGATION_ENGINE)
        await c.graph_service.commit_edge(
            edge_type=EdgeType.MITIGATES,
            source_id=ebpf_ctrl_3.node_id,
            target_id=vuln_id,
            mutator=MutatorPrincipal.MITIGATION_ENGINE,
        )
        receipts = await c.rollback_engine.rollback_all_for_vulnerability(
            vuln_id, reason="multi_control_revert"
        )
        assert len(receipts) == 2
        c1_now = await c.graph_service.get_node(enforced_1.node_id)
        c3_now = await c.graph_service.get_node(ebpf_ctrl_3.node_id)
        assert (
            isinstance(c1_now, ControlNode)
            and c1_now.enforcement_state == EnforcementState.ROLLED_BACK
        )
        assert (
            isinstance(c3_now, ControlNode)
            and c3_now.enforcement_state == EnforcementState.ROLLED_BACK
        )
