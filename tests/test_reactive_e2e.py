"""End-to-end reactive EventBus lifecycle, loop safety, and transactional outbox replay tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EnforcementState,
    EnrichmentStatus,
    ExposureTier,
    MutatorPrincipal,
    NodeType,
    PRStatus,
    ReproStatus,
    RolloutState,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import LoopLimitExceededError
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.ingestion import FeedEventEnvelope
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


async def test_full_reactive_lifecycle_from_cve_feed_to_stopgap_retirement(tmp_path: Path) -> None:
    """Single CVE ingest reactively triggers Enrichment -> Stage 1/2 -> Mitigation Shadow,
    then HITL sign-off -> PR merge reactively triggers Naked Repro Gate -> Stopgap Retirement."""
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=True)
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
        await c.deployment_watcher.handle(
            {
                "kind": "endpoint",
                "node_id": "ep:payments/POST/v2/webhooks",
                "service_id": "svc:payments",
                "method": "POST",
                "path": "/v2/webhooks",
                "ingress": ExposureTier.INTERNET_FACING.value,
            }
        )

        # Ingest CVE through calibrated feed gate -> cascades automatically via FactQueue + rules!
        counts = {
            "enrichment": 0,
            "verification": 0,
            "mitigation": 0,
            "remediation": 0,
            "naked_repro": 0,
        }
        orig_enrich = c.enrichment_workflow.enrich_vulnerability
        orig_verify = c.verification_workflow.execute
        orig_mitigate = c.mitigation_workflow.synthesize_and_shadow
        orig_remediate = c.remediation_workflow.generate_and_verify_patch
        orig_naked = c.naked_repro_workflow.evaluate_merged_pr

        async def _wrap_enrich(*args: object, **kwargs: object) -> object:
            counts["enrichment"] += 1
            return await orig_enrich(*args, **kwargs)  # type: ignore[arg-type]

        async def _wrap_verify(*args: object, **kwargs: object) -> object:
            counts["verification"] += 1
            return await orig_verify(*args, **kwargs)  # type: ignore[arg-type]

        async def _wrap_mitigate(*args: object, **kwargs: object) -> object:
            counts["mitigation"] += 1
            return await orig_mitigate(*args, **kwargs)  # type: ignore[arg-type]

        async def _wrap_remediate(*args: object, **kwargs: object) -> object:
            counts["remediation"] += 1
            return await orig_remediate(*args, **kwargs)  # type: ignore[arg-type]

        async def _wrap_naked(*args: object, **kwargs: object) -> object:
            counts["naked_repro"] += 1
            return await orig_naked(*args, **kwargs)  # type: ignore[arg-type]

        c.enrichment_workflow.enrich_vulnerability = _wrap_enrich  # type: ignore[method-assign]
        c.verification_workflow.execute = _wrap_verify  # type: ignore[method-assign]
        c.mitigation_workflow.synthesize_and_shadow = _wrap_mitigate  # type: ignore[method-assign]
        c.remediation_workflow.generate_and_verify_patch = _wrap_remediate  # type: ignore[method-assign]
        c.naked_repro_workflow.evaluate_merged_pr = _wrap_naked  # type: ignore[method-assign]

        res = await c.ingest_feed_event(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="reactive-cve-1",
                entity_key="CVE-2026-0812",
                payload={
                    "external_id": "VULN-REACTIVE-1",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-0812",
                    "affected_service": "svc:payments",
                    "endpoint_id": "ep:payments/POST/v2/webhooks",
                    "affected_version": "1.2.0",
                    "trust_ring": TrustRing.RING_0.value,
                },
            )
        )
        vuln_id = res["dispatched"][0]["vulnerability_id"]
        assert res["dispatched"][0]["reconciled"] is True
        assert res["dispatched"][0]["deduplicated"] is False

        # Verify reactive cascade reached Enrichment VALIDATED -> Stage 2 CONFIRMED -> Control SHADOW
        # AND each workflow fired EXACTLY ONCE (zero split-brain double-firing!)
        assert counts["enrichment"] == 1
        assert counts["verification"] == 1
        assert counts["mitigation"] == 1
        assert counts["remediation"] == 1

        # Structurally duplicate finding (different delivery_id & external_id) deduplicates cleanly
        # without re-triggering EnrichmentWorkflow!
        dup_res = await c.ingest_feed_event(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="reactive-cve-dup-2",
                entity_key="CVE-2026-0812-dup",
                payload={
                    "external_id": "VULN-REACTIVE-DUP-2",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-0812",
                    "affected_service": "svc:payments",
                    "endpoint_id": "ep:payments/POST/v2/webhooks",
                    "affected_version": "1.2.0",
                    "trust_ring": TrustRing.RING_0.value,
                },
            )
        )
        assert dup_res["dispatched"][0]["deduplicated"] is True
        assert dup_res["dispatched"][0]["vulnerability_id"] == vuln_id
        assert counts["enrichment"] == 1
        vuln = await c.graph_service.get_node(vuln_id)
        assert isinstance(vuln, VulnerabilityNode)
        assert vuln.enrichment_status == EnrichmentStatus.VALIDATED
        assert vuln.repro_status == ReproStatus.CONFIRMED

        controls = await c.graph_service.list_nodes(NodeType.CONTROL)
        assert len(controls) == 1
        ctrl = controls[0]
        assert isinstance(ctrl, ControlNode)
        assert ctrl.enforcement_state == EnforcementState.SHADOW

        # Compile shadow telemetry -> Ed25519 HITL enforcement
        ctrl, bundle = await c.mitigation_workflow.compile_evidence_bundle(
            vuln_id=vuln_id,
            control_id=ctrl.node_id,
            telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=14_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.06,
            ),
        )
        kp = generate_ed25519_keypair("sec-lead@infra.internal")
        c.key_verifier.register_key(kp.authorized_key)
        challenge = await c.attestation_gate.request_enforcement_token(bundle.bundle_id)
        ctrl, _ = await c.attestation_gate.submit_attestation(kp.sign_challenge(challenge))
        assert ctrl.enforcement_state == EnforcementState.ENFORCED

        # Open then merge remediating PR -> reactively fires Naked Repro Gate & retires stopgap!
        await c.github_watcher.handle(
            {
                "repo": "org/payments",
                "pr_number": 500,
                "title": "Fix CVE-2026-0812",
                "status": PRStatus.OPEN.value,
                "commit_sha": "fix500",
                "candidate_image_digest": "img:payments:patched-500",
                "remediates_vuln_ids": [vuln_id],
            }
        )
        await c.github_watcher.handle(
            {
                "repo": "org/payments",
                "pr_number": 500,
                "status": PRStatus.MERGED.value,
                "commit_sha": "fix500",
                "candidate_image_digest": "img:payments:patched-500",
                "remediates_vuln_ids": [vuln_id],
            }
        )

        final_ctrl = await c.graph_service.get_node(ctrl.node_id)
        assert isinstance(final_ctrl, ControlNode)
        assert final_ctrl.enforcement_state == EnforcementState.RETIRED
        final_vuln = await c.graph_service.get_node(vuln_id)
        assert isinstance(final_vuln, VulnerabilityNode)
        assert final_vuln.repro_status == ReproStatus.RESOLVED
        assert counts["naked_repro"] == 1

        # Deployment promotion canary -> prod_100 triggers reactive re-score cleanly
        await c.deployment_watcher.handle(
            {
                "kind": "deployment",
                "node_id": "dep:pay:prod",
                "service_id": "svc:payments",
                "environment_id": "env:prod",
                "rollout_state": RolloutState.CANARY.value,
            }
        )
        await c.deployment_watcher.handle(
            {
                "kind": "deployment",
                "node_id": "dep:pay:prod",
                "service_id": "svc:payments",
                "environment_id": "env:prod",
                "rollout_state": RolloutState.PROD_100.value,
            }
        )

        # Ticket deprecation & Environment tier change trigger reactive re-score subscribers
        await c.jira_watcher.handle(
            {
                "entity_kind": "ticket",
                "external_key": "SEC-DEP",
                "state": "active",
                "tracks_node_ids": [vuln_id],
            }
        )
        await c.jira_watcher.handle(
            {
                "entity_kind": "ticket",
                "external_key": "SEC-DEP",
                "state": "deprecated",
                "tracks_node_ids": [vuln_id],
            }
        )
        env_now = await c.graph_service.get_node("env:prod")
        assert isinstance(env_now, EnvironmentNode)
        await c.graph_service.commit_node(
            env_now.model_copy(update={"tier": TrustRing.RING_1}),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )


async def test_transactional_outbox_replay_and_hop_limit(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        # Simulate transient EventBus failure during commit -> event remains unpublished in ledger
        original_publish = c.event_bus.publish

        async def _failing_publish(_evt: StateChangeEvent) -> int:
            raise RuntimeError("bus temporarily unreachable")

        c.event_bus.publish = _failing_publish  # type: ignore[method-assign]
        _, evt = await c.graph_service.commit_node(
            EnvironmentNode(node_id="env:outbox", name="outbox"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        assert evt.published is False
        assert len(await c.ledger_store.list_unpublished_events()) == 1

        # Restore bus and replay outbox sweep
        c.event_bus.publish = original_publish  # type: ignore[method-assign]
        replayed = await c.graph_service.replay_unpublished_events()
        assert replayed == 1
        assert await c.ledger_store.list_unpublished_events() == []

        # Hop limit safety guard rejects runaway event cascades
        with pytest.raises(LoopLimitExceededError):
            await c.event_bus.publish(
                StateChangeEvent(
                    node_id="env:outbox",
                    node_type=NodeType.ENVIRONMENT,
                    mutator=MutatorPrincipal.INFRA_WATCHER,
                    operation="update",
                    state_version_hash="sha256:x",
                    hop_count=99,
                )
            )


async def test_findings_webhook_enqueue_only_when_auto_reconcile_disabled(tmp_path: Path) -> None:
    """In distributed mode (watchers_auto_reconcile=False), /webhooks/findings enqueues onto FactQueue."""
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        watchers_auto_reconcile=False,
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as c:
        res = await c.ingest_feed_event(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="dist-cve-1",
                entity_key="CVE-2026-4444",
                payload={
                    "external_id": "VULN-DIST-1",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-4444",
                    "cwe_id": "CWE-89",
                    "cwe_severity": 9.1,
                    "affected_service": "svc:ledger",
                },
            )
        )
        dispatched = res["dispatched"][0]
        assert dispatched["status"] == "enqueued"
        assert dispatched["reconciled"] is False
        assert dispatched["vulnerability_id"] == "vuln:VULN-DIST-1"
        assert dispatched["deduplicated"] is False
        assert (await c.fact_queue.depth())["pending"] == 1
        assert await c.graph_service.get_node("vuln:VULN-DIST-1") is None

        # Distributed worker drains FactQueue -> materializes VulnerabilityNode & fires core rules
        outcomes = await c.fact_reconciler.drain_queue(consumer_id="worker-dist")
        assert len(outcomes) == 1
        assert (await c.fact_queue.depth())["pending"] == 0
        vuln = await c.graph_service.get_node("vuln:VULN-DIST-1")
        assert isinstance(vuln, VulnerabilityNode)
        assert vuln.cve_id == "CVE-2026-4444"
        assert vuln.priority_score >= 90.0
