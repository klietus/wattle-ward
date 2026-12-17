"""Tests for EnrichmentWorkflow, Watchers, PR Context Inheritance, Lineage & Blast-Radius Scoring."""

from __future__ import annotations

from pathlib import Path

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EnrichmentStatus,
    ExposureTier,
    PROriginType,
    PRStatus,
    ReachabilityVerdict,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


async def test_cve_enrichment_validated_and_not_applicable_paths(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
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

        # Vulnerable version 1.2.0 -> enrichment validates and produces Stage 1 repro_hypotheses
        intake1 = await c.intake_service.ingest_finding(
            {
                "external_id": "VULN-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:payments",
                "endpoint_id": "ep:payments/POST/v2/webhooks",
                "affected_version": "1.2.0",
            }
        )
        assert intake1.deduplicated is False

        # Structural deduplication catches duplicate finding
        intake1_dup = await c.intake_service.ingest_finding(
            {
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:payments",
                "endpoint_id": "ep:payments/POST/v2/webhooks",
            }
        )
        assert intake1_dup.deduplicated is True
        assert intake1_dup.matched_existing_id == intake1.vulnerability.node_id

        out1 = await c.enrichment_workflow.enrich_vulnerability(intake1.vulnerability.node_id)
        assert out1.final_status == EnrichmentStatus.VALIDATED
        assert out1.ready_for_repro is True
        assert out1.reachability_verdict == ReachabilityVerdict.REACHABLE
        assert len(out1.repro_hypotheses) >= 1
        assert len(out1.stored_artifact_refs) >= 1
        trace1 = await c.ledger_store.get_trace(out1.reasoning_trace_id)
        assert trace1 is not None and trace1.deterministic_proof_ref.startswith("sha256:")

        # Patched version 1.2.1 -> enrichment deterministically marks NOT_APPLICABLE
        intake2 = await c.intake_service.ingest_finding(
            {
                "external_id": "VULN-PATCHED",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:payments",
                "affected_package": "other-pkg",
                "affected_version": "1.2.1",
            }
        )
        out2 = await c.enrichment_workflow.enrich_vulnerability(intake2.vulnerability.node_id)
        assert out2.final_status == EnrichmentStatus.NOT_APPLICABLE
        assert out2.ready_for_repro is False


async def test_watchers_pr_inheritance_scoring_and_invariant_drift(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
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
                "node_id": "svc:checkout",
                "name": "checkout",
                "environment_id": "env:prod",
                "trust_ring": TrustRing.RING_1.value,
                "data_sensitivity": [DataSensitivity.PCI.value],
            }
        )
        await c.docs_watcher.handle(
            {
                "doc_type": "codeowners",
                "service_id": "svc:checkout",
                "codeowners": ["@checkout-sec"],
                "git_velocity_owner": "alice@org",
                "routing_issue_queue_ref": "JIRA-CHK",
            }
        )
        await c.jira_watcher.handle(
            {
                "entity_kind": "project",
                "node_id": "proj:q4-checkout",
                "name": "Q4 Checkout",
                "owner_team": "team-checkout",
                "compliance_scope": ["PCI-DSS", "SOX"],
                "trust_ring": TrustRing.RING_0.value,
                "invariants": ["idempotent_ledger_writes"],
                "owns_service_ids": ["svc:checkout"],
            }
        )
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:sqli",
                "source_type": VulnerabilitySourceType.SAST.value,
                "cwe_id": "CWE-89",
                "cwe_severity": 9.0,
                "affected_service": "svc:checkout",
                "trust_ring": TrustRing.RING_1.value,
                "data_sensitivity": [DataSensitivity.PII.value],
            }
        )
        await c.jira_watcher.handle(
            {
                "entity_kind": "ticket",
                "external_key": "SEC-412",
                "state": "in_progress",
                "owner_team": "team-checkout",
                "tracks_node_ids": [intake.vulnerability.node_id],
            }
        )

        # Multi-parent PR inherits strictest ring (Ring 0) + union of compliance & invariants
        pr_res = await c.github_watcher.process_event(
            external_delivery_id="gh-del-1",
            payload={
                "repo": "org/checkout",
                "pr_number": 77,
                "title": "Fix SQLi in checkout",
                "status": PRStatus.OPEN.value,
                "commit_sha": "abc777",
                "remediates_vuln_ids": [intake.vulnerability.node_id],
                "advances_project_ids": ["proj:q4-checkout"],
            },
        )
        assert pr_res["origin_type"] == PROriginType.VULNERABILITY_FIX.value
        pr_node = await c.graph_service.get_node("pr:org/checkout#77")
        assert isinstance(pr_node, PRNode)
        assert pr_node.inherited_trust_ring == TrustRing.RING_0
        assert {"PCI-DSS", "PII", "SOX"}.issubset(set(pr_node.inherited_compliance_scope))
        assert "idempotent_ledger_writes" in pr_node.inherited_invariants

        # Duplicate webhook delivery ignored idempotently
        dup = await c.github_watcher.process_event(
            external_delivery_id="gh-del-1",
            payload={"repo": "org/checkout", "pr_number": 77},
        )
        assert dup["status"] == "duplicate_ignored"

        # Score vulnerability and inspect deterministic ReasoningTrace ('Check My Work')
        scored, score_trace = await c.scorer.score_vulnerability(intake.vulnerability.node_id)
        assert scored.priority_score >= 85.0
        assert score_trace.verdict == "P0_CRITICAL_IMMEDIATE_ESCALATION"

        # ThreatModel referencing deprecated service triggers invariant drift detection
        await c.deployment_watcher.handle(
            {
                "kind": "service",
                "node_id": "svc:legacy",
                "name": "legacy",
                "deprecated": True,
            }
        )
        tm_res = await c.docs_watcher.handle(
            {
                "doc_type": "threat_model",
                "name": "legacy-tm",
                "governs_service_ids": ["svc:legacy"],
            }
        )
        assert any(
            f["violation_type"] == "governed_service_deprecated"
            for f in tm_res["broken_invariants"]
        )
        await c.docs_watcher.handle(
            {"doc_type": "adr", "adr_id": "ADR-01", "title": "Enforce mTLS"}
        )

        # Deployment + Project + Bug Bounty lineage queries
        await c.deployment_watcher.handle(
            {
                "kind": "deployment",
                "service_id": "svc:checkout",
                "environment_id": "env:prod",
                "commit_sha": "abc777",
                "bundled_pr_ids": ["pr:org/checkout#77"],
            }
        )
        dep_lin = await c.lineage_service.get_deployment_lineage(
            commit_sha="abc777", env="env:prod"
        )
        assert len(dep_lin["deployments"]) == 1
        bounty_lin = await c.lineage_service.get_bug_bounty_lineage(intake.vulnerability.node_id)
        assert len(bounty_lin["remediating_prs"]) == 1
        proj_lin = await c.lineage_service.get_project_lineage("proj:q4-checkout")
        assert len(proj_lin["pull_requests"]) == 1
