"""Tests for Cartography Neo4j asset-graph integration: normalizer, polling watcher,
enrichment provider (contract-verified), worker scheduling, and HMAC snapshot webhook."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from wattle_ward_contracts.enrichment_contract import EnrichmentProviderContractSuite
from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EdgeType,
    EnrichmentStatus,
    EnvironmentKind,
    ExposureTier,
    FactType,
    ReachabilityVerdict,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.watchers.cartography import normalize_cartography_snapshot
from wattle_ward_local.cartography_adapter import (
    CartographyConfig,
    CartographyEnrichmentProvider,
    CartographyPollingWatcher,
    Neo4jCypherHTTPClient,
)
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.api.auth import compute_webhook_signature
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def _neo4j_tx_response(columns: list[str], rows: list[list[Any]]) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "results": [
                {
                    "columns": columns,
                    "data": [{"row": r} for r in rows],
                }
            ],
            "errors": [],
        },
    )


class TestCartographyEnrichmentProviderContract(EnrichmentProviderContractSuite):
    """Verify CartographyEnrichmentProvider satisfies the reusable EnrichmentProvider contract."""

    @pytest.fixture
    def enrichment_provider(self) -> CartographyEnrichmentProvider:
        async def _handler(_request: httpx.Request) -> httpx.Response:
            return _neo4j_tx_response(
                ["service_id", "service_name", "endpoints", "data_paths"],
                [
                    [
                        "svc:payments",
                        "payments",
                        [
                            {
                                "id": "alb:payments-public",
                                "dnsname": "pay.acme.io",
                                "path": "/v2/webhooks",
                                "exposed_internet": True,
                            }
                        ],
                        [
                            {
                                "role": "arn:aws:iam::123456:role/payments-app",
                                "resource": "s3://acme-pci-ledger",
                                "labels": ["S3Bucket"],
                                "sensitivity": ["pci"],
                            }
                        ],
                    ]
                ],
            )

        cfg = CartographyConfig(
            neo4j_url="https://neo4j.internal:7474",
            database="neo4j",
            username="cartography",
            password="readonly-pass",
        )
        return CartographyEnrichmentProvider(cfg, transport=httpx.MockTransport(_handler))


def test_cartography_snapshot_normalizer_all_entity_families_and_prod_guard() -> None:
    snapshot: dict[str, Any] = {
        "environments": [
            {
                "id": "aws:111122223333",
                "name": "prod-us-east",
                "cluster_name": "eks-prod",
                "environment": "production",
                "base_url": "https://prod.acme.io",
                "compliance_domains": ["PCI-DSS"],
                "lastupdated": 1700000100,
            },
            {
                "id": "ns:staging",
                "name": "checkout-staging",
                "cluster_name": "eks-staging",
                "environment": "staging",
                "base_url": "https://checkout.staging.acme.io",
                "lastupdated": 1700000100,
            },
            {"id": "ns:kube-system", "name": "kube-system", "lastupdated": 1700000100},
        ],
        "services": [
            {
                "id": "repo:acme/payments",
                "name": "acme/payments",
                "repo_url": "https://github.com/acme/payments",
                "namespace": "prod-us-east",
                "cluster_name": "eks-prod",
                "trust_ring": "ring_0",
                "data_sensitivity": ["pci", "pii"],
                "lastupdated": 1700000100,
            }
        ],
        "ownership_updates": [
            {
                "service_name": "payments",
                "codeowners": ["team-payments", "@sec-eng"],
                "lastupdated": 1700000101,
            }
        ],
        "deployments": [
            {
                "name": "payments",
                "cluster_name": "eks-prod",
                "namespace": "prod-us-east",
                "image_digest": "sha256:abc123",
                "replica_count": 4,
                "lastupdated": 1700000102,
            }
        ],
        "endpoints": [
            {
                "id": "alb-payments",
                "service_name": "payments",
                "method": "POST",
                "path": "/v2/charge",
                "protocol": "https",
                "exposed_internet": True,
                "lastupdated": 1700000103,
            }
        ],
        "vulnerabilities": [
            {
                "cve_id": "CVE-2026-9911",
                "cwe_id": "CWE-89",
                "severity": "critical",
                "service_name": "payments",
                "affected_package": "sqlalchemy",
                "affected_version": "1.4.0",
                "lastupdated": 1700000104,
            }
        ],
    }

    facts = normalize_cartography_snapshot(snapshot)
    fact_types = [f.fact_type for f in facts]
    assert fact_types == [
        FactType.ENVIRONMENT_OBSERVED,
        FactType.ENVIRONMENT_OBSERVED,
        FactType.SERVICE_OBSERVED,
        FactType.SERVICE_OBSERVED,
        FactType.DEPLOYMENT_OBSERVED,
        FactType.ENDPOINT_OBSERVED,
        FactType.VULNERABILITY_OBSERVED,
    ]
    # Production environment MUST NEVER be repro_target_eligible even with base_url
    prod_env_payload = facts[0].payload
    assert prod_env_payload.fact_kind == "environment_observed"
    assert prod_env_payload.environment_kind == EnvironmentKind.PRODUCTION
    assert prod_env_payload.repro_target_eligible is False

    # Staging environment with base_url IS repro_target_eligible
    stg_env_payload = facts[1].payload
    assert stg_env_payload.fact_kind == "environment_observed"
    assert stg_env_payload.environment_kind == EnvironmentKind.STAGING
    assert stg_env_payload.repro_target_eligible is True

    # Ownership update emits partial_update=True
    owner_payload = facts[3].payload
    assert owner_payload.fact_kind == "service_observed"
    assert owner_payload.partial_update is True
    assert owner_payload.codeowners == ["@team-payments", "@sec-eng"]

    # Internet-exposed ALB emits INTERNET_FACING
    ep_payload = facts[5].payload
    assert ep_payload.fact_kind == "endpoint_observed"
    assert ep_payload.ingress == ExposureTier.INTERNET_FACING

    # CVE severity label maps to CVSS 9.5
    vuln_payload = facts[6].payload
    assert vuln_payload.fact_kind == "vulnerability_observed"
    assert vuln_payload.cwe_severity == 9.5


async def test_cartography_polling_watcher_reconciles_and_fires_default_rules(
    tmp_path: Path,
) -> None:
    """CartographyPollingWatcher pulls incremental Neo4j rows -> FactQueue -> FactReconciler ->
    default lifecycle rules escalate open vulns and advance the monotonic watermark."""
    seen_auth_headers: list[str] = []
    seen_since_tags: list[int] = []

    async def _neo4j_mock(request: httpx.Request) -> httpx.Response:
        seen_auth_headers.append(request.headers.get("Authorization", ""))
        body = json.loads(request.content.decode("utf-8"))
        stmt = body["statements"][0]["statement"]
        since_tag = int(body["statements"][0]["parameters"].get("since_update_tag", 0))
        seen_since_tags.append(since_tag)

        # Second poll with since_tag >= 500 returns no new rows
        if since_tag >= 500:
            return _neo4j_tx_response(["id"], [])

        if "AWSAccount" in stmt:
            return _neo4j_tx_response(
                [
                    "labels",
                    "id",
                    "name",
                    "cluster_name",
                    "environment",
                    "tier",
                    "application_id",
                    "base_url",
                    "compliance_domains",
                    "lastupdated",
                ],
                [
                    [
                        ["KubernetesNamespace"],
                        "env:prod-eks:payments",
                        "payments-prod",
                        "prod-eks",
                        "production",
                        "ring_0",
                        None,
                        "https://payments.acme.io",
                        ["PCI-DSS"],
                        450,
                    ]
                ],
            )
        if "GitHubRepository" in stmt and "ADMIN|MAINTAIN" not in stmt:
            return _neo4j_tx_response(
                [
                    "labels",
                    "id",
                    "name",
                    "repo_url",
                    "namespace",
                    "cluster_name",
                    "application_id",
                    "environment_id",
                    "trust_ring",
                    "codeowners",
                    "data_sensitivity",
                    "deprecated",
                    "lastupdated",
                ],
                [
                    [
                        ["ECSService"],
                        "svc:payments",
                        "payments",
                        "https://github.com/acme/payments",
                        "payments-prod",
                        "prod-eks",
                        None,
                        "env:prod-eks:payments",
                        "ring_0",
                        [],
                        ["pci"],
                        False,
                        460,
                    ]
                ],
            )
        if "ADMIN|MAINTAIN" in stmt:
            return _neo4j_tx_response(
                ["repo_id", "service_name", "codeowners", "lastupdated"],
                [["repo:acme/payments", "payments", ["payments-sec"], 470]],
            )
        if "d.rollout_state" in stmt:
            return _neo4j_tx_response(
                [
                    "labels",
                    "id",
                    "name",
                    "service_id",
                    "environment_id",
                    "namespace",
                    "cluster_name",
                    "image_digest",
                    "commit_sha",
                    "version_tag",
                    "replica_count",
                    "rollout_state",
                    "lastupdated",
                ],
                [
                    [
                        ["KubernetesDeployment"],
                        "dep-1",
                        "payments",
                        "svc:payments",
                        "env:prod-eks:payments",
                        "payments-prod",
                        "prod-eks",
                        "sha256:pay999",
                        "commit1",
                        "v2.1.0",
                        3,
                        "prod_100",
                        480,
                    ]
                ],
            )
        if "LoadBalancerV2" in stmt:
            return _neo4j_tx_response(
                [
                    "labels",
                    "id",
                    "service_id",
                    "service_name",
                    "method",
                    "path",
                    "protocol",
                    "exposed_internet",
                    "auth_scheme",
                    "dnsname",
                    "lastupdated",
                ],
                [
                    [
                        ["LoadBalancerV2"],
                        "ep:svc:payments/POST/v2/webhooks",
                        "svc:payments",
                        "payments",
                        "POST",
                        "/v2/webhooks",
                        "https",
                        True,
                        "hmac",
                        "pay.acme.io",
                        490,
                    ]
                ],
            )
        if "MATCH (v:CVE)" in stmt:
            return _neo4j_tx_response(
                [
                    "cve_id",
                    "cwe_id",
                    "cvss_score",
                    "severity",
                    "service_id",
                    "service_name",
                    "affected_package",
                    "affected_version",
                    "lastupdated",
                ],
                [
                    [
                        "CVE-2026-0812",
                        "CWE-89",
                        9.8,
                        "critical",
                        "svc:payments",
                        "payments",
                        "payments-parser",
                        "1.2.0",
                        500,
                    ]
                ],
            )
        return _neo4j_tx_response(["id"], [])

    cfg = CartographyConfig(
        neo4j_url="https://neo4j.internal:7474",
        database="neo4j",
        bearer_token="neo4j-ro-token",
        poll_interval_seconds=120.0,
    )
    watcher = CartographyPollingWatcher(cfg, transport=httpx.MockTransport(_neo4j_mock))
    assert watcher.watcher_id == "cartography_topology"
    assert watcher.default_interval_seconds == 120.0

    # Poll #1 fetches all 6 incremental entity families and advances watermark to 500
    facts_poll1 = await watcher.poll()
    assert len(facts_poll1) == 6
    assert watcher.last_update_tag == 500
    assert all(h == "Bearer neo4j-ro-token" for h in seen_auth_headers)

    # Poll #2 passes since_update_tag=500 and emits 0 duplicate facts
    facts_poll2 = await watcher.poll()
    assert facts_poll2 == []
    assert 500 in seen_since_tags

    # Enqueue and reconcile through WattleWardContainer (with core-lifecycle-rules v1 preloaded)
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        for f in facts_poll1:
            await container.fact_queue.enqueue(f)

        outcomes = await container.fact_reconciler.drain_queue(consumer_id="cartography-test")
        assert len(outcomes) == 6

        env = await container.graph_service.get_node("env:prod-eks:payments")
        assert isinstance(env, EnvironmentNode)
        assert env.tier == TrustRing.RING_0
        assert env.repro_target_eligible is False

        svc = await container.graph_service.get_node("svc:payments")
        assert isinstance(svc, ServiceNode)
        assert svc.codeowners == ["@payments-sec"]
        assert DataSensitivity.PCI in svc.data_sensitivity

        ep = await container.graph_service.get_node("ep:svc:payments/POST/v2/webhooks")
        assert isinstance(ep, EndpointNode)
        assert ep.ingress == ExposureTier.INTERNET_FACING

        vuln = await container.graph_service.get_node("vuln:CVE-2026-0812:payments")
        assert isinstance(vuln, VulnerabilityNode)
        assert vuln.priority_score >= 90.0
        assert vuln.exposure_alert_open is True

        fired_rules = {m.rule_id for o in outcomes for m in o.rules_fired}
        assert "vuln_detected_dispatch_enrichment" in fired_rules
        assert "vuln_critical_cvss_escalate" in fired_rules
        assert "env_ring0_prod_triggers_rescore" in fired_rules

        exposes = await container.graph_service.graph.get_edges(
            source_id="svc:payments", edge_type=EdgeType.EXPOSES
        )
        assert len(exposes) == 1


async def test_cartography_enrichment_workflow_and_graceful_fallbacks(tmp_path: Path) -> None:
    """CartographyEnrichmentProvider enriches findings with live internet + IAM S3 paths,
    and degrades cleanly when unconfigured or when Neo4j returns an error."""

    async def _blast_handler(_request: httpx.Request) -> httpx.Response:
        return _neo4j_tx_response(
            ["service_id", "service_name", "endpoints", "data_paths"],
            [
                [
                    "svc:payments",
                    "payments",
                    [
                        {
                            "id": "alb:payments-ext",
                            "dnsname": "pay.acme.io",
                            "path": "/v2/webhooks",
                            "exposed_internet": True,
                        }
                    ],
                    [
                        {
                            "role": "arn:aws:iam::111:role/payments",
                            "resource": "s3://pci-cardholder-vault",
                            "labels": ["S3Bucket"],
                            "sensitivity": ["pci"],
                        }
                    ],
                ]
            ],
        )

    carto_provider = CartographyEnrichmentProvider(
        CartographyConfig(neo4j_url="https://neo4j.internal:7474", username="ro", password="pw"),
        transport=httpx.MockTransport(_blast_handler),
    )

    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle(
            {"kind": "service", "node_id": "svc:payments", "name": "payments"}
        )
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:carto-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:payments",
                "affected_version": "1.2.0",
            }
        )
        # Run EnrichmentWorkflow with CartographyEnrichmentProvider attached
        c.enrichment_workflow._providers.append(carto_provider)
        outcome = await c.enrichment_workflow.enrich_vulnerability(intake.vulnerability.node_id)
        assert outcome.final_status == EnrichmentStatus.VALIDATED
        assert outcome.reachability_verdict == ReachabilityVerdict.REACHABLE
        assert any(
            h.target_route == "/v2/webhooks"
            and any("cartography_exposed_endpoint" in pre for pre in h.preconditions)
            for h in outcome.repro_hypotheses
        )
        assert len(outcome.stored_artifact_refs) >= 1

    # Unconfigured provider returns clean fallback without raising
    unconfigured = CartographyEnrichmentProvider(CartographyConfig(neo4j_url=""))
    from wattle_ward_core.domain.enrichment import EnrichmentRequest

    fallback_res = await unconfigured.enrich(
        EnrichmentRequest(vulnerability={"node_id": "v1", "affected_service": "svc:x"})
    )
    assert fallback_res.reachability_verdict == ReachabilityVerdict.UNKNOWN
    assert fallback_res.raw_evidence["cartography_configured"] is False

    # HTTP error / exception fallback
    async def _failing_transport(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("neo4j unreachable")

    failing_provider = CartographyEnrichmentProvider(
        CartographyConfig(neo4j_url="https://neo4j.down:7474"),
        transport=httpx.MockTransport(_failing_transport),
    )
    err_res = await failing_provider.enrich(
        EnrichmentRequest(vulnerability={"node_id": "v2", "affected_service": "svc:x"})
    )
    assert err_res.reachability_verdict == ReachabilityVerdict.UNKNOWN
    assert "ConnectError" in err_res.raw_evidence["error"]

    # Non-200 HTTP response from Neo4j returns empty rows safely
    async def _bad_status(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    client_503 = Neo4jCypherHTTPClient(
        CartographyConfig(neo4j_url="https://neo4j.internal:7474"),
        transport=httpx.MockTransport(_bad_status),
    )
    assert await client_503.query("MATCH (n) RETURN n") == []


async def test_cartography_runtime_wiring_scheduler_and_hmac_webhook(tmp_path: Path) -> None:
    """Configuring WATTLE_CARTOGRAPHY_NEO4J_URL registers the leased poller and enrichment
    entry point, and POST /webhooks/cartography verifies HMAC and enqueues into FactQueue."""
    secret = "cartography-webhook-secret"
    settings = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path),
        webhook_secret=secret,
        enable_reactive_workflows=False,
        cartography_neo4j_url="https://neo4j.internal:7474",
        cartography_neo4j_user="cartography",
        cartography_neo4j_password="ro",
        enrichment_providers="cve_research,cartography_cloud_context",
    )
    async with WattleWardContainer(settings) as container:
        # Poller registered in DistributedWorkerCoordinator
        status = await container.worker_coordinator.get_status()
        job_ids = {j["job_id"] for j in status["jobs"]}
        assert "poll:cartography_topology" in job_ids

        # Enrichment provider loaded via entry_points + configured with Neo4j settings
        provider_ids = [p.provider_id for p in container.enrichment_providers]
        assert "cartography_cloud_context" in provider_ids

        # Exercise HMAC-protected POST /webhooks/cartography
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            snapshot_bytes = json.dumps(
                {
                    "environments": [
                        {
                            "id": "env:aws-prod",
                            "name": "aws-prod",
                            "environment": "production",
                            "tier": "ring_0",
                            "lastupdated": 1001,
                        }
                    ],
                    "services": [
                        {
                            "id": "svc:ledger",
                            "name": "ledger",
                            "environment_id": "env:aws-prod",
                            "lastupdated": 1001,
                        }
                    ],
                }
            ).encode("utf-8")

            # Missing HMAC signature rejected in prod
            unauth = await client.post(
                "/webhooks/cartography",
                content=snapshot_bytes,
                headers={"Content-Type": "application/json"},
            )
            assert unauth.status_code == 401

            # Valid HMAC signature accepted and enqueued onto FactQueue
            ok = await client.post(
                "/webhooks/cartography",
                content=snapshot_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-Wattle-Signature-256": compute_webhook_signature(secret, snapshot_bytes),
                    "X-Wattle-Delivery-Id": "carto-sync-1001",
                },
            )
            assert ok.status_code == 200
            body = ok.json()
            assert body["enqueued_count"] == 2

            # Drain FactQueue and verify nodes materialized in Symbolic Graph
            drained = await container.fact_reconciler.drain_queue(consumer_id="webhook-test")
            assert len(drained) == 2
            assert await container.graph_service.get_node("env:aws-prod") is not None
            assert await container.graph_service.get_node("svc:ledger") is not None
