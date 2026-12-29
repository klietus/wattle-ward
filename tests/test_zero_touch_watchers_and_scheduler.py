"""End-to-end tests for Zero-Touch Out-of-Band Watchers and Scaled-Out Distributed Worker Scheduling."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from wattle_ward_core.domain.auth import Role, permissions_for_roles
from wattle_ward_core.domain.enums import (
    EnforcementState,
    EnvironmentKind,
    ExposureTier,
    PRStatus,
    RolloutState,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_core.scheduler.coordinator import (
    DistributedWorkerCoordinator,
    ScheduledJobSpec,
)
from wattle_ward_core.watchers.repo_poller import OutOfBandRepoWatcher
from wattle_ward_local.code_reachability import LocalFilesystemRepoInspector
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_local.k8s_watcher import KubernetesHTTPPollingWatcher, KubernetesWatcherConfig
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.api.auth import compute_webhook_signature
from wattle_ward_runtime.cli import main as cli_main
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


async def test_github_org_zero_touch_webhooks_flow_to_fifo_reconciler(tmp_path: Path) -> None:
    """Verify native GitHub Org webhooks require zero repo/CI edits and reconcile cleanly."""
    secret = "org-webhook-secret"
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
            # 1. Unsigned org webhook rejected with 401
            pr_body = json.dumps(
                {
                    "repository": {"full_name": "acme/checkout"},
                    "pull_request": {
                        "number": 77,
                        "state": "closed",
                        "merged": True,
                        "title": "Fix SQL injection (Fixes CVE-2026-8888)",
                        "body": "Closes vuln:CVE-2026-8888",
                        "merge_commit_sha": "deadbeef77",
                        "user": {"login": "alice"},
                    },
                }
            ).encode("utf-8")
            assert (
                await client.post(
                    "/webhooks/github-org",
                    content=pr_body,
                    headers={"X-GitHub-Event": "pull_request"},
                )
            ).status_code == 401

            # 2. Signed PR, deployment_status, dependabot_alert, and code_scanning_alert webhooks
            events: list[tuple[str, str, dict[str, Any]]] = [
                (
                    "dependabot_alert",
                    "gh-del-1",
                    {
                        "repository": {"full_name": "acme/checkout"},
                        "alert": {
                            "number": 5,
                            "dependency": {"package": {"name": "pyyaml"}},
                            "security_advisory": {
                                "cve_id": "CVE-2026-8888",
                                "severity": "critical",
                                "cwes": [{"cwe_id": "CWE-502"}],
                            },
                        },
                    },
                ),
                (
                    "code_scanning_alert",
                    "gh-del-2",
                    {
                        "repository": {"full_name": "acme/checkout"},
                        "alert": {
                            "number": 9,
                            "rule": {
                                "id": "py/sql-injection",
                                "security_severity_level": "high",
                                "tags": ["external/cwe/cwe-89"],
                            },
                        },
                    },
                ),
                (
                    "deployment_status",
                    "gh-del-3",
                    {
                        "repository": {"full_name": "acme/checkout"},
                        "deployment": {
                            "id": 9001,
                            "environment": "production",
                            "sha": "deadbeef77",
                            "ref": "v2.1.0",
                        },
                        "deployment_status": {"state": "success"},
                    },
                ),
                (
                    "pull_request",
                    "gh-del-4",
                    json.loads(pr_body.decode("utf-8")),
                ),
            ]

            for ev_type, del_id, body_obj in events:
                raw = json.dumps(body_obj).encode("utf-8")
                resp = await client.post(
                    "/webhooks/github-org",
                    content=raw,
                    headers={
                        "Content-Type": "application/json",
                        "X-GitHub-Event": ev_type,
                        "X-GitHub-Delivery": del_id,
                        "X-Hub-Signature-256": compute_webhook_signature(secret, raw),
                    },
                )
                assert resp.status_code == 200
                assert len(resp.json()["enqueued"]) == 1

            # 3. Drain FIFO reconciler via /scheduler/tick (authenticated operator in prod mode)
            ops_pair = await container.system_token_service.issue_token_pair(
                subject="ops-scheduler@acme.io",
                roles=[Role.OPERATOR],
                permissions=permissions_for_roles([Role.OPERATOR]),
            )
            tick_resp = await client.post(
                "/scheduler/tick",
                headers={"Authorization": f"Bearer {ops_pair.access_token}"},
                json={"roles": ["reconciler"], "force": True},
            )
            assert tick_resp.status_code == 200
            assert tick_resp.json()["results"][0]["items_processed"] == 4

            # Verify all nodes materialized in Symbolic Graph!
            vuln_dep = await container.graph_service.get_node("vuln:CVE-2026-8888")
            assert isinstance(vuln_dep, VulnerabilityNode)
            assert vuln_dep.cwe_id == "CWE-502"

            vuln_sast = await container.graph_service.get_node("vuln:codescan:acme/checkout:9")
            assert isinstance(vuln_sast, VulnerabilityNode)
            assert vuln_sast.source_type == VulnerabilitySourceType.SAST

            dep_node = await container.graph_service.get_node(
                "dep:svc:checkout:env:checkout-production"
            )
            assert isinstance(dep_node, DeploymentNode)
            assert dep_node.rollout_state == RolloutState.PROD_100

            pr_node = await container.graph_service.get_node("pr:acme/checkout#77")
            assert isinstance(pr_node, PRNode)
            assert pr_node.status == PRStatus.MERGED


async def test_k8s_and_out_of_band_repo_polling_watchers(tmp_path: Path) -> None:
    """Verify zero-touch K8s API poller & out-of-band repo poller emit accurate topology & CVEs."""

    # 1. Mock read-only Kubernetes API
    def _k8s_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("Authorization") == "Bearer k8s-ro-token"
        if req.url.path == "/api/v1/namespaces":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {"metadata": {"name": "kube-system", "resourceVersion": "1"}},
                        {
                            "metadata": {
                                "name": "checkout-prod",
                                "resourceVersion": "10",
                                "labels": {
                                    "app.kubernetes.io/part-of": "checkout",
                                    "wattle-ward/exposure": "internet_facing",
                                    "wattle-ward/compliance": "PCI-DSS,SOC2",
                                },
                            }
                        },
                        {
                            "metadata": {
                                "name": "checkout-staging",
                                "resourceVersion": "11",
                                "labels": {"app.kubernetes.io/part-of": "checkout"},
                                "annotations": {
                                    "wattle-ward/base-url": "https://checkout.staging.example"
                                },
                            }
                        },
                    ]
                },
            )
        if req.url.path == "/apis/apps/v1/deployments":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "metadata": {
                                "name": "checkout-api",
                                "namespace": "checkout-prod",
                                "resourceVersion": "20",
                                "labels": {"app.kubernetes.io/part-of": "checkout"},
                            },
                            "spec": {
                                "replicas": 3,
                                "template": {
                                    "spec": {
                                        "containers": [
                                            {"image": "ghcr.io/acme/checkout-api:v1.9.0"}
                                        ]
                                    }
                                },
                            },
                            "status": {"readyReplicas": 3},
                        }
                    ]
                },
            )
        if req.url.path == "/apis/networking.k8s.io/v1/ingresses":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "metadata": {
                                "name": "checkout-ing",
                                "namespace": "checkout-prod",
                                "resourceVersion": "30",
                            },
                            "spec": {
                                "tls": [{"hosts": ["checkout.acme.io"]}],
                                "rules": [
                                    {
                                        "http": {
                                            "paths": [
                                                {
                                                    "path": "/v2/pay",
                                                    "backend": {
                                                        "service": {"name": "checkout-api"}
                                                    },
                                                }
                                            ]
                                        }
                                    }
                                ],
                            },
                        }
                    ]
                },
            )
        return httpx.Response(404)

    k8s_watcher = KubernetesHTTPPollingWatcher(
        KubernetesWatcherConfig(
            api_server_url="https://k8s.internal:6443",
            cluster_name="prod-us-west",
            bearer_token="k8s-ro-token",
        ),
        transport=httpx.MockTransport(_k8s_handler),
    )

    # 2. Seed a local repo with CODEOWNERS, openapi.yaml, and requirements.txt (zero edits needed!)
    repo_dir = tmp_path / "billing-service"
    (repo_dir / ".github").mkdir(parents=True)
    (repo_dir / ".github" / "CODEOWNERS").write_text(
        "# owners\n* @team-billing @sec-lead\n", encoding="utf-8"
    )
    (repo_dir / "openapi.yaml").write_text(
        "openapi: 3.0.0\npaths:\n  /v1/invoices:\n    post:\n      summary: Create\n",
        encoding="utf-8",
    )
    (repo_dir / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")

    async def _local_file_reader(_repo_id: str, rel_path: str) -> str | None:
        target = repo_dir / rel_path
        return target.read_text(encoding="utf-8") if target.is_file() else None

    async def _fake_osv_lookup(pkg: str, _eco: str | None) -> list[dict[str, Any]]:
        if pkg.lower() == "pyyaml":
            return [{"cve_id": "CVE-2020-14343", "cwe_id": "CWE-502", "severity": "critical"}]
        return []

    repo_watcher = OutOfBandRepoWatcher(
        repo_inspector=LocalFilesystemRepoInspector([repo_dir]),
        watched_packages=[("PyYAML", "PyPI")],
        advisory_lookup=_fake_osv_lookup,
        file_reader=_local_file_reader,
    )

    settings = WattleWardSettings(data_dir=str(tmp_path / "data"), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        container.worker_coordinator.register_polling_watcher(k8s_watcher)
        container.worker_coordinator.register_polling_watcher(repo_watcher)

        # Run poller role -> enqueues facts -> run reconciler role -> materializes Symbolic Graph
        poll_results = await container.worker_coordinator.tick(roles={"pollers"}, force=True)
        assert all(r.status == "executed" for r in poll_results)
        assert sum(r.items_processed for r in poll_results) >= 8

        rec_results = await container.worker_coordinator.tick(roles={"reconciler"}, force=True)
        assert rec_results[0].items_processed >= 8

        # Verify K8s production vs staging invariants
        prod_env = await container.graph_service.get_node("env:prod-us-west:checkout-prod")
        assert isinstance(prod_env, EnvironmentNode)
        assert prod_env.environment_kind == EnvironmentKind.PRODUCTION
        assert prod_env.repro_target_eligible is False

        stg_env = await container.graph_service.get_node("env:prod-us-west:checkout-staging")
        assert isinstance(stg_env, EnvironmentNode)
        assert stg_env.environment_kind == EnvironmentKind.STAGING
        assert stg_env.repro_target_eligible is True
        assert stg_env.base_url == "https://checkout.staging.example"

        ing_ep = await container.graph_service.get_node("ep:svc:checkout-api/ANY/v2/pay")
        assert isinstance(ing_ep, EndpointNode)
        assert ing_ep.ingress == ExposureTier.INTERNET_FACING

        # Verify OutOfBandRepoWatcher discovered CODEOWNERS, OpenAPI route, and CVE
        billing_svc = await container.graph_service.get_node("svc:billing-service")
        assert isinstance(billing_svc, ServiceNode)
        assert "@team-billing" in billing_svc.codeowners
        assert await container.graph_service.get_node("ep:svc:billing-service/POST/v1/invoices")
        assert await container.graph_service.get_node("vuln:CVE-2020-14343:billing-service")


async def test_alertmanager_triggers_zero_auth_circuit_breaker_rollback_bypassing_queue(
    tmp_path: Path,
) -> None:
    """Verify Alertmanager 5xx firing alert immediately trips CircuitBreakerMonitor (<100ms)."""
    settings = WattleWardSettings(
        env="dev",
        data_dir=str(tmp_path),
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        intake = await container.intake_service.ingest_finding(
            {
                "node_id": "vuln:cb-alert-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:edge",
            }
        )
        await container.verification_workflow.execute(intake.vulnerability.node_id)
        mit = await container.mitigation_workflow.synthesize_and_shadow(
            intake.vulnerability.node_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.02,
            ),
        )
        assert mit.evidence_bundle is not None
        kp = generate_ed25519_keypair("appsec@acme.io")
        container.key_verifier.register_key(kp.authorized_key)
        chal = await container.attestation_gate.request_enforcement_token(
            mit.evidence_bundle.bundle_id
        )
        enforced_ctrl, _ = await container.attestation_gate.submit_attestation(
            kp.sign_challenge(chal)
        )
        assert enforced_ctrl.enforcement_state == EnforcementState.ENFORCED

        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/webhooks/alertmanager",
                json={
                    "status": "firing",
                    "alerts": [
                        {
                            "status": "firing",
                            "fingerprint": "fp-5xx-1",
                            "labels": {"control_id": enforced_ctrl.node_id},
                            "annotations": {
                                "error_5xx_delta_pct": "0.15",
                                "p99_latency_delta_ms": "1.2",
                                "sustained_seconds": "40",
                            },
                        }
                    ],
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["enqueued_count"] == 1
            assert len(body["rollbacks_triggered"]) == 1
            assert body["rollbacks_triggered"][0]["within_slo"] is True

        # Control MUST already be ROLLED_BACK even BEFORE FactQueue is drained!
        canon = await container.graph_service.build_canonical_vulnerability(
            intake.vulnerability.node_id
        )
        assert canon.enforcement_state == EnforcementState.ROLLED_BACK
        assert (await container.fact_queue.depth())["pending"] == 1


async def test_scaled_multi_worker_fenced_lease_failover_roles_and_http_scheduler(
    tmp_path: Path,
) -> None:
    """Simulate 2 competing worker pods sharing one SchedulerLeaseStore: singleton exclusivity,
    crash failover with incremented fence_token, horizontal reconciler scaling, and HTTP/CLI triggers.
    """
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as container:
        runs_by_worker: list[str] = []

        w1 = DistributedWorkerCoordinator(
            lease_store=container.scheduler_lease_store,
            fact_queue=container.fact_queue,
            worker_id="pod-worker-1",
            telemetry=container.telemetry,
        )
        w2 = DistributedWorkerCoordinator(
            lease_store=container.scheduler_lease_store,
            fact_queue=container.fact_queue,
            worker_id="pod-worker-2",
            telemetry=container.telemetry,
        )

        singleton_spec = ScheduledJobSpec(
            job_id="singleton_poller",
            role="pollers",
            interval_seconds=10.0,
            lease_ttl_seconds=30.0,
            singleton=True,
        )
        horiz_spec = ScheduledJobSpec(
            job_id="horizontal_reconciler",
            role="reconciler",
            interval_seconds=1.0,
            singleton=False,
        )

        async def _w1_singleton() -> int:
            runs_by_worker.append("w1")
            return 1

        async def _w2_singleton() -> int:
            runs_by_worker.append("w2")
            return 1

        async def _horiz_noop() -> int:
            return 2

        w1.register_job(singleton_spec, _w1_singleton)
        w2.register_job(singleton_spec, _w2_singleton)
        w1.register_job(horiz_spec, _horiz_noop)
        w2.register_job(horiz_spec, _horiz_noop)

        t0 = datetime(2026, 12, 17, 16, 0, 0, tzinfo=UTC)
        r1 = await w1.run_job_once("singleton_poller", now=t0)
        assert r1.status == "executed"
        assert r1.fence_token == 1

        # Competing pod-worker-2 MUST skip while pod-worker-1 holds active lease
        r2_blocked = await w2.run_job_once("singleton_poller", now=t0 + timedelta(seconds=5))
        assert r2_blocked.status == "skipped_lease_held"
        assert runs_by_worker == ["w1"]

        # Same worker before interval elapses skips as not due
        r1_not_due = await w1.run_job_once("singleton_poller", now=t0 + timedelta(seconds=5))
        assert r1_not_due.status == "skipped_not_due"

        # Simulate pod-worker-1 crash -> after TTL expires, pod-worker-2 takes over with fence_token=2
        r2_failover = await w2.run_job_once("singleton_poller", now=t0 + timedelta(seconds=35))
        assert r2_failover.status == "executed"
        assert r2_failover.fence_token == 2
        assert runs_by_worker == ["w1", "w2"]

        # Horizontal reconciler runs concurrently on BOTH pods
        assert (await w1.run_job_once("horizontal_reconciler", now=t0)).status == "executed"
        assert (await w2.run_job_once("horizontal_reconciler", now=t0)).status == "executed"

        # Error handling inside scheduled job captures error without crashing worker loop
        async def _failing_job() -> int:
            raise RuntimeError("upstream_timeout")

        w1.register_job(
            ScheduledJobSpec(job_id="flaky_job", role="pollers", singleton=True),
            _failing_job,
        )
        err_res = await w1.run_job_once("flaky_job", now=t0, release_on_complete=True)
        assert err_res.status == "error"
        assert "RuntimeError" in (err_res.error or "")

        # HTTP scheduler status & direct Cloud Scheduler job trigger endpoints
        app = create_app(container=container)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            st = await client.get("/scheduler/status")
            assert st.status_code == 200
            assert len(st.json()["jobs"]) >= 3
            assert len(st.json()["active_leases"]) >= 1

            run_resp = await client.post(
                "/scheduler/jobs/outbox_replay/run",
                json={"force": True, "release_on_complete": True},
            )
            assert run_resp.status_code == 200
            assert run_resp.json()["status"] == "executed"

            assert (
                await client.post("/scheduler/jobs/missing_job/run", json={})
            ).status_code == 404


def test_worker_cli_roles_and_worker_id(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify CLI worker accepts --roles and --worker-id cleanly."""
    monkeypatch.setenv("WATTLE_DATA_DIR", str(tmp_path / "cli-worker"))
    assert (
        cli_main(
            [
                "worker",
                "--roles",
                "reconciler,maintenance",
                "--worker-id",
                "cli-pod-1",
                "--interval",
                "0.01",
                "--max-cycles",
                "1",
            ]
        )
        == 0
    )


async def test_di_polling_watcher_wiring_and_openapi_json_parsing(tmp_path: Path) -> None:
    """Verify WattleWardContainer wires K8s + repo pollers via settings and parses openapi.json."""
    from wattle_ward_core.watchers.github_org import normalize_github_org_event

    repo = tmp_path / "orders-svc"
    repo.mkdir()
    (repo / "CODEOWNERS").write_text("* @team-orders\n", encoding="utf-8")
    (repo / "openapi.json").write_text(
        json.dumps({"paths": {"/v1/orders": {"get": {}, "post": {}}}}),
        encoding="utf-8",
    )

    settings = WattleWardSettings(
        data_dir=str(tmp_path / "data"),
        k8s_api_server="https://k8s.example:6443",
        k8s_cluster_name="stg-east",
        k8s_namespaces="orders-stg,orders-prod",
        repo_roots=str(repo),
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        ids = {w.watcher_id for w in container.polling_watchers}
        assert "k8s:stg-east" in ids
        assert "repo_out_of_band" in ids
        repo_w = next(w for w in container.polling_watchers if w.watcher_id == "repo_out_of_band")
        facts = await repo_w.poll()
        assert any(f.subject_node_id == "ep:svc:orders-svc/POST/v1/orders" for f in facts)

    # Exercise remaining GitHub event branches (open PR, closed PR, failed deployment)
    open_facts = normalize_github_org_event(
        event_type="pull_request",
        delivery_id="d-open",
        payload={
            "repository": {"full_name": "acme/orders"},
            "pull_request": {"number": 12, "state": "open", "merged": False, "title": "WIP"},
        },
    )
    assert open_facts[0].payload.model_dump()["status"] == "open"

    closed_facts = normalize_github_org_event(
        event_type="pull_request",
        delivery_id="d-closed",
        payload={
            "repository": {"full_name": "acme/orders"},
            "pull_request": {"number": 13, "state": "closed", "merged": False, "title": "Close"},
        },
    )
    assert closed_facts[0].payload.model_dump()["status"] == "closed"

    failed_dep = normalize_github_org_event(
        event_type="deployment_status",
        delivery_id="d-fail",
        payload={
            "repository": {"full_name": "acme/orders"},
            "deployment": {"id": 1, "environment": "production"},
            "deployment_status": {"state": "failure"},
        },
    )
    assert failed_dep[0].payload.model_dump()["rollout_state"] == "rolled_back"
