"""Wattle Ward single-image multi-entrypoint CLI (`wattle-ward`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import urllib.parse
import urllib.request
from typing import Any

import uvicorn
from wattle_ward_core.domain.enums import (
    DataSensitivity,
    ExposureTier,
    PRStatus,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.ingestion import FeedEventEnvelope
from wattle_ward_core.domain.verification import ShadowTelemetryDigest

from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer
from wattle_ward_runtime.mcp.server import build_mcp_server


async def run_demo(settings: WattleWardSettings | None = None) -> dict[str, Any]:
    """Run an end-to-end local scenario walkthrough across the full Wattle Ward lifecycle."""
    demo_settings = settings or WattleWardSettings(
        data_dir=":memory:",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(demo_settings) as container:
        # 1. Seed topology via DeploymentInfraWatcher
        await container.deployment_watcher.handle(
            {
                "kind": "environment",
                "node_id": "env:prod-us-west",
                "name": "prod-us-west",
                "tier": TrustRing.RING_0.value,
                "exposure_tier": ExposureTier.INTERNET_FACING.value,
                "compliance_domains": ["PCI-DSS"],
            }
        )
        await container.deployment_watcher.handle(
            {
                "kind": "service",
                "node_id": "svc:payments-ingress",
                "name": "payments-ingress",
                "environment_id": "env:prod-us-west",
                "codeowners": ["@team-core-checkout"],
                "trust_ring": TrustRing.RING_0.value,
                "data_sensitivity": [DataSensitivity.PCI.value],
            }
        )
        await container.deployment_watcher.handle(
            {
                "kind": "endpoint",
                "node_id": "ep:payments-ingress/POST/v2/webhooks",
                "service_id": "svc:payments-ingress",
                "method": "POST",
                "path": "/v2/webhooks",
                "ingress": ExposureTier.INTERNET_FACING.value,
            }
        )

        # 2. Ingest CVE finding through Calibrated Feed Decision Gate
        gate_res = await container.ingest_feed_event(
            FeedEventEnvelope(
                feed_id="cve_findings",
                external_delivery_id="demo-cve-001",
                entity_key="CVE-2026-0812",
                payload={
                    "external_id": "VULN-2026-0812",
                    "source_type": VulnerabilitySourceType.CVE.value,
                    "cve_id": "CVE-2026-0812",
                    "affected_service": "svc:payments-ingress",
                    "endpoint_id": "ep:payments-ingress/POST/v2/webhooks",
                    "commit_sha": "9f83ab28e469273c",
                    "affected_version": "1.2.0",
                    "trust_ring": TrustRing.RING_0.value,
                },
            )
        )
        vuln_id = gate_res["dispatched"][0]["vulnerability_id"]

        # 3. Run Enrichment Workflow (CVE research + graph cross-check + ReasoningTrace)
        enrich_out = await container.enrichment_workflow.enrich_vulnerability(vuln_id)

        # 4. Run Stage 1 Synthesis + Stage 2 Virgin Cold-Boot Validation
        verify_out = await container.verification_workflow.execute(vuln_id)

        # 5. Synthesize WAF mitigation + lower-env check + historical replay + shadow + EvidenceBundle
        shadow_telemetry = ShadowTelemetryDigest(
            observation_window_hours=24,
            evaluated_requests=14_205_500,
            simulated_drops=0,
            false_positive_probability=0.0,
            p99_latency_delta_ms=0.08,
        )
        mit_out = await container.mitigation_workflow.synthesize_and_shadow(
            vuln_id, shadow_telemetry=shadow_telemetry
        )
        assert mit_out.evidence_bundle is not None

        # 6. Hardware-key Ed25519 HITL Attestation Gate -> ENFORCED
        provider = container.registry.get_adapter_provider(container.settings.key_verifier_backend)
        signer = provider.create_demo_signer("sec-eng-04@infra.internal")
        container.key_verifier.register_key(signer.authorized_key)
        challenge = await container.attestation_gate.request_enforcement_token(
            mit_out.evidence_bundle.bundle_id
        )
        signed_token = signer.sign_challenge(challenge)
        enforced_ctrl, _ = await container.attestation_gate.submit_attestation(signed_token)

        # 7. Code Remediation Workflow (Correlate -> Fix -> Test)
        remediation_res = await container.remediation_workflow.generate_and_verify_patch(vuln_id)

        # 8. Merge remediating PR -> Naked Repro Gate retires stopgap cleanly
        await container.github_watcher.handle(
            {
                "repo": "org/payments-ingress",
                "pr_number": 412,
                "title": "Fix CVE-2026-0812 webhook parser",
                "status": PRStatus.MERGED.value,
                "commit_sha": "abc123patched",
                "candidate_image_digest": "img:payments-ingress:patched-v1.2.1",
                "remediates_vuln_ids": [vuln_id],
            }
        )
        naked_outcomes = await container.naked_repro_workflow.evaluate_merged_pr(
            "pr:org/payments-ingress#412"
        )

        # 9. CI/CD Canonical Security Corpus Regression Gate
        reg_report = await container.regression_gate_workflow.evaluate_release_candidate(
            service_id="svc:payments-ingress",
            candidate_image_digest="img:payments-ingress:patched-v1.2.1",
        )

        return {
            "status": "ok",
            "vulnerability_id": vuln_id,
            "gate_action": gate_res["decision"]["action"],
            "enrichment_status": enrich_out.final_status.value,
            "repro_status_confirmed": verify_out.vulnerability.repro_status.value,
            "evidence_bundle_id": mit_out.evidence_bundle.bundle_id,
            "enforced_control_id": enforced_ctrl.node_id,
            "remediation_ready": remediation_res.ready_for_appsec_pr,
            "naked_repro_retired_controls": naked_outcomes[0].retired_control_ids
            if naked_outcomes
            else [],
            "regression_gate_passed": reg_report.passed,
        }


async def run_regression_gate_cli(
    service_id: str,
    image_digest: str,
    retire: bool,
) -> dict[str, Any]:
    async with WattleWardContainer() as container:
        report = await container.regression_gate_workflow.evaluate_release_candidate(
            service_id=service_id,
            candidate_image_digest=image_digest,
            retire_stopgaps_on_pass=retire,
        )
        return report.model_dump(mode="json")


async def run_worker_loop(
    interval_s: float = 5.0,
    max_cycles: int | None = None,
    *,
    roles: set[str] | None = None,
    worker_id: str | None = None,
) -> int:
    """Scaled-out worker loop executing role-scoped reconciler, poller & maintenance jobs."""
    cycles = 0
    settings = WattleWardSettings(worker_id=worker_id) if worker_id else WattleWardSettings()
    active_roles = roles or settings.worker_role_set()
    async with WattleWardContainer(settings) as container:
        while max_cycles is None or cycles < max_cycles:
            await container.worker_coordinator.tick(roles=active_roles)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            await asyncio.sleep(interval_s)
    return cycles


def run_healthcheck(url: str) -> int:
    """Zero-dependency HTTP probe for Docker HEALTHCHECK."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return 1
    try:
        with urllib.request.urlopen(url, timeout=3.0) as resp:  # nosec B310
            return 0 if resp.status == 200 else 1
    except Exception:
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wattle-ward",
        description="Wattle Ward — Agentic Vulnerability Triage & Deterministic Mitigation CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Run FastAPI webhooks, rollback API & reactive bus")
    serve_p.add_argument("--host", default=None)
    serve_p.add_argument("--port", type=int, default=None)

    mcp_p = sub.add_parser("mcp", help="Run official MCP server (readonly or full mode)")
    mcp_p.add_argument("--mode", choices=["readonly", "full"], default=None)
    mcp_p.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")

    worker_p = sub.add_parser(
        "worker", help="Run scaled-out reconciler, zero-touch poller & maintenance worker"
    )
    worker_p.add_argument("--interval", type=float, default=5.0)
    worker_p.add_argument("--max-cycles", type=int, default=None)
    worker_p.add_argument(
        "--roles",
        default=None,
        help="Comma-separated worker roles: all | reconciler,pollers,maintenance",
    )
    worker_p.add_argument("--worker-id", default=None, help="Stable worker identity for leases")

    reg_p = sub.add_parser("regression-gate", help="Run CI/CD Canonical Security Corpus gate")
    reg_p.add_argument("--service", required=True)
    reg_p.add_argument("--image", required=True)
    reg_p.add_argument("--retire-stopgaps", action="store_true")

    sub.add_parser("demo", help="Run local end-to-end lifecycle demonstration")

    hc_p = sub.add_parser("healthcheck", help="Container HEALTHCHECK probe against /healthz")
    hc_p.add_argument("--url", default="http://127.0.0.1:8000/healthz")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = WattleWardSettings()

    if args.command == "serve":
        app = create_app(settings=settings)
        uvicorn.run(
            app,
            host=args.host or settings.host,
            port=args.port or settings.port,
        )
        return 0

    if args.command == "mcp":
        mode = args.mode or settings.mcp_mode

        async def _boot_and_run() -> None:
            async with WattleWardContainer(settings) as container:
                server = build_mcp_server(container, mode=mode)
                if args.transport == "stdio":
                    await server.run_stdio_async()
                else:
                    await server.run_streamable_http_async()

        asyncio.run(_boot_and_run())
        return 0

    if args.command == "worker":
        parsed_roles = (
            {r.strip().lower() for r in str(args.roles).split(",") if r.strip()}
            if args.roles
            else None
        )
        asyncio.run(
            run_worker_loop(
                interval_s=args.interval,
                max_cycles=args.max_cycles,
                roles=parsed_roles,
                worker_id=args.worker_id,
            )
        )
        return 0

    if args.command == "regression-gate":
        report = asyncio.run(
            run_regression_gate_cli(args.service, args.image, bool(args.retire_stopgaps))
        )
        print(json.dumps(report, indent=2))
        return 0 if report.get("passed") else 1

    if args.command == "demo":
        summary = asyncio.run(run_demo())
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "healthcheck":
        return run_healthcheck(args.url)

    return 1


if __name__ == "__main__":
    sys.exit(main())
