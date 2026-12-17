"""Tests for multi-application, multi-environment enterprise topology and graph-driven staging resolution."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnvironmentKind,
    MutatorPrincipal,
    ReproStatus,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.ports.execution import SandboxExecutionResult, SandboxHandle
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def test_production_environment_cannot_be_marked_repro_target_eligible() -> None:
    with pytest.raises(ValidationError, match="Production EnvironmentNode"):
        EnvironmentNode(
            node_id="env:checkout-prod",
            name="checkout-prod",
            environment_kind=EnvironmentKind.PRODUCTION,
            repro_target_eligible=True,
        )

    # Non-production staging environment IS eligible
    stg = EnvironmentNode(
        node_id="env:checkout-staging",
        name="checkout-staging",
        environment_kind=EnvironmentKind.STAGING,
        application_id="app:checkout",
        base_url="https://checkout.staging.acme.example",
        egress_allowlist=["checkout.staging.acme.example"],
        repro_target_eligible=True,
    )
    assert stg.repro_target_eligible is True
    assert stg.environment_kind == EnvironmentKind.STAGING


async def test_multi_app_staging_environment_resolution_and_prod_guard(tmp_path: Path) -> None:
    settings = WattleWardSettings(
        data_dir=str(tmp_path),
        sandbox_mode="saas_staging",
        staging_allowed_hosts="*.staging.acme.example",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings) as container:
        gs = container.graph_service

        # Build two distinct enterprise applications, each with its own staging & prod environments
        await gs.commit_node(
            ProjectNode(node_id="proj:commerce", name="Commerce", owner_team="commerce-eng"),
            mutator=MutatorPrincipal.JIRA_WATCHER,
        )

        # App 1: Checkout (has staging + pr_preview + prod)
        await gs.commit_node(
            ApplicationNode(
                node_id="app:checkout",
                name="Checkout App",
                project_id="proj:commerce",
                owner_team="checkout-team",
                tier=TrustRing.RING_0,
                default_staging_env_id="env:checkout-staging",
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            ServiceNode(node_id="svc:checkout-api", name="checkout-api"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            EnvironmentNode(
                node_id="env:checkout-prod",
                name="checkout-prod",
                environment_kind=EnvironmentKind.PRODUCTION,
                application_id="app:checkout",
                tier=TrustRing.RING_0,
                base_url="https://checkout.prod.acme.example",
                repro_target_eligible=False,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            EnvironmentNode(
                node_id="env:checkout-staging",
                name="checkout-staging",
                environment_kind=EnvironmentKind.STAGING,
                application_id="app:checkout",
                base_url="https://checkout.staging.acme.example",
                egress_allowlist=["checkout.staging.acme.example"],
                regression_health_path="/healthz",
                repro_target_eligible=True,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            EnvironmentNode(
                node_id="env:checkout-preview-412",
                name="checkout-pr-412",
                environment_kind=EnvironmentKind.PR_PREVIEW,
                application_id="app:checkout",
                base_url="https://pr-412.staging.acme.example",
                repro_target_eligible=True,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.OWNS,
            source_id="proj:commerce",
            target_id="app:checkout",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.CONTAINS,
            source_id="app:checkout",
            target_id="svc:checkout-api",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.HAS_ENVIRONMENT,
            source_id="app:checkout",
            target_id="env:checkout-prod",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.HAS_ENVIRONMENT,
            source_id="app:checkout",
            target_id="env:checkout-staging",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.HAS_ENVIRONMENT,
            source_id="app:checkout",
            target_id="env:checkout-preview-412",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )

        # App 2: Billing (no default_staging_env_id; resolves via HAS_ENVIRONMENT ranking: STAGING > QA)
        await gs.commit_node(
            ApplicationNode(
                node_id="app:billing",
                name="Billing Portal",
                project_id="proj:commerce",
                owner_team="billing-team",
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            ServiceNode(node_id="svc:billing-worker", name="billing-worker"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            EnvironmentNode(
                node_id="env:billing-qa",
                name="billing-qa",
                environment_kind=EnvironmentKind.QA,
                application_id="app:billing",
                base_url="https://billing-qa.staging.acme.example",
                repro_target_eligible=True,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            EnvironmentNode(
                node_id="env:billing-staging",
                name="billing-staging",
                environment_kind=EnvironmentKind.STAGING,
                application_id="app:billing",
                base_url="https://billing.staging.acme.example",
                repro_target_eligible=True,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.CONTAINS,
            source_id="app:billing",
            target_id="svc:billing-worker",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.HAS_ENVIRONMENT,
            source_id="app:billing",
            target_id="env:billing-qa",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_edge(
            edge_type=EdgeType.HAS_ENVIRONMENT,
            source_id="app:billing",
            target_id="env:billing-staging",
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )

        # Verify each application lists all its environments and picks its own staging target
        checkout_info = await container.list_application_environments("app:checkout")
        assert len(checkout_info["environments"]) == 3
        assert checkout_info["active_repro_target"]["environment_id"] == "env:checkout-staging"
        assert (
            checkout_info["active_repro_target"]["target_ref"]
            == "target:https://checkout.staging.acme.example"
        )

        billing_info = await container.list_application_environments("app:billing")
        assert len(billing_info["environments"]) == 2
        assert billing_info["active_repro_target"]["environment_id"] == "env:billing-staging"
        assert (
            billing_info["active_repro_target"]["target_ref"]
            == "target:https://billing.staging.acme.example"
        )

        # Spy on provisioned target URLs during Stage 1 + Stage 2 verification for BOTH apps!
        provisioned_targets: list[str] = []
        orig_provision = container.sandbox_runner.provision

        async def _spy_provision(
            snapshot_id: str,
            *,
            controls: list[str] | None = None,
            network_isolated: bool = True,
            patch_diff: str | None = None,
        ) -> SandboxHandle:
            provisioned_targets.append(snapshot_id)
            return await orig_provision(
                snapshot_id,
                controls=controls,
                network_isolated=network_isolated,
                patch_diff=patch_diff,
            )

        container.sandbox_runner.provision = _spy_provision  # type: ignore[method-assign]

        # Vulnerability on Checkout service -> auto-routed to checkout.staging.acme.example
        await gs.commit_node(
            VulnerabilityNode(
                node_id="vuln:checkout-1",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-1001",
                affected_service="svc:checkout-api",
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )
        v1 = await container.verification_workflow.execute("vuln:checkout-1")
        assert v1.vulnerability.repro_status == ReproStatus.CONFIRMED

        # Vulnerability on Billing service -> auto-routed to billing.staging.acme.example
        await gs.commit_node(
            VulnerabilityNode(
                node_id="vuln:billing-1",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-1002",
                affected_service="svc:billing-worker",
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )
        v2 = await container.verification_workflow.execute("vuln:billing-1")
        assert v2.vulnerability.repro_status == ReproStatus.CONFIRMED

        assert provisioned_targets == [
            "target:https://checkout.staging.acme.example",
            "target:https://checkout.staging.acme.example",
            "target:https://billing.staging.acme.example",
            "target:https://billing.staging.acme.example",
        ]

        # Attempting to explicitly target a PRODUCTION EnvironmentNode is deterministically refused!
        await gs.commit_node(
            VulnerabilityNode(
                node_id="vuln:prod-attempt",
                source_type=VulnerabilitySourceType.CVE,
                cve_id="CVE-2026-9998",
                affected_service="svc:checkout-api",
                target_snapshot_id="env:checkout-prod",
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )
        with pytest.raises(WattleWardError, match="Refusing to run reproduction"):
            await container.verification_workflow.execute("vuln:prod-attempt")

        # Explicit eligible PR-preview EnvironmentNode ID resolves cleanly!
        await gs.commit_node(
            VulnerabilityNode(
                node_id="vuln:preview-1",
                source_type=VulnerabilitySourceType.CVE,
                affected_service="svc:checkout-api",
                target_snapshot_id="env:checkout-preview-412",
            ),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )
        target_ref, resolved = await container.environment_resolver.resolve_snapshot_or_target(
            await gs.require_node("vuln:preview-1")  # type: ignore[arg-type]
        )
        assert target_ref == "target:https://pr-412.staging.acme.example"
        assert resolved is not None and resolved.resolution_source == "explicit_environment_node"

        # Standalone service without ApplicationNode still resolves via Deployment -> Environment
        await gs.commit_node(
            ServiceNode(node_id="svc:legacy", name="legacy-svc"),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            EnvironmentNode(
                node_id="env:legacy-staging",
                name="legacy-staging",
                environment_kind=EnvironmentKind.STAGING,
                base_url="https://legacy.staging.acme.example",
                repro_target_eligible=True,
            ),
            mutator=MutatorPrincipal.INFRA_WATCHER,
        )
        await gs.commit_node(
            DeploymentNode(
                node_id="dep:legacy-stg",
                service_id="svc:legacy",
                environment_id="env:legacy-staging",
            ),
            mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
        )
        legacy_res = await container.environment_resolver.resolve_for_service(
            service_id="svc:legacy"
        )
        assert legacy_res is not None
        assert legacy_res.environment_id == "env:legacy-staging"
        assert legacy_res.resolution_source == "deployment_environment"
        # Reference SandboxExecutionResult cleanly for type completeness
        assert SandboxExecutionResult(exit_code=0, stdout="", stderr="").exit_code == 0
