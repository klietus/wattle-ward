"""DeploymentInfraWatcher — emits Environment, Application, Service, Endpoint, and Deployment facts."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EnvironmentKind,
    ExposureTier,
    FactType,
    MutatorPrincipal,
    NodeType,
    RolloutState,
    TrustRing,
)
from wattle_ward_core.domain.facts import (
    ApplicationFactPayload,
    DeploymentFactPayload,
    EndpointFactPayload,
    EnvironmentFactPayload,
    FactEnvelope,
    ServiceFactPayload,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import TelemetryProvider
from wattle_ward_core.watchers.base import BaseWatcher

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class DeploymentInfraWatcher(BaseWatcher):
    """Deterministic watcher emitting CI/CD, Kubernetes, and IaC topology changes to FactQueue."""

    def __init__(
        self,
        fact_queue: FactQueue,
        *,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        super().__init__(
            fact_queue=fact_queue,
            source_name="deployments",
            mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
            reconciler=reconciler,
            telemetry=telemetry,
        )

    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]:
        kind = str(payload.get("kind", "deployment"))

        if kind == "environment":
            name = str(payload["name"])
            node_id = str(payload.get("node_id") or f"env:{name}")
            app_id = str(payload["application_id"]) if payload.get("application_id") else None
            env_kind = EnvironmentKind(payload.get("environment_kind", EnvironmentKind.PRODUCTION))
            fact = FactEnvelope(
                fact_type=FactType.ENVIRONMENT_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=app_id or node_id,
                subject_node_id=node_id,
                subject_node_type=NodeType.ENVIRONMENT,
                payload=EnvironmentFactPayload(
                    name=name,
                    environment_kind=env_kind,
                    application_id=app_id,
                    tier=TrustRing(payload.get("tier", TrustRing.RING_2)),
                    exposure_tier=ExposureTier(
                        payload.get("exposure_tier", ExposureTier.INTERNAL_VPC)
                    ),
                    compliance_domains=list(payload.get("compliance_domains", [])),
                    active_status=bool(payload.get("active_status", True)),
                    cloud_account_ref=payload.get("cloud_account_ref"),
                    base_url=payload.get("base_url"),
                    egress_allowlist=list(payload.get("egress_allowlist", [])),
                    auth_profile_ref=payload.get("auth_profile_ref"),
                    regression_health_path=payload.get("regression_health_path"),
                    repro_target_eligible=bool(payload.get("repro_target_eligible", False)),
                ),
            ).with_computed_hash()
            return [fact], {"kind": "environment"}

        if kind == "application":
            name = str(payload["name"])
            node_id = str(payload.get("node_id") or f"app:{name}")
            fact = FactEnvelope(
                fact_type=FactType.APPLICATION_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=node_id,
                subject_node_id=node_id,
                subject_node_type=NodeType.APPLICATION,
                payload=ApplicationFactPayload(
                    name=name,
                    project_id=payload.get("project_id"),
                    owner_team=str(payload.get("owner_team", "")),
                    tier=TrustRing(payload.get("tier", TrustRing.RING_2)),
                    compliance_scope=list(payload.get("compliance_scope", [])),
                    data_sensitivity=[
                        DataSensitivity(d) for d in payload.get("data_sensitivity", [])
                    ],
                    default_staging_env_id=payload.get("default_staging_env_id"),
                    service_ids=[str(s) for s in payload.get("service_ids", [])],
                    active_status=bool(payload.get("active_status", True)),
                ),
            ).with_computed_hash()
            return [fact], {"kind": "application"}

        if kind == "service":
            name = str(payload["name"])
            node_id = str(payload.get("node_id") or f"svc:{name}")
            app_id = str(payload["application_id"]) if payload.get("application_id") else None
            env_id = str(payload["environment_id"]) if payload.get("environment_id") else None
            fact = FactEnvelope(
                fact_type=FactType.SERVICE_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=app_id or node_id,
                subject_node_id=node_id,
                subject_node_type=NodeType.SERVICE,
                payload=ServiceFactPayload(
                    name=name,
                    repo_url=str(payload.get("repo_url", "")),
                    commit_sha=str(payload.get("commit_sha", "")),
                    codeowners=list(payload.get("codeowners", [])),
                    git_velocity_owner=payload.get("git_velocity_owner"),
                    routing_issue_queue_ref=payload.get("routing_issue_queue_ref"),
                    trust_ring=TrustRing(payload.get("trust_ring", TrustRing.RING_2)),
                    data_sensitivity=[
                        DataSensitivity(d) for d in payload.get("data_sensitivity", [])
                    ],
                    deprecated=bool(payload.get("deprecated", False)),
                    application_id=app_id,
                    environment_id=env_id,
                ),
            ).with_computed_hash()
            return [fact], {"kind": "service"}

        if kind == "endpoint":
            service_id = str(payload["service_id"])
            method = str(payload.get("method", "GET")).upper()
            path = str(payload["path"])
            node_id = str(payload.get("node_id") or f"ep:{service_id}/{method}{path}")
            fact = FactEnvelope(
                fact_type=FactType.ENDPOINT_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=str(payload.get("application_id") or service_id),
                subject_node_id=node_id,
                subject_node_type=NodeType.ENDPOINT,
                payload=EndpointFactPayload(
                    service_id=service_id,
                    method=method,
                    path=path,
                    protocol=str(payload.get("protocol", "http")),
                    ingress=ExposureTier(payload.get("ingress", ExposureTier.INTERNAL_VPC)),
                    auth_scheme=str(payload.get("auth_scheme", "unknown")),
                    api_version=str(payload.get("api_version", "v1")),
                    commit_sha=str(payload.get("commit_sha", "")),
                ),
            ).with_computed_hash()
            return [fact], {"kind": "endpoint"}

        # Default: deployment
        service_id = str(payload["service_id"])
        env_id = str(payload["environment_id"])
        node_id = str(payload.get("node_id") or f"dep:{service_id}:{env_id}")
        fact = FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher=self._source_name,
            external_delivery_id=external_delivery_id,
            ordering_key=str(payload.get("application_id") or service_id),
            subject_node_id=node_id,
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id=service_id,
                environment_id=env_id,
                rollout_state=RolloutState(payload.get("rollout_state", RolloutState.CANARY)),
                image_digest=str(payload.get("image_digest", "")),
                commit_sha=str(payload.get("commit_sha", "")),
                version_tag=str(payload.get("version_tag", "")),
                replica_count=int(payload.get("replica_count", 1)),
                feature_flags=dict(payload.get("feature_flags", {})),
                endpoint_ids=[str(e) for e in payload.get("endpoint_ids", [])],
                bundled_pr_ids=[str(p) for p in payload.get("bundled_pr_ids", [])],
            ),
        ).with_computed_hash()
        return [fact], {"kind": "deployment"}
