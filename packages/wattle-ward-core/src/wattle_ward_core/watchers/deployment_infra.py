"""DeploymentInfraWatcher — syncs Environment, Service, Endpoint, and Deployment topology."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EdgeType,
    ExposureTier,
    MutatorPrincipal,
    RolloutState,
    TrustRing,
)
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.watchers.base import BaseWatcher


class DeploymentInfraWatcher(BaseWatcher):
    """Deterministic watcher synchronizing CI/CD, Kubernetes, and IaC topology changes."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        super().__init__(
            graph_service=graph_service,
            source_name="deployments",
            mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
        )

    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        kind = str(payload.get("kind", "deployment"))

        if kind == "environment":
            node_id = str(payload.get("node_id") or f"env:{payload['name']}")
            env_node = EnvironmentNode(
                node_id=node_id,
                name=str(payload["name"]),
                tier=TrustRing(payload.get("tier", TrustRing.RING_2)),
                exposure_tier=ExposureTier(payload.get("exposure_tier", ExposureTier.INTERNAL_VPC)),
                compliance_domains=list(payload.get("compliance_domains", [])),
                active_status=bool(payload.get("active_status", True)),
                cloud_account_ref=payload.get("cloud_account_ref"),
            )
            saved_env, _ = await self._graph.commit_node(
                env_node, mutator=MutatorPrincipal.INFRA_WATCHER
            )
            return {"status": "processed", "node_id": saved_env.node_id, "kind": "environment"}

        if kind == "service":
            node_id = str(payload.get("node_id") or f"svc:{payload['name']}")
            svc = ServiceNode(
                node_id=node_id,
                name=str(payload["name"]),
                repo_url=str(payload.get("repo_url", "")),
                commit_sha=str(payload.get("commit_sha", "")),
                codeowners=list(payload.get("codeowners", [])),
                git_velocity_owner=payload.get("git_velocity_owner"),
                routing_issue_queue_ref=payload.get("routing_issue_queue_ref"),
                trust_ring=TrustRing(payload.get("trust_ring", TrustRing.RING_2)),
                data_sensitivity=[DataSensitivity(d) for d in payload.get("data_sensitivity", [])],
                deprecated=bool(payload.get("deprecated", False)),
            )
            saved_svc, _ = await self._graph.commit_node(svc, mutator=self._mutator)
            env_id = payload.get("environment_id")
            if env_id and await self._graph.get_node(str(env_id)) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.HOSTS,
                    source_id=str(env_id),
                    target_id=saved_svc.node_id,
                    mutator=MutatorPrincipal.INFRA_WATCHER,
                )
            return {"status": "processed", "node_id": saved_svc.node_id, "kind": "service"}

        if kind == "endpoint":
            service_id = str(payload["service_id"])
            method = str(payload.get("method", "GET")).upper()
            path = str(payload["path"])
            node_id = str(payload.get("node_id") or f"ep:{service_id}/{method}{path}")
            ep = EndpointNode(
                node_id=node_id,
                service_id=service_id,
                method=method,
                path=path,
                protocol=str(payload.get("protocol", "http")),
                ingress=ExposureTier(payload.get("ingress", ExposureTier.INTERNAL_VPC)),
                auth_scheme=str(payload.get("auth_scheme", "unknown")),
                api_version=str(payload.get("api_version", "v1")),
                commit_sha=str(payload.get("commit_sha", "")),
            )
            saved_ep, _ = await self._graph.commit_node(ep, mutator=self._mutator)
            if await self._graph.get_node(service_id) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.EXPOSES,
                    source_id=service_id,
                    target_id=saved_ep.node_id,
                    mutator=self._mutator,
                )
            return {"status": "processed", "node_id": saved_ep.node_id, "kind": "endpoint"}

        # Default: deployment
        service_id = str(payload["service_id"])
        env_id = str(payload["environment_id"])
        node_id = str(payload.get("node_id") or f"dep:{service_id}:{env_id}")
        existing_d = await self._graph.get_node(node_id)
        if isinstance(existing_d, DeploymentNode):
            dep = existing_d.model_copy(
                update={
                    "rollout_state": RolloutState(
                        payload.get("rollout_state", existing_d.rollout_state)
                    ),
                    "image_digest": str(payload.get("image_digest", existing_d.image_digest)),
                    "commit_sha": str(payload.get("commit_sha", existing_d.commit_sha)),
                    "version_tag": str(payload.get("version_tag", existing_d.version_tag)),
                    "replica_count": int(payload.get("replica_count", existing_d.replica_count)),
                    "feature_flags": dict(payload.get("feature_flags", existing_d.feature_flags)),
                }
            )
        else:
            dep = DeploymentNode(
                node_id=node_id,
                service_id=service_id,
                environment_id=env_id,
                rollout_state=RolloutState(payload.get("rollout_state", RolloutState.CANARY)),
                image_digest=str(payload.get("image_digest", "")),
                commit_sha=str(payload.get("commit_sha", "")),
                version_tag=str(payload.get("version_tag", "")),
                replica_count=int(payload.get("replica_count", 1)),
                feature_flags=dict(payload.get("feature_flags", {})),
            )
        saved_dep, _ = await self._graph.commit_node(dep, mutator=self._mutator)
        if await self._graph.get_node(env_id) is not None:
            await self._graph.commit_edge(
                edge_type=EdgeType.HOSTS,
                source_id=env_id,
                target_id=saved_dep.node_id,
                mutator=MutatorPrincipal.INFRA_WATCHER,
            )
        for ep_id in payload.get("endpoint_ids", []):
            if await self._graph.get_node(str(ep_id)) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.DEPLOYS,
                    source_id=saved_dep.node_id,
                    target_id=str(ep_id),
                    mutator=self._mutator,
                )
        for pr_id in payload.get("bundled_pr_ids", []):
            if await self._graph.get_node(str(pr_id)) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.BUNDLES,
                    source_id=saved_dep.node_id,
                    target_id=str(pr_id),
                    mutator=self._mutator,
                )
        return {"status": "processed", "node_id": saved_dep.node_id, "kind": "deployment"}
