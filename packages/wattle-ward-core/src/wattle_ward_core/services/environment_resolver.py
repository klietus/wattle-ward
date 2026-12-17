"""EnvironmentTargetResolver — deterministic multi-application staging target resolution over the Symbolic Graph."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.enums import EdgeType, EnvironmentKind, NodeType
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.services.graph_service import SymbolicGraphService

_ENV_KIND_PREFERENCE: dict[EnvironmentKind, int] = {
    EnvironmentKind.STAGING: 0,
    EnvironmentKind.PR_PREVIEW: 1,
    EnvironmentKind.QA: 2,
    EnvironmentKind.DEV: 3,
    EnvironmentKind.CANARY: 4,
    EnvironmentKind.PRODUCTION: 99,
}


class ResolvedTargetEnvironment(BaseModel):
    """Deterministically selected non-production EnvironmentNode for Stage 1/2 reproduction."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    environment_id: str
    application_id: str | None = None
    environment_kind: EnvironmentKind
    target_ref: str
    base_url: str | None = None
    egress_allowlist: list[str] = Field(default_factory=list)
    auth_profile_ref: str | None = None
    regression_health_path: str | None = None
    resolution_source: str


def _is_eligible_repro_env(env: EnvironmentNode) -> bool:
    return (
        env.active_status
        and env.repro_target_eligible
        and env.environment_kind != EnvironmentKind.PRODUCTION
    )


def _to_resolved(
    env: EnvironmentNode,
    *,
    service_id: str,
    application_id: str | None,
    resolution_source: str,
) -> ResolvedTargetEnvironment:
    target_ref = (
        f"target:{env.base_url.strip()}"
        if env.base_url and env.base_url.strip()
        else f"snap:{service_id or env.application_id or 'app'}:{env.node_id}"
    )
    return ResolvedTargetEnvironment(
        environment_id=env.node_id,
        application_id=application_id or env.application_id,
        environment_kind=env.environment_kind,
        target_ref=target_ref,
        base_url=env.base_url,
        egress_allowlist=list(env.egress_allowlist),
        auth_profile_ref=env.auth_profile_ref,
        regression_health_path=env.regression_health_path,
        resolution_source=resolution_source,
    )


class EnvironmentTargetResolver:
    """Resolves the exact per-application staging EnvironmentNode from the Symbolic Graph.

    Guarantees:
    - Each enterprise ApplicationNode can own its own dev/qa/staging/pr_preview/prod environments.
    - Production EnvironmentNodes are NEVER returned and explicitly rejected if targeted directly.
    - Selection order is strictly deterministic: `default_staging_env_id` -> `STAGING` -> `PR_PREVIEW` -> `QA` -> `DEV` -> `CANARY`.
    """

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        self._graph = graph_service

    async def list_application_environments(self, application_id: str) -> list[EnvironmentNode]:
        """Return all EnvironmentNodes belonging to `application_id`."""
        found: dict[str, EnvironmentNode] = {}
        edges = await self._graph.graph.get_edges(
            source_id=application_id, edge_type=EdgeType.HAS_ENVIRONMENT
        )
        for edge in edges:
            node = await self._graph.get_node(edge.target_id)
            if isinstance(node, EnvironmentNode):
                found[node.node_id] = node

        for node in await self._graph.list_nodes(NodeType.ENVIRONMENT):
            if isinstance(node, EnvironmentNode) and node.application_id == application_id:
                found[node.node_id] = node

        return sorted(
            found.values(),
            key=lambda e: (_ENV_KIND_PREFERENCE[e.environment_kind], e.node_id),
        )

    async def resolve_application_for_service(self, service_id: str) -> ApplicationNode | None:
        """Resolve the parent ApplicationNode containing `service_id` (or `service_id` itself if an ApplicationNode)."""
        if not service_id:
            return None
        direct = await self._graph.get_node(service_id)
        if isinstance(direct, ApplicationNode):
            return direct
        contains_edges = await self._graph.graph.get_edges(
            target_id=service_id, edge_type=EdgeType.CONTAINS
        )
        for edge in contains_edges:
            parent = await self._graph.get_node(edge.source_id)
            if isinstance(parent, ApplicationNode):
                return parent
        return None

    async def resolve_for_service(
        self,
        *,
        service_id: str = "",
        application_id: str | None = None,
    ) -> ResolvedTargetEnvironment | None:
        """Resolve the preferred eligible non-production staging environment for a service or application."""
        app: ApplicationNode | None = None
        if application_id:
            raw_app = await self._graph.get_node(application_id)
            if isinstance(raw_app, ApplicationNode):
                app = raw_app
        if app is None and service_id:
            app = await self.resolve_application_for_service(service_id)

        # 1. Application explicit default_staging_env_id takes top priority
        if app is not None and app.default_staging_env_id:
            raw_default = await self._graph.get_node(app.default_staging_env_id)
            if isinstance(raw_default, EnvironmentNode) and _is_eligible_repro_env(raw_default):
                return _to_resolved(
                    raw_default,
                    service_id=service_id,
                    application_id=app.node_id,
                    resolution_source="application_default_staging",
                )

        # 2. Application's linked environments ranked by EnvironmentKind preference
        candidates: list[tuple[EnvironmentNode, str]] = []
        seen_ids: set[str] = set()
        if app is not None:
            for env in await self.list_application_environments(app.node_id):
                if _is_eligible_repro_env(env) and env.node_id not in seen_ids:
                    candidates.append((env, "application_environment"))
                    seen_ids.add(env.node_id)

        # 3. Direct Environment --hosts--> Service or Deployment environments
        if service_id:
            host_edges = await self._graph.graph.get_edges(
                target_id=service_id, edge_type=EdgeType.HOSTS
            )
            for edge in host_edges:
                env_node = await self._graph.get_node(edge.source_id)
                if (
                    isinstance(env_node, EnvironmentNode)
                    and _is_eligible_repro_env(env_node)
                    and env_node.node_id not in seen_ids
                ):
                    candidates.append((env_node, "service_environment"))
                    seen_ids.add(env_node.node_id)

            for node in await self._graph.list_nodes(NodeType.DEPLOYMENT):
                if isinstance(node, DeploymentNode) and node.service_id == service_id:
                    env_node = await self._graph.get_node(node.environment_id)
                    if (
                        isinstance(env_node, EnvironmentNode)
                        and _is_eligible_repro_env(env_node)
                        and env_node.node_id not in seen_ids
                    ):
                        candidates.append((env_node, "deployment_environment"))
                        seen_ids.add(env_node.node_id)

        if not candidates:
            return None

        candidates.sort(
            key=lambda pair: (_ENV_KIND_PREFERENCE[pair[0].environment_kind], pair[0].node_id)
        )
        chosen, source = candidates[0]
        return _to_resolved(
            chosen,
            service_id=service_id,
            application_id=app.node_id if app is not None else chosen.application_id,
            resolution_source=source,
        )

    async def resolve_snapshot_or_target(
        self, vuln: VulnerabilityNode
    ) -> tuple[str, ResolvedTargetEnvironment | None]:
        """Resolve the sandbox target for `vuln`, rejecting any direct production EnvironmentNode."""
        explicit = (vuln.target_snapshot_id or "").strip()
        if explicit:
            maybe_env = await self._graph.get_node(explicit)
            if isinstance(maybe_env, EnvironmentNode):
                if not _is_eligible_repro_env(maybe_env):
                    raise WattleWardError(
                        f"Refusing to run reproduction against EnvironmentNode '{maybe_env.node_id}' "
                        f"(kind={maybe_env.environment_kind.value}, repro_target_eligible={maybe_env.repro_target_eligible})"
                    )
                resolved = _to_resolved(
                    maybe_env,
                    service_id=vuln.affected_service,
                    application_id=maybe_env.application_id,
                    resolution_source="explicit_environment_node",
                )
                return resolved.target_ref, resolved
            return explicit, None

        # Check Vulnerability --affects--> Application/Service edges if affected_service is absent
        service_id = vuln.affected_service
        app_id: str | None = None
        affect_edges = await self._graph.graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.AFFECTS
        )
        for edge in affect_edges:
            target = await self._graph.get_node(edge.target_id)
            if isinstance(target, ApplicationNode) and app_id is None:
                app_id = target.node_id
            elif target is not None and target.node_type == NodeType.SERVICE and not service_id:
                service_id = target.node_id

        resolved_graph = await self.resolve_for_service(
            service_id=service_id, application_id=app_id
        )
        if resolved_graph is not None:
            return resolved_graph.target_ref, resolved_graph

        return f"snap:{vuln.affected_service}:latest", None
