"""JiraProjectWatcher — syncs ProjectNode & TicketNode lifecycle, deprecations, and feature flags."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EdgeType,
    MutatorPrincipal,
    ProjectState,
    TicketState,
    TrustRing,
)
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.watchers.base import BaseWatcher


class JiraProjectWatcher(BaseWatcher):
    """Deterministic watcher synchronizing issue tracker & feature-flag state into the graph."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        super().__init__(
            graph_service=graph_service,
            source_name="jira_project",
            mutator=MutatorPrincipal.JIRA_WATCHER,
        )

    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        entity_kind = str(payload.get("entity_kind", "ticket"))

        if entity_kind == "project":
            node_id = str(payload.get("node_id") or f"proj:{payload['name']}")
            existing_p = await self._graph.get_node(node_id)
            if isinstance(existing_p, ProjectNode):
                proj = existing_p.model_copy(
                    update={
                        "state": ProjectState(payload.get("state", existing_p.state)),
                        "owner_team": str(payload.get("owner_team", existing_p.owner_team)),
                        "compliance_scope": list(
                            payload.get("compliance_scope", existing_p.compliance_scope)
                        ),
                        "invariants": list(payload.get("invariants", existing_p.invariants)),
                    }
                )
            else:
                proj = ProjectNode(
                    node_id=node_id,
                    name=str(payload["name"]),
                    state=ProjectState(payload.get("state", ProjectState.ACTIVE)),
                    owner_team=str(payload.get("owner_team", "unassigned")),
                    repo_urls=list(payload.get("repo_urls", [])),
                    compliance_scope=list(payload.get("compliance_scope", [])),
                    trust_ring=TrustRing(payload.get("trust_ring", TrustRing.RING_2)),
                    data_sensitivity=[
                        DataSensitivity(d) for d in payload.get("data_sensitivity", [])
                    ],
                    invariants=list(payload.get("invariants", [])),
                )
            saved_p, _ = await self._graph.commit_node(proj, mutator=self._mutator)
            for svc_id in payload.get("owns_service_ids", []):
                if await self._graph.get_node(str(svc_id)) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.OWNS,
                        source_id=saved_p.node_id,
                        target_id=str(svc_id),
                        mutator=self._mutator,
                    )
            return {"status": "processed", "node_id": saved_p.node_id, "entity_kind": "project"}

        external_key = str(payload["external_key"])
        node_id = str(payload.get("node_id") or f"ticket:{external_key}")
        dep_target_raw = payload.get("deprecation_target")
        dep_target = (
            datetime.fromisoformat(str(dep_target_raw).replace("Z", "+00:00"))
            if dep_target_raw
            else None
        )
        existing_t = await self._graph.get_node(node_id)
        if isinstance(existing_t, TicketNode):
            ticket = existing_t.model_copy(
                update={
                    "state": TicketState(payload.get("state", existing_t.state)),
                    "owner_team": str(payload.get("owner_team", existing_t.owner_team)),
                    "deprecation_target": dep_target or existing_t.deprecation_target,
                    "feature_flags": dict(payload.get("feature_flags", existing_t.feature_flags)),
                }
            )
        else:
            ticket = TicketNode(
                node_id=node_id,
                external_key=external_key,
                state=TicketState(payload.get("state", TicketState.ACTIVE)),
                epic_ref=payload.get("epic_ref"),
                owner_team=str(payload.get("owner_team", "")),
                deprecation_target=dep_target,
                feature_flags=dict(payload.get("feature_flags", {})),
            )
        saved_t, _ = await self._graph.commit_node(ticket, mutator=self._mutator)
        for target_id in payload.get("tracks_node_ids", []):
            if await self._graph.get_node(str(target_id)) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.TRACKS,
                    source_id=saved_t.node_id,
                    target_id=str(target_id),
                    mutator=self._mutator,
                )
        return {"status": "processed", "node_id": saved_t.node_id, "entity_kind": "ticket"}
