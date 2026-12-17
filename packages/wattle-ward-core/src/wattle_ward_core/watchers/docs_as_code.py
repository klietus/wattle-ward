"""DocsAsCodeWatcher — ingests threat models, ADRs, CODEOWNERS, and checks cross-repo invariants."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import EdgeType, MutatorPrincipal
from wattle_ward_core.domain.nodes.adr import ADRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.lineage import LineageService
from wattle_ward_core.watchers.base import BaseWatcher


class DocsAsCodeWatcher(BaseWatcher):
    """Extracts typed ThreatModel/ADR/CODEOWNERS symbols from merged docs-as-code PRs."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        super().__init__(
            graph_service=graph_service,
            source_name="docs_as_code",
            mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER,
        )
        self._lineage = LineageService(graph_service)

    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        doc_type = str(payload.get("doc_type", "threat_model"))
        created_node_id = ""

        if doc_type == "threat_model":
            node_id = str(payload.get("node_id") or f"tm:{payload['name']}")
            tm = ThreatModelNode(
                node_id=node_id,
                name=str(payload["name"]),
                repo_path=str(payload.get("repo_path", "")),
                spec_hash=str(payload.get("spec_hash") or sha256_canonical(payload)),
                trust_boundaries=list(payload.get("trust_boundaries", [])),
                invariants=list(payload.get("invariants", [])),
                assumed_controls=list(payload.get("assumed_controls", [])),
            )
            saved, _ = await self._graph.commit_node(tm, mutator=self._mutator)
            created_node_id = saved.node_id

            for svc_id in payload.get("governs_service_ids", []):
                if await self._graph.get_node(str(svc_id)) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.GOVERNS,
                        source_id=saved.node_id,
                        target_id=str(svc_id),
                        mutator=self._mutator,
                    )
            for ctrl_id in payload.get("assumed_controls", []):
                if await self._graph.get_node(str(ctrl_id)) is not None:
                    await self._graph.commit_edge(
                        edge_type=EdgeType.ASSUMES,
                        source_id=saved.node_id,
                        target_id=str(ctrl_id),
                        mutator=self._mutator,
                    )

        elif doc_type == "adr":
            adr_id = str(payload["adr_id"])
            node_id = str(payload.get("node_id") or f"adr:{adr_id}")
            adr = ADRNode(
                node_id=node_id,
                adr_id=adr_id,
                title=str(payload["title"]),
                status=str(payload.get("status", "accepted")),
                repo_path=str(payload.get("repo_path", "")),
                spec_hash=str(payload.get("spec_hash") or sha256_canonical(payload)),
                invariants=list(payload.get("invariants", [])),
                trust_boundaries=list(payload.get("trust_boundaries", [])),
            )
            saved_adr, _ = await self._graph.commit_node(adr, mutator=self._mutator)
            created_node_id = saved_adr.node_id

        elif doc_type == "codeowners":
            svc_id = str(payload["service_id"])
            existing = await self._graph.get_node(svc_id)
            if isinstance(existing, ServiceNode):
                updated_svc = existing.model_copy(
                    update={
                        "codeowners": list(payload.get("codeowners", existing.codeowners)),
                        "git_velocity_owner": payload.get(
                            "git_velocity_owner", existing.git_velocity_owner
                        ),
                        "routing_issue_queue_ref": payload.get(
                            "routing_issue_queue_ref", existing.routing_issue_queue_ref
                        ),
                    }
                )
                saved_svc, _ = await self._graph.commit_node(updated_svc, mutator=self._mutator)
                created_node_id = saved_svc.node_id

        broken_invariants = await self._lineage.detect_broken_invariants()
        return {
            "status": "processed",
            "node_id": created_node_id,
            "broken_invariants": broken_invariants,
        }
