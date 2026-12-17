"""GitHubPRWatcher — syncs PRNode lifecycle, typed remediation/project edges, and inheritance."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enums import EdgeType, MutatorPrincipal, PRStatus
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.inheritance import PRContextInheritanceService
from wattle_ward_core.watchers.base import BaseWatcher


class GitHubPRWatcher(BaseWatcher):
    """Deterministic watcher synchronizing GitHub/GitLab pull request events into PRNodes."""

    def __init__(
        self,
        graph_service: SymbolicGraphService,
        inheritance_service: PRContextInheritanceService | None = None,
    ) -> None:
        super().__init__(
            graph_service=graph_service,
            source_name="github_pr",
            mutator=MutatorPrincipal.GITHUB_WATCHER,
        )
        self._inheritance = inheritance_service or PRContextInheritanceService(graph_service)

    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        repo = str(payload["repo"])
        pr_number = int(payload["pr_number"])
        node_id = str(payload.get("node_id") or f"pr:{repo}#{pr_number}")
        status = PRStatus(payload.get("status", PRStatus.OPEN))

        existing = await self._graph.get_node(node_id)
        if isinstance(existing, PRNode):
            pr = existing.model_copy(
                update={
                    "title": str(payload.get("title", existing.title)),
                    "status": status,
                    "commit_sha": str(payload.get("commit_sha", existing.commit_sha)),
                    "author": str(payload.get("author", existing.author)),
                    "candidate_image_digest": payload.get(
                        "candidate_image_digest", existing.candidate_image_digest
                    ),
                }
            )
        else:
            pr = PRNode(
                node_id=node_id,
                repo=repo,
                pr_number=pr_number,
                title=str(payload.get("title", f"PR #{pr_number}")),
                status=status,
                commit_sha=str(payload.get("commit_sha", "")),
                author=str(payload.get("author", "")),
                candidate_image_digest=payload.get("candidate_image_digest"),
            )

        saved_pr, event = await self._graph.commit_node(pr, mutator=self._mutator)

        for vuln_id in payload.get("remediates_vuln_ids", []):
            if await self._graph.get_node(str(vuln_id)) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.REMEDIATES,
                    source_id=saved_pr.node_id,
                    target_id=str(vuln_id),
                    mutator=self._mutator,
                )

        for proj_id in payload.get("advances_project_ids", []):
            if await self._graph.get_node(str(proj_id)) is not None:
                await self._graph.commit_edge(
                    edge_type=EdgeType.ADVANCES,
                    source_id=saved_pr.node_id,
                    target_id=str(proj_id),
                    mutator=self._mutator,
                )

        # Run deterministic upstream context inheritance if edges exist
        inherited_pr, trace = await self._inheritance.inherit_context(
            saved_pr.node_id,
            mutator=self._mutator,
            triggering_event_hash=event.state_version_hash,
        )

        return {
            "status": "processed",
            "node_id": inherited_pr.node_id,
            "pr_status": inherited_pr.status.value,
            "origin_type": inherited_pr.origin_type.value,
            "reasoning_trace_id": trace.decision_id,
        }
