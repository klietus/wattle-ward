"""GitHubPRWatcher — emits PR_OBSERVED FactEnvelopes onto the causal FIFO FactQueue."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wattle_ward_core.domain.enums import FactType, MutatorPrincipal, NodeType, PRStatus
from wattle_ward_core.domain.facts import FactEnvelope, PullRequestFactPayload
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import TelemetryProvider
from wattle_ward_core.watchers.base import BaseWatcher

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class GitHubPRWatcher(BaseWatcher):
    """Deterministic watcher emitting GitHub/GitLab pull request facts to the FIFO FactQueue."""

    def __init__(
        self,
        fact_queue: FactQueue,
        *,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        super().__init__(
            fact_queue=fact_queue,
            source_name="github_pr",
            mutator=MutatorPrincipal.GITHUB_WATCHER,
            reconciler=reconciler,
            telemetry=telemetry,
        )

    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]:
        repo = str(payload["repo"])
        pr_number = int(payload["pr_number"])
        node_id = str(payload.get("node_id") or f"pr:{repo}#{pr_number}")
        status = PRStatus(payload.get("status", PRStatus.OPEN))

        fact = FactEnvelope(
            fact_type=FactType.PR_OBSERVED,
            source_watcher=self._source_name,
            external_delivery_id=external_delivery_id,
            ordering_key=f"repo:{repo}",
            subject_node_id=node_id,
            subject_node_type=NodeType.PR,
            payload=PullRequestFactPayload(
                repo=repo,
                pr_number=pr_number,
                title=str(payload.get("title", "")),
                status=status,
                commit_sha=str(payload.get("commit_sha", "")),
                author=str(payload.get("author", "")),
                candidate_image_digest=payload.get("candidate_image_digest"),
                remediates_vuln_ids=[str(v) for v in payload.get("remediates_vuln_ids", [])],
                advances_project_ids=[str(p) for p in payload.get("advances_project_ids", [])],
            ),
        ).with_computed_hash()
        return [fact], {"pr_status": status.value}
