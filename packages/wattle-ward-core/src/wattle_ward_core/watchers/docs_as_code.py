"""DocsAsCodeWatcher — emits ThreatModel, ADR, and CODEOWNERS facts onto the FIFO FactQueue."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import FactType, MutatorPrincipal, NodeType
from wattle_ward_core.domain.facts import (
    DocsInvariantFactPayload,
    FactEnvelope,
    ServiceFactPayload,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import TelemetryProvider
from wattle_ward_core.watchers.base import BaseWatcher

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class DocsAsCodeWatcher(BaseWatcher):
    """Extracts typed ThreatModel/ADR/CODEOWNERS facts from merged docs-as-code PRs."""

    def __init__(
        self,
        fact_queue: FactQueue,
        *,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        super().__init__(
            fact_queue=fact_queue,
            source_name="docs_as_code",
            mutator=MutatorPrincipal.DOCS_AS_CODE_WATCHER,
            reconciler=reconciler,
            telemetry=telemetry,
        )

    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]:
        doc_type = str(payload.get("doc_type", "threat_model"))

        if doc_type == "threat_model":
            name = str(payload["name"])
            node_id = str(payload.get("node_id") or f"tm:{name}")
            service_ids = [str(s) for s in payload.get("governs_service_ids", [])]
            ordering_key = service_ids[0] if service_ids else node_id
            fact = FactEnvelope(
                fact_type=FactType.DOCS_INVARIANT_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=ordering_key,
                subject_node_id=node_id,
                subject_node_type=NodeType.THREAT_MODEL,
                payload=DocsInvariantFactPayload(
                    doc_kind="threat_model",
                    title=name,
                    repo_path=str(payload.get("repo_path", "")),
                    spec_hash=str(payload.get("spec_hash") or sha256_canonical(payload)),
                    service_ids=service_ids,
                    trust_boundaries=list(payload.get("trust_boundaries", [])),
                    invariants=list(payload.get("invariants", [])),
                    assumed_controls=[str(c) for c in payload.get("assumed_controls", [])],
                    commit_sha=str(payload.get("commit_sha", "")),
                ),
            ).with_computed_hash()
            return [fact], {"doc_type": "threat_model"}

        if doc_type == "adr":
            adr_id = str(payload["adr_id"])
            node_id = str(payload.get("node_id") or f"adr:{adr_id}")
            service_ids = [str(s) for s in payload.get("governs_service_ids", [])]
            ordering_key = service_ids[0] if service_ids else node_id
            fact = FactEnvelope(
                fact_type=FactType.DOCS_INVARIANT_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=ordering_key,
                subject_node_id=node_id,
                subject_node_type=NodeType.ADR,
                payload=DocsInvariantFactPayload(
                    doc_kind="adr",
                    adr_id=adr_id,
                    title=str(payload["title"]),
                    status=str(payload.get("status", "accepted")),
                    repo_path=str(payload.get("repo_path", "")),
                    spec_hash=str(payload.get("spec_hash") or sha256_canonical(payload)),
                    service_ids=service_ids,
                    invariants=list(payload.get("invariants", [])),
                    trust_boundaries=list(payload.get("trust_boundaries", [])),
                    commit_sha=str(payload.get("commit_sha", "")),
                ),
            ).with_computed_hash()
            return [fact], {"doc_type": "adr"}

        if doc_type == "codeowners":
            svc_id = str(payload["service_id"])
            fact = FactEnvelope(
                fact_type=FactType.SERVICE_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=svc_id,
                subject_node_id=svc_id,
                subject_node_type=NodeType.SERVICE,
                payload=ServiceFactPayload(
                    name=str(payload.get("name", "")),
                    codeowners=list(payload.get("codeowners", [])),
                    git_velocity_owner=payload.get("git_velocity_owner"),
                    routing_issue_queue_ref=payload.get("routing_issue_queue_ref"),
                    partial_update=True,
                ),
            ).with_computed_hash()
            return [fact], {"doc_type": "codeowners"}

        return [], {"doc_type": doc_type}
