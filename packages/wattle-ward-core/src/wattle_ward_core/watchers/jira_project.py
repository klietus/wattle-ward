"""JiraProjectWatcher — emits Project & Ticket lifecycle facts onto the causal FIFO FactQueue."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    FactType,
    MutatorPrincipal,
    NodeType,
    ProjectState,
    TicketState,
    TrustRing,
)
from wattle_ward_core.domain.facts import (
    FactEnvelope,
    ProjectFactPayload,
    TicketFactPayload,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import TelemetryProvider
from wattle_ward_core.watchers.base import BaseWatcher

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class JiraProjectWatcher(BaseWatcher):
    """Deterministic watcher emitting issue tracker, project & feature-flag facts to FactQueue."""

    def __init__(
        self,
        fact_queue: FactQueue,
        *,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        super().__init__(
            fact_queue=fact_queue,
            source_name="jira_project",
            mutator=MutatorPrincipal.JIRA_WATCHER,
            reconciler=reconciler,
            telemetry=telemetry,
        )

    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]:
        entity_kind = str(payload.get("entity_kind", "ticket"))

        if entity_kind == "project":
            name = str(payload["name"])
            node_id = str(payload.get("node_id") or f"proj:{name}")
            fact = FactEnvelope(
                fact_type=FactType.PROJECT_OBSERVED,
                source_watcher=self._source_name,
                external_delivery_id=external_delivery_id,
                ordering_key=node_id,
                subject_node_id=node_id,
                subject_node_type=NodeType.PROJECT,
                payload=ProjectFactPayload(
                    name=name,
                    state=ProjectState(payload.get("state", ProjectState.ACTIVE)),
                    owner_team=str(payload.get("owner_team", "unassigned")),
                    repo_urls=list(payload.get("repo_urls", [])),
                    compliance_scope=list(payload.get("compliance_scope", [])),
                    trust_ring=TrustRing(payload.get("trust_ring", TrustRing.RING_2)),
                    data_sensitivity=[
                        DataSensitivity(d) for d in payload.get("data_sensitivity", [])
                    ],
                    invariants=list(payload.get("invariants", [])),
                    owns_service_ids=[str(s) for s in payload.get("owns_service_ids", [])],
                ),
            ).with_computed_hash()
            return [fact], {"entity_kind": "project"}

        external_key = str(payload["external_key"])
        node_id = str(payload.get("node_id") or f"ticket:{external_key}")
        dep_target_raw = payload.get("deprecation_target") or payload.get("deprecation_deadline")
        dep_target = (
            datetime.fromisoformat(str(dep_target_raw).replace("Z", "+00:00"))
            if dep_target_raw
            else None
        )
        project_id = str(payload["project_id"]) if payload.get("project_id") else None
        service_id = str(payload["service_id"]) if payload.get("service_id") else None
        fact = FactEnvelope(
            fact_type=FactType.TICKET_OBSERVED,
            source_watcher=self._source_name,
            external_delivery_id=external_delivery_id,
            ordering_key=project_id or service_id or node_id,
            subject_node_id=node_id,
            subject_node_type=NodeType.TICKET,
            payload=TicketFactPayload(
                ticket_key=external_key,
                title=str(payload.get("title", "")),
                state=TicketState(payload.get("state", TicketState.ACTIVE)),
                epic_ref=payload.get("epic_ref"),
                owner_team=str(payload.get("owner_team", "")),
                project_id=project_id,
                service_id=service_id,
                deprecation_deadline=dep_target,
                feature_flag_key=payload.get("feature_flag_key"),
                feature_flags=dict(payload.get("feature_flags", {})),
                tracks_node_ids=[str(t) for t in payload.get("tracks_node_ids", [])],
            ),
        ).with_computed_hash()
        return [fact], {"entity_kind": "ticket"}
