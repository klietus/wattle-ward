"""SymbolicGraphService — single write gate with mutation policy, optimistic locking, and outbox."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any, TypeVar

from wattle_ward_core.domain.canonical import VOLATILE_NODE_FIELDS
from wattle_ward_core.domain.edges import GraphEdge, validate_edge_topology
from wattle_ward_core.domain.enums import EdgeType, MutatorPrincipal, NodeType
from wattle_ward_core.domain.errors import ConcurrencyConflictError, NodeNotFoundError
from wattle_ward_core.domain.events import CanonicalVulnerabilityRecord, StateChangeEvent
from wattle_ward_core.domain.mutation_matrix import MutationPolicy
from wattle_ward_core.domain.nodes.base import BaseNode, compute_state_version_hash
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.graph import GraphStore, TraversalResult
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

NodeT = TypeVar("NodeT", bound=BaseNode)


class SymbolicGraphService:
    """Single authorized write gate and read projection service over the Symbolic Graph."""

    def __init__(
        self,
        *,
        graph: GraphStore,
        ledger: LedgerStore,
        bus: EventBus,
        policy: MutationPolicy | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph
        self._ledger = ledger
        self._bus = bus
        self._policy = policy or MutationPolicy()
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    @property
    def graph(self) -> GraphStore:
        return self._graph

    @property
    def ledger(self) -> LedgerStore:
        return self._ledger

    async def commit_node(
        self,
        node: NodeT,
        *,
        mutator: MutatorPrincipal,
        expected_version: int | None = None,
        correlation_id: str | None = None,
        hop_count: int = 0,
    ) -> tuple[NodeT, StateChangeEvent]:
        """Validate MutationPolicy, persist with optimistic version check, append outbox, publish."""
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "graph.commit_node",
            attributes={
                "node_id": node.node_id,
                "node_type": node.node_type.value,
                "mutator": mutator.value,
            },
        ) as span:
            existing = await self._graph.get_node(node.node_id)
            changed_fields = self._policy.validate(
                mutator=mutator,
                existing=existing,
                candidate=node,
            )

            now = datetime.now(UTC)
            next_version = 1 if existing is None else existing.version + 1
            created_at = existing.created_at if existing is not None else node.created_at
            new_hash = compute_state_version_hash(node)
            stamped: Any = node.model_copy(
                update={
                    "version": next_version,
                    "state_version_hash": new_hash,
                    "created_at": created_at,
                    "updated_at": now,
                }
            )

            check_version = expected_version
            if check_version is None and existing is not None:
                check_version = existing.version

            try:
                saved = await self._graph.upsert_node(stamped, expected_version=check_version)
            except ConcurrencyConflictError:
                self._telemetry.metrics.increment(
                    MetricNames.GRAPH_CONFLICTS_TOTAL,
                    tags={"node_type": node.node_type.value, "mutator": mutator.value},
                )
                raise

            old_state = (
                existing.model_dump(mode="json", exclude=set(VOLATILE_NODE_FIELDS))
                if existing is not None
                else {}
            )
            new_state = saved.model_dump(mode="json", exclude=set(VOLATILE_NODE_FIELDS))

            operation = "create" if existing is None else "update"
            event_kwargs: dict[str, Any] = {
                "node_id": saved.node_id,
                "node_type": saved.node_type,
                "mutator": mutator,
                "operation": operation,
                "changed_fields": changed_fields,
                "old_state": old_state,
                "new_state": new_state,
                "state_version_hash": saved.state_version_hash,
                "hop_count": hop_count,
                "published": False,
            }
            if correlation_id is not None:
                event_kwargs["correlation_id"] = correlation_id
            event = StateChangeEvent(**event_kwargs)

            # Transactional outbox ordering: commit durable ledger record first, then publish.
            await self._ledger.append_event(event)
            try:
                await self._bus.publish(event)
                await self._ledger.mark_event_published(event.event_id)
                event = event.model_copy(update={"published": True})
            except Exception:
                # Event stays durably persisted with published=False for outbox replay sweep.
                pass

            duration_ms = (time.perf_counter() - t0) * 1000.0
            span.set_attribute("operation", operation)
            self._telemetry.metrics.increment(
                MetricNames.GRAPH_MUTATIONS_TOTAL,
                tags={
                    "node_type": saved.node_type.value,
                    "mutator": mutator.value,
                    "operation": operation,
                },
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.GRAPH_MUTATION_DURATION_MS,
                duration_ms,
                tags={"node_type": saved.node_type.value},
            )
            return saved, event  # type: ignore[return-value]

    async def commit_edge(
        self,
        *,
        edge_type: EdgeType,
        source_id: str,
        target_id: str,
        mutator: MutatorPrincipal,
        properties: dict[str, Any] | None = None,
        correlation_id: str | None = None,
        hop_count: int = 0,
    ) -> tuple[GraphEdge, StateChangeEvent]:
        """Validate edge endpoint topology, persist edge, append outbox event, publish."""
        source = await self._graph.get_node(source_id)
        if source is None:
            raise NodeNotFoundError(f"Edge source node '{source_id}' not found")
        target = await self._graph.get_node(target_id)
        if target is None:
            raise NodeNotFoundError(f"Edge target node '{target_id}' not found")

        validate_edge_topology(edge_type, source.node_type, target.node_type)

        now = datetime.now(UTC)
        edge = GraphEdge(
            edge_id=GraphEdge.make_id(edge_type, source_id, target_id),
            edge_type=edge_type,
            source_id=source_id,
            target_id=target_id,
            properties=dict(properties or {}),
            created_at=now,
            updated_at=now,
        )
        saved_edge = await self._graph.upsert_edge(edge)

        event_kwargs: dict[str, Any] = {
            "node_id": source.node_id,
            "node_type": source.node_type,
            "mutator": mutator,
            "operation": "edge_upsert",
            "changed_fields": [f"edge:{edge_type.value}"],
            "old_state": {},
            "new_state": {
                "edge_type": edge_type.value,
                "source_id": source_id,
                "target_id": target_id,
                "properties": saved_edge.properties,
            },
            "state_version_hash": source.state_version_hash,
            "hop_count": hop_count,
            "published": False,
        }
        if correlation_id is not None:
            event_kwargs["correlation_id"] = correlation_id
        event = StateChangeEvent(**event_kwargs)

        await self._ledger.append_event(event)
        try:
            await self._bus.publish(event)
            await self._ledger.mark_event_published(event.event_id)
            event = event.model_copy(update={"published": True})
        except Exception:
            pass

        return saved_edge, event

    async def replay_unpublished_events(self, limit: int = 100) -> int:
        """Sweep durable outbox events that failed initial EventBus publication."""
        pending = await self._ledger.list_unpublished_events(limit=limit)
        replayed = 0
        for event in pending:
            await self._bus.publish(event)
            await self._ledger.mark_event_published(event.event_id)
            replayed += 1
        return replayed

    async def get_node(self, node_id: str) -> BaseNode | None:
        return await self._graph.get_node(node_id)

    async def require_node(self, node_id: str) -> BaseNode:
        node = await self._graph.get_node(node_id)
        if node is None:
            raise NodeNotFoundError(f"Node '{node_id}' not found")
        return node

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        return await self._graph.list_nodes(node_type)

    async def query_blast_radius(
        self,
        target_symbol: str,
        *,
        depth: int = 3,
    ) -> TraversalResult:
        """Traverse the Symbolic Graph around a target symbol up to bounded depth."""
        return await self._graph.traverse_bfs(target_symbol, max_depth=depth, direction="both")

    async def build_canonical_vulnerability(self, vuln_id: str) -> CanonicalVulnerabilityRecord:
        """Assemble the Section 2 Canonical Vulnerability read projection from graph nodes/edges."""
        raw_node = await self.require_node(vuln_id)
        if not isinstance(raw_node, VulnerabilityNode):
            raise NodeNotFoundError(f"Node '{vuln_id}' is not a VulnerabilityNode")
        vuln = raw_node

        # Resolve owning ServiceNode (direct or via EndpointNode)
        service: ServiceNode | None = None
        affects_edges = await self._graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.AFFECTS
        )
        for edge in affects_edges:
            target = await self._graph.get_node(edge.target_id)
            if isinstance(target, ServiceNode):
                service = target
                break
            if target is not None and target.node_type == NodeType.ENDPOINT:
                svc_id = getattr(target, "service_id", "")
                if svc_id:
                    svc_node = await self._graph.get_node(svc_id)
                    if isinstance(svc_node, ServiceNode):
                        service = svc_node
                        break

        # Resolve latest OracleNode
        oracle: OracleNode | None = None
        verified_edges = await self._graph.get_edges(
            source_id=vuln.node_id, edge_type=EdgeType.VERIFIED_BY
        )
        for edge in verified_edges:
            o_node = await self._graph.get_node(edge.target_id)
            if isinstance(o_node, OracleNode):
                oracle = o_node
                break

        # Resolve active or most recent mitigating ControlNode
        control: ControlNode | None = None
        mitigate_edges = await self._graph.get_edges(
            target_id=vuln.node_id, edge_type=EdgeType.MITIGATES
        )
        for edge in mitigate_edges:
            c_node = await self._graph.get_node(edge.source_id)
            if isinstance(c_node, ControlNode):
                control = c_node
                if edge.properties.get("state") != "retired":
                    break

        return CanonicalVulnerabilityRecord(
            node_id=vuln.node_id,
            canonical_id=vuln.canonical_id,
            external_id=vuln.external_id,
            source_type=vuln.source_type,
            cve_id=vuln.cve_id,
            cwe_id=vuln.cwe_id,
            affected_service=vuln.affected_service,
            commit_sha=vuln.commit_sha,
            target_snapshot_id=vuln.target_snapshot_id,
            codeowners_entry=list(service.codeowners) if service else [],
            git_velocity_owner=service.git_velocity_owner if service else None,
            routing_issue_queue_ref=service.routing_issue_queue_ref if service else None,
            exposure_tier=vuln.exposure_tier,
            trust_ring=vuln.trust_ring,
            data_sensitivity=list(vuln.data_sensitivity),
            enrichment_status=vuln.enrichment_status,
            repro_status=vuln.repro_status,
            priority_score=vuln.priority_score,
            repro_script_ref=vuln.repro_script_ref or (oracle.repro_script_ref if oracle else None),
            oracle_spec_hash=vuln.oracle_spec_hash or (oracle.oracle_spec_hash if oracle else None),
            trace_artifact_ref=vuln.trace_artifact_ref
            or (oracle.last_trace_ref if oracle else None),
            control_id=control.node_id if control else None,
            mitigation_type=control.control_type if control else None,
            mitigation_artifact_ref=control.mitigation_artifact_ref if control else None,
            lower_env_validation=control.lower_env_validation if control else None,
            false_positive_score=control.false_positive_score if control else None,
            rollback_spec_ref=control.rollback_spec_ref if control else None,
            enforcement_state=control.enforcement_state if control else None,
            shadow_telemetry_digest=dict(control.shadow_telemetry_digest) if control else {},
            hitl_attestation_token_hash=control.hitl_attestation_token_hash if control else None,
            rollout_timestamp=control.rollout_timestamp if control else None,
            health_check_status=control.health_check_status if control else None,
            active_error_budget_consumption=control.active_error_budget_consumption
            if control
            else None,
            evidence_bundle_hash=control.evidence_bundle_hash if control else None,
        )
