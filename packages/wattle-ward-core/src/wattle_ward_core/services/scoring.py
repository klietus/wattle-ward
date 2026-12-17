"""BlastRadiusScorer — deterministic consequence index and 'Check My Work' ReasoningTraces."""

from __future__ import annotations

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EdgeType,
    EnforcementState,
    ExposureTier,
    MutatorPrincipal,
    TrustRing,
)
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.services.graph_service import SymbolicGraphService

_EXPOSURE_WEIGHTS: dict[ExposureTier, float] = {
    ExposureTier.INTERNET_FACING: 30.0,
    ExposureTier.EDGE_MESH: 18.0,
    ExposureTier.INTERNAL_VPC: 8.0,
}

_RING_WEIGHTS: dict[TrustRing, float] = {
    TrustRing.RING_0: 30.0,
    TrustRing.RING_1: 20.0,
    TrustRing.RING_2: 10.0,
    TrustRing.RING_3: 4.0,
}

_SENSITIVITY_WEIGHTS: dict[DataSensitivity, float] = {
    DataSensitivity.OPERATIONAL_SAFETY: 20.0,
    DataSensitivity.PCI: 15.0,
    DataSensitivity.PII: 12.0,
    DataSensitivity.INTERNAL: 2.0,
}


class BlastRadiusScorer:
    """Computes deterministic consequence priority scores and emits verifiable ReasoningTraces."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        self._graph = graph_service

    async def score_vulnerability(
        self,
        vuln_id: str,
        *,
        triggering_event_hash: str | None = None,
    ) -> tuple[VulnerabilityNode, ReasoningTrace]:
        raw = await self._graph.require_node(vuln_id)
        if not isinstance(raw, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{vuln_id}'")
        vuln = raw

        traversal = await self._graph.query_blast_radius(vuln.node_id, depth=3)

        exposure = vuln.exposure_tier
        ring = vuln.trust_ring
        sensitivities: set[DataSensitivity] = set(vuln.data_sensitivity)
        enforced_controls: list[ControlNode] = []
        deprecated_service = False
        trace_entries: list[SymbolTraceEntry] = [
            SymbolTraceEntry(
                node_type=vuln.node_type,
                node_id=vuln.node_id,
                attributes={
                    "cwe_id": vuln.cwe_id,
                    "cwe_severity": vuln.cwe_severity,
                    "repro_status": vuln.repro_status.value,
                },
            )
        ]

        for node in traversal.nodes.values():
            if node.node_id == vuln.node_id:
                continue
            if isinstance(node, EnvironmentNode):
                if node.tier.severity_rank < ring.severity_rank:
                    ring = node.tier
                if _EXPOSURE_WEIGHTS[node.exposure_tier] > _EXPOSURE_WEIGHTS[exposure]:
                    exposure = node.exposure_tier
                trace_entries.append(
                    SymbolTraceEntry(
                        node_type=node.node_type,
                        node_id=node.node_id,
                        edge_via="topology",
                        attributes={
                            "tier": node.tier.value,
                            "exposure_tier": node.exposure_tier.value,
                        },
                    )
                )
            elif isinstance(node, ServiceNode):
                if node.trust_ring.severity_rank < ring.severity_rank:
                    ring = node.trust_ring
                sensitivities.update(node.data_sensitivity)
                if node.deprecated:
                    deprecated_service = True
                trace_entries.append(
                    SymbolTraceEntry(
                        node_type=node.node_type,
                        node_id=node.node_id,
                        edge_via="topology",
                        attributes={
                            "trust_ring": node.trust_ring.value,
                            "deprecated": node.deprecated,
                        },
                    )
                )
            elif isinstance(node, EndpointNode):
                if _EXPOSURE_WEIGHTS[node.ingress] > _EXPOSURE_WEIGHTS[exposure]:
                    exposure = node.ingress
                trace_entries.append(
                    SymbolTraceEntry(
                        node_type=node.node_type,
                        node_id=node.node_id,
                        edge_via=EdgeType.AFFECTS.value,
                        attributes={"path": node.path, "ingress": node.ingress.value},
                    )
                )
            elif isinstance(node, ControlNode):
                # Only count controls directly mitigating this vulnerability or protecting its service
                mit_edges = await self._graph.graph.get_edges(
                    source_id=node.node_id, target_id=vuln.node_id, edge_type=EdgeType.MITIGATES
                )
                if mit_edges and node.enforcement_state == EnforcementState.ENFORCED:
                    enforced_controls.append(node)
                    trace_entries.append(
                        SymbolTraceEntry(
                            node_type=node.node_type,
                            node_id=node.node_id,
                            edge_via=EdgeType.MITIGATES.value,
                            attributes={"enforcement": node.enforcement_state.value},
                        )
                    )
            elif isinstance(node, TicketNode):
                trace_entries.append(
                    SymbolTraceEntry(
                        node_type=node.node_type,
                        node_id=node.node_id,
                        edge_via=EdgeType.TRACKS.value,
                        attributes={"external_key": node.external_key, "state": node.state.value},
                    )
                )

        cwe_component = min(max(vuln.cwe_severity, 0.0), 10.0) * 2.0  # 0..20
        exposure_component = _EXPOSURE_WEIGHTS[exposure]  # 8..30
        ring_component = _RING_WEIGHTS[ring]  # 4..30
        sensitivity_component = (
            max(_SENSITIVITY_WEIGHTS[s] for s in sensitivities) if sensitivities else 0.0
        )  # 0..20

        raw_score = min(
            100.0,
            cwe_component + exposure_component + ring_component + sensitivity_component,
        )

        # Compensating control & deprecation adjustments
        final_score = raw_score
        if enforced_controls:
            final_score = max(10.0, raw_score - 25.0)
            verdict = "P1_CRITICAL_ESCALATION_BLOCKED_BY_COMPENSATING_CONTROL"
        elif deprecated_service:
            final_score = max(5.0, raw_score - 20.0)
            verdict = "DEPRIORITIZED_DEPRECATED_SERVICE"
        elif final_score >= 85.0:
            verdict = "P0_CRITICAL_IMMEDIATE_ESCALATION"
        elif final_score >= 65.0:
            verdict = "P1_HIGH_PRIORITY"
        elif final_score >= 40.0:
            verdict = "P2_MEDIUM_PRIORITY"
        else:
            verdict = "P3_LOW_PRIORITY"

        updated = vuln.model_copy(
            update={
                "priority_score": round(final_score, 2),
                "exposure_tier": exposure,
                "trust_ring": ring,
                "data_sensitivity": sorted(sensitivities, key=lambda d: d.value),
            }
        )
        saved, _ = await self._graph.commit_node(
            updated,
            mutator=MutatorPrincipal.BLAST_RADIUS_SCORER,
        )

        trace = ReasoningTrace(
            verdict=verdict,
            subject_node_id=saved.node_id,
            symbol_trace=trace_entries,
            triggering_event_hash=triggering_event_hash,
            rationale={
                "cwe_component": cwe_component,
                "exposure_component": exposure_component,
                "ring_component": ring_component,
                "sensitivity_component": sensitivity_component,
                "raw_score": raw_score,
                "final_score": saved.priority_score,
                "enforced_control_ids": [c.node_id for c in enforced_controls],
            },
        ).with_computed_proof()
        await self._graph.ledger.append_trace(trace)

        return saved, trace
