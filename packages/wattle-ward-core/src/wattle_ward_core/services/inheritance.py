"""PRContextInheritanceService — deterministic upstream compliance, ring, and invariant inheritance."""

from __future__ import annotations

from wattle_ward_core.domain.enums import (
    EdgeType,
    MutatorPrincipal,
    PROriginType,
    TrustRing,
)
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.services.graph_service import SymbolicGraphService


class PRContextInheritanceService:
    """Computes clean typed upstream context inheritance for a PRNode."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        self._graph = graph_service

    async def inherit_context(
        self,
        pr_node_id: str,
        *,
        mutator: MutatorPrincipal = MutatorPrincipal.GITHUB_WATCHER,
        triggering_event_hash: str | None = None,
    ) -> tuple[PRNode, ReasoningTrace]:
        raw = await self._graph.require_node(pr_node_id)
        if not isinstance(raw, PRNode):
            raise TypeError(f"Expected PRNode for '{pr_node_id}', got {raw.node_type.value}")
        pr = raw

        edges = await self._graph.graph.get_edges(source_id=pr.node_id)
        compliance_scope: set[str] = set()
        invariants: set[str] = set()
        oracle_hashes: set[str] = set()
        trust_rings: list[TrustRing] = []
        trace_entries: list[SymbolTraceEntry] = [
            SymbolTraceEntry(
                node_type=pr.node_type,
                node_id=pr.node_id,
                attributes={"repo": pr.repo, "pr_number": pr.pr_number, "status": pr.status.value},
            )
        ]

        has_vuln = False
        has_project = False

        for edge in edges:
            target = await self._graph.get_node(edge.target_id)
            if target is None:
                continue

            if edge.edge_type in {EdgeType.REMEDIATES, EdgeType.CLOSES} and isinstance(
                target, VulnerabilityNode
            ):
                has_vuln = True
                trust_rings.append(target.trust_ring)
                for ds in target.data_sensitivity:
                    compliance_scope.add(ds.value.upper())
                if target.oracle_spec_hash:
                    oracle_hashes.add(target.oracle_spec_hash)
                if target.cwe_id:
                    invariants.add(f"remediate:{target.cwe_id}")
                trace_entries.append(
                    SymbolTraceEntry(
                        node_type=target.node_type,
                        node_id=target.node_id,
                        edge_via=edge.edge_type.value,
                        attributes={
                            "trust_ring": target.trust_ring.value,
                            "cwe_id": target.cwe_id,
                            "oracle_spec_hash": target.oracle_spec_hash,
                        },
                    )
                )
            elif edge.edge_type in {EdgeType.ADVANCES, EdgeType.COMPLETES} and isinstance(
                target, ProjectNode
            ):
                has_project = True
                trust_rings.append(target.trust_ring)
                compliance_scope.update(target.compliance_scope)
                invariants.update(target.invariants)
                trace_entries.append(
                    SymbolTraceEntry(
                        node_type=target.node_type,
                        node_id=target.node_id,
                        edge_via=edge.edge_type.value,
                        attributes={
                            "trust_ring": target.trust_ring.value,
                            "compliance_scope": list(target.compliance_scope),
                            "invariants": list(target.invariants),
                        },
                    )
                )

        if has_vuln:
            origin = PROriginType.VULNERABILITY_FIX
        elif has_project:
            origin = PROriginType.PROJECT_FEATURE
        else:
            origin = PROriginType.MAINTENANCE

        strictest_ring = (
            min(trust_rings, key=lambda r: r.severity_rank)
            if trust_rings
            else pr.inherited_trust_ring
        )

        updated_pr = pr.model_copy(
            update={
                "origin_type": origin,
                "inherited_compliance_scope": sorted(compliance_scope),
                "inherited_trust_ring": strictest_ring,
                "inherited_invariants": sorted(invariants),
                "inherited_oracle_hashes": sorted(oracle_hashes),
            }
        )
        saved_pr, _ = await self._graph.commit_node(updated_pr, mutator=mutator)

        trace = ReasoningTrace(
            verdict=f"PR_INHERITED_{origin.value.upper()}_{strictest_ring.value.upper()}",
            subject_node_id=saved_pr.node_id,
            symbol_trace=trace_entries,
            triggering_event_hash=triggering_event_hash,
            rationale={
                "origin_type": origin.value,
                "strictest_trust_ring": strictest_ring.value,
                "compliance_scope": saved_pr.inherited_compliance_scope,
                "invariants": saved_pr.inherited_invariants,
            },
        ).with_computed_proof()
        await self._graph.ledger.append_trace(trace)

        return saved_pr, trace
