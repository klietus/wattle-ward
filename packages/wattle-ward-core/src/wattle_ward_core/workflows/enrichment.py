"""EnrichmentWorkflow — deterministic validation and CAS persistence over EnrichmentProviders."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enrichment import (
    EnrichmentOutcome,
    EnrichmentRequest,
    EnrichmentResult,
    ReproHypothesis,
)
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnrichmentStatus,
    MutatorPrincipal,
    NodeType,
    ReachabilityVerdict,
)
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.enrichment import EnrichmentProvider
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.scoring import BlastRadiusScorer


class EnrichmentWorkflow:
    """Runs matching EnrichmentProviders, validates applicability against the graph, and persists traces."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        providers: list[EnrichmentProvider],
        scorer: BlastRadiusScorer | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._providers = list(providers)
        self._scorer = scorer

    def register_provider(self, provider: EnrichmentProvider) -> None:
        self._providers.append(provider)

    async def enrich_vulnerability(
        self,
        vuln_id: str,
        *,
        triggering_event_hash: str | None = None,
    ) -> EnrichmentOutcome:
        raw = await self._graph.require_node(vuln_id)
        if not isinstance(raw, VulnerabilityNode):
            raise TypeError(f"Expected VulnerabilityNode for '{vuln_id}'")
        vuln = raw

        # Gather live graph topology context for providers (strictly read-only snapshot)
        service: ServiceNode | None = None
        endpoints: list[EndpointNode] = []
        deployments: list[DeploymentNode] = []
        threat_models: list[ThreatModelNode] = []
        trace_entries: list[SymbolTraceEntry] = [
            SymbolTraceEntry(
                node_type=vuln.node_type,
                node_id=vuln.node_id,
                attributes={
                    "source_type": vuln.source_type.value,
                    "cve_id": vuln.cve_id,
                    "affected_service": vuln.affected_service,
                    "affected_version": vuln.affected_version,
                },
            )
        ]

        traversal = await self._graph.query_blast_radius(vuln.node_id, depth=2)
        for node in traversal.nodes.values():
            if isinstance(node, ServiceNode):
                service = node
            elif isinstance(node, EndpointNode):
                endpoints.append(node)
            elif isinstance(node, DeploymentNode):
                deployments.append(node)
            elif isinstance(node, ThreatModelNode):
                threat_models.append(node)

        # Also resolve deployments by affected_service if not directly linked within 2 hops
        if not deployments and vuln.affected_service:
            for dep in await self._graph.list_nodes(NodeType.DEPLOYMENT):
                if isinstance(dep, DeploymentNode) and dep.service_id == vuln.affected_service:
                    deployments.append(dep)

        for dep in deployments:
            trace_entries.append(
                SymbolTraceEntry(
                    node_type=dep.node_type,
                    node_id=dep.node_id,
                    edge_via=EdgeType.DEPLOYS.value,
                    attributes={
                        "version_tag": dep.version_tag,
                        "image_digest": dep.image_digest,
                        "rollout_state": dep.rollout_state.value,
                    },
                )
            )
        for ep in endpoints:
            trace_entries.append(
                SymbolTraceEntry(
                    node_type=ep.node_type,
                    node_id=ep.node_id,
                    edge_via=EdgeType.AFFECTS.value,
                    attributes={"method": ep.method, "path": ep.path, "ingress": ep.ingress.value},
                )
            )

        request = EnrichmentRequest(
            vulnerability=vuln.model_dump(mode="json"),
            service=service.model_dump(mode="json") if service else None,
            endpoints=[e.model_dump(mode="json") for e in endpoints],
            deployments=[d.model_dump(mode="json") for d in deployments],
            threat_models=[tm.model_dump(mode="json") for tm in threat_models],
        )

        matching_providers = [p for p in self._providers if vuln.source_type in p.supported_sources]
        results: list[EnrichmentResult] = []
        stored_refs: list[str] = list(vuln.enrichment_artifact_refs)
        providers_executed: list[str] = []

        for provider in matching_providers:
            providers_executed.append(provider.provider_id)
            try:
                res = await provider.enrich(request)
                results.append(res)
                if res.raw_evidence:
                    ref = await self._artifacts.put_json(
                        {
                            "provider_id": provider.provider_id,
                            "vulnerability_id": vuln.node_id,
                            "evidence": res.raw_evidence,
                        }
                    )
                    if ref not in stored_refs:
                        stored_refs.append(ref)
            except Exception as exc:
                results.append(
                    EnrichmentResult(
                        provider_id=provider.provider_id,
                        status=EnrichmentStatus.FAILED,
                        notes=f"provider_error:{type(exc).__name__}:{exc}",
                    )
                )

        # Deterministic applicability & merge rules
        merged_cwe = vuln.cwe_id
        merged_cve = vuln.cve_id
        merged_severity = vuln.cwe_severity
        hypotheses: list[ReproHypothesis] = []
        patched_versions: set[str] = set()
        reachability = ReachabilityVerdict.UNKNOWN
        provider_marked_na = False

        for res in results:
            if res.cve_id and not merged_cve:
                merged_cve = res.cve_id
            if res.cwe_id and not merged_cwe:
                merged_cwe = res.cwe_id
            if res.cwe_severity is not None:
                merged_severity = max(merged_severity, res.cwe_severity)
            patched_versions.update(res.patched_versions)
            hypotheses.extend(res.repro_hypotheses)
            if res.reachability_verdict == ReachabilityVerdict.REACHABLE:
                reachability = ReachabilityVerdict.REACHABLE
            elif (
                res.reachability_verdict == ReachabilityVerdict.UNREACHABLE
                and reachability == ReachabilityVerdict.UNKNOWN
            ):
                reachability = ReachabilityVerdict.UNREACHABLE
            if res.status == EnrichmentStatus.NOT_APPLICABLE:
                provider_marked_na = True

        # Deterministic graph cross-check: if all live deployments run a known patched version,
        # mark not_applicable and avoid wasting MicroVM budget.
        deployed_versions = {d.version_tag for d in deployments if d.version_tag}
        if (vuln.affected_version and vuln.affected_version in patched_versions) or (
            deployed_versions and patched_versions and deployed_versions.issubset(patched_versions)
        ):
            version_is_patched = True
        else:
            version_is_patched = False

        if (
            version_is_patched
            or provider_marked_na
            or reachability == ReachabilityVerdict.UNREACHABLE
        ):
            final_status = EnrichmentStatus.NOT_APPLICABLE
            reachability = ReachabilityVerdict.UNREACHABLE
            verdict = "ENRICHMENT_NOT_APPLICABLE_SKIP_REPRO"
        elif results and any(r.status == EnrichmentStatus.VALIDATED for r in results):
            final_status = EnrichmentStatus.VALIDATED
            if reachability == ReachabilityVerdict.UNKNOWN:
                reachability = ReachabilityVerdict.REACHABLE
            verdict = "ENRICHMENT_VALIDATED_READY_FOR_REPRO"
        elif not matching_providers:
            final_status = EnrichmentStatus.VALIDATED
            verdict = "ENRICHMENT_NO_PROVIDER_PASSTHROUGH"
        else:
            final_status = EnrichmentStatus.FAILED
            verdict = "ENRICHMENT_FAILED"

        serialized_hypotheses: list[dict[str, Any]] = [
            h.model_dump(mode="json") for h in hypotheses
        ]
        updated = vuln.model_copy(
            update={
                "cve_id": merged_cve,
                "cwe_id": merged_cwe,
                "cwe_severity": merged_severity,
                "enrichment_status": final_status,
                "enrichment_artifact_refs": stored_refs,
                "reachability_verdict": reachability,
                "repro_hypotheses": serialized_hypotheses,
            }
        )
        saved, _ = await self._graph.commit_node(
            updated,
            mutator=MutatorPrincipal.ENRICHMENT_PIPELINE,
        )

        trace = ReasoningTrace(
            verdict=verdict,
            subject_node_id=saved.node_id,
            symbol_trace=trace_entries,
            triggering_event_hash=triggering_event_hash,
            rationale={
                "providers_executed": providers_executed,
                "patched_versions": sorted(patched_versions),
                "deployed_versions": sorted(deployed_versions),
                "hypothesis_count": len(hypotheses),
                "stored_artifact_refs": stored_refs,
                "final_status": final_status.value,
            },
        ).with_computed_proof()
        await self._graph.ledger.append_trace(trace)

        if self._scorer is not None and final_status == EnrichmentStatus.VALIDATED:
            await self._scorer.score_vulnerability(
                saved.node_id,
                triggering_event_hash=saved.state_version_hash,
            )

        return EnrichmentOutcome(
            vulnerability_node_id=saved.node_id,
            final_status=final_status,
            reachability_verdict=reachability,
            providers_executed=providers_executed,
            stored_artifact_refs=stored_refs,
            repro_hypotheses=hypotheses,
            reasoning_trace_id=trace.decision_id,
            ready_for_repro=final_status == EnrichmentStatus.VALIDATED,
        )
