"""EnrichmentWorkflow — deterministic validation and CAS persistence over EnrichmentProviders."""

from __future__ import annotations

import re
import time
from typing import Any

from wattle_ward_core.domain.enrichment import (
    CodeUsageLocation,
    EnrichmentOutcome,
    EnrichmentRequest,
    EnrichmentResult,
    RepoDependencyMatch,
    ReproHypothesis,
)
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnrichmentStatus,
    FactType,
    MutatorPrincipal,
    NodeType,
    ReachabilityVerdict,
)
from wattle_ward_core.domain.facts import FactEnvelope, VulnerabilityFactPayload
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.traces import ReasoningTrace, SymbolTraceEntry
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.enrichment import EnrichmentProvider
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.services.scoring import BlastRadiusScorer

_SEMVER_RE = re.compile(r"^[vV]?(\d+(?:\.\d+)*)")


def _parse_semver_tuple(raw: str) -> tuple[int, ...] | None:
    """Parse leading numeric semver segments (e.g. 'v1.2.5-rc1' -> (1, 2, 5))."""
    m = _SEMVER_RE.match(raw.strip())
    if not m:
        return None
    parts = [int(seg) for seg in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _is_version_patched(installed: str, patched_versions: set[str]) -> bool:
    """Return True if `installed` equals or is semver >= any known patched version."""
    norm_installed = installed.strip().lstrip("vV")
    if installed in patched_versions or norm_installed in {
        p.strip().lstrip("vV") for p in patched_versions
    }:
        return True
    inst_tuple = _parse_semver_tuple(installed)
    if inst_tuple is None:
        return False
    for patched in patched_versions:
        patched_tuple = _parse_semver_tuple(patched)
        if patched_tuple is not None and inst_tuple >= patched_tuple:
            return True
    return False


class EnrichmentWorkflow:
    """Runs matching EnrichmentProviders, validates applicability against the graph, and persists traces."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        providers: list[EnrichmentProvider],
        scorer: BlastRadiusScorer | None = None,
        fact_queue: FactQueue | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._providers = list(providers)
        self._scorer = scorer
        self._fact_queue = fact_queue
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    def register_provider(self, provider: EnrichmentProvider) -> None:
        self._providers.append(provider)

    async def enrich_vulnerability(
        self,
        vuln_id: str,
        *,
        triggering_event_hash: str | None = None,
    ) -> EnrichmentOutcome:
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "enrichment.vulnerability", attributes={"vuln_id": vuln_id}
        ) as span:
            outcome = await self._enrich_vulnerability_inner(
                vuln_id, triggering_event_hash=triggering_event_hash
            )
            duration_ms = (time.perf_counter() - t0) * 1000.0
            in_use_label = "unknown" if outcome.in_use is None else str(outcome.in_use).lower()
            span.set_attribute("final_status", outcome.final_status.value)
            span.set_attribute("in_use", in_use_label)
            self._telemetry.metrics.increment(
                MetricNames.ENRICHMENT_RUNS_TOTAL,
                tags={"status": outcome.final_status.value, "in_use": in_use_label},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.ENRICHMENT_DURATION_MS,
                duration_ms,
                tags={"status": outcome.final_status.value},
            )
            return outcome

    async def apply_reported_result(
        self,
        vuln_id: str,
        result: EnrichmentResult,
        *,
        triggering_event_hash: str | None = None,
    ) -> EnrichmentOutcome:
        """Deterministically validate and commit an async enrichment agent's EnrichmentResult."""
        t0 = time.perf_counter()
        with self._telemetry.start_span(
            "enrichment.from_report", attributes={"vuln_id": vuln_id}
        ) as span:
            outcome = await self._enrich_vulnerability_inner(
                vuln_id,
                triggering_event_hash=triggering_event_hash,
                precomputed_results=[result],
            )
            duration_ms = (time.perf_counter() - t0) * 1000.0
            in_use_label = "unknown" if outcome.in_use is None else str(outcome.in_use).lower()
            span.set_attribute("final_status", outcome.final_status.value)
            span.set_attribute("in_use", in_use_label)
            self._telemetry.metrics.increment(
                MetricNames.ENRICHMENT_RUNS_TOTAL,
                tags={"status": outcome.final_status.value, "in_use": in_use_label},
            )
            self._telemetry.metrics.observe_histogram(
                MetricNames.ENRICHMENT_DURATION_MS,
                duration_ms,
                tags={"status": outcome.final_status.value},
            )
            return outcome

    async def _enrich_vulnerability_inner(
        self,
        vuln_id: str,
        *,
        triggering_event_hash: str | None = None,
        precomputed_results: list[EnrichmentResult] | None = None,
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

        vuln_snapshot: dict[str, Any] = vuln.model_dump(mode="json")
        service_dump = service.model_dump(mode="json") if service else None
        endpoints_dump = [e.model_dump(mode="json") for e in endpoints]
        deployments_dump = [d.model_dump(mode="json") for d in deployments]
        threat_models_dump = [tm.model_dump(mode="json") for tm in threat_models]

        matching_providers = [p for p in self._providers if vuln.source_type in p.supported_sources]
        results: list[EnrichmentResult] = []
        stored_refs: list[str] = list(vuln.enrichment_artifact_refs)
        providers_executed: list[str] = []

        if precomputed_results is not None:
            matching_providers = []
            results = list(precomputed_results)
            for res in results:
                providers_executed.append(res.provider_id)
                if res.raw_evidence:
                    ref = await self._artifacts.put_json(
                        {
                            "provider_id": res.provider_id,
                            "vulnerability_id": vuln.node_id,
                            "evidence": res.raw_evidence,
                        }
                    )
                    if ref not in stored_refs:
                        stored_refs.append(ref)
        else:
            # Ordered enrichment chaining: advisory providers (e.g. osv_live, cve_research) enrich
            # affected_package & affected_symbols first so downstream reachability providers can
            # immediately scan repositories for those discovered packages and symbols.
            discovered_symbols: list[str] = []
            for provider in matching_providers:
                providers_executed.append(provider.provider_id)
                request = EnrichmentRequest(
                    vulnerability=dict(vuln_snapshot),
                    service=service_dump,
                    endpoints=endpoints_dump,
                    deployments=deployments_dump,
                    threat_models=threat_models_dump,
                )
                provider_t0 = time.perf_counter()
                try:
                    with self._telemetry.start_span(
                        "enrichment.provider",
                        attributes={"provider_id": provider.provider_id, "vuln_id": vuln.node_id},
                    ):
                        res = await provider.enrich(request)
                    results.append(res)
                    if res.affected_package and not vuln_snapshot.get("affected_package"):
                        vuln_snapshot["affected_package"] = res.affected_package
                    if res.affected_ecosystem and not vuln_snapshot.get("affected_ecosystem"):
                        vuln_snapshot["affected_ecosystem"] = res.affected_ecosystem
                    if res.affected_symbols:
                        for sym in res.affected_symbols:
                            if sym not in discovered_symbols:
                                discovered_symbols.append(sym)
                        vuln_snapshot["affected_symbols"] = list(discovered_symbols)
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
                finally:
                    self._telemetry.metrics.observe_histogram(
                        MetricNames.ENRICHMENT_PROVIDER_DURATION_MS,
                        (time.perf_counter() - provider_t0) * 1000.0,
                        tags={"provider_id": provider.provider_id},
                    )

        # Deterministic applicability & merge rules
        merged_cwe = vuln.cwe_id
        merged_cve = vuln.cve_id
        merged_package = vuln.affected_package
        merged_severity = vuln.cwe_severity
        hypotheses: list[ReproHypothesis] = []
        patched_versions: set[str] = set()
        affected_repos: list[RepoDependencyMatch] = []
        usage_locations: list[CodeUsageLocation] = []
        reachability = ReachabilityVerdict.UNKNOWN
        in_use: bool | None = vuln.dependency_in_use
        provider_marked_na = False
        reachability_explicitly_unreachable = False

        for res in results:
            if res.cve_id and not merged_cve:
                merged_cve = res.cve_id
            if res.cwe_id and not merged_cwe:
                merged_cwe = res.cwe_id
            if res.affected_package and not merged_package:
                merged_package = res.affected_package
            if res.cwe_severity is not None:
                merged_severity = max(merged_severity, res.cwe_severity)
            patched_versions.update(res.patched_versions)
            hypotheses.extend(res.repro_hypotheses)
            affected_repos.extend(res.affected_repos)
            usage_locations.extend(res.usage_locations)

            if res.in_use is True:
                in_use = True
            elif res.in_use is False and in_use is not True:
                in_use = False

            if res.reachability_verdict == ReachabilityVerdict.UNREACHABLE and res.in_use is False:
                reachability_explicitly_unreachable = True
            if res.reachability_verdict == ReachabilityVerdict.REACHABLE:
                reachability = ReachabilityVerdict.REACHABLE
            elif (
                res.reachability_verdict == ReachabilityVerdict.UNREACHABLE
                and reachability == ReachabilityVerdict.UNKNOWN
            ):
                reachability = ReachabilityVerdict.UNREACHABLE
            if res.status == EnrichmentStatus.NOT_APPLICABLE:
                provider_marked_na = True

        # Deterministic graph cross-check: if all live deployments run a known patched version
        # (semver >= fixed version), OR code reachability proved dependency is NOT in use without
        # any other provider proving live reachability, mark not_applicable.
        deployed_versions = {d.version_tag for d in deployments if d.version_tag}
        if (
            vuln.affected_version and _is_version_patched(vuln.affected_version, patched_versions)
        ) or (
            deployed_versions
            and patched_versions
            and all(_is_version_patched(dv, patched_versions) for dv in deployed_versions)
        ):
            version_is_patched = True
        else:
            version_is_patched = False

        proven_reachable = (reachability == ReachabilityVerdict.REACHABLE) or (in_use is True)
        if version_is_patched or (
            not proven_reachable
            and (
                provider_marked_na
                or reachability_explicitly_unreachable
                or reachability == ReachabilityVerdict.UNREACHABLE
            )
        ):
            final_status = EnrichmentStatus.NOT_APPLICABLE
            reachability = ReachabilityVerdict.UNREACHABLE
            verdict = (
                "ENRICHMENT_DEPENDENCY_NOT_IN_USE_SKIP_REPRO"
                if reachability_explicitly_unreachable and not version_is_patched
                else "ENRICHMENT_NOT_APPLICABLE_SKIP_REPRO"
            )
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
        affected_repo_ids = sorted({r.repo_id for r in affected_repos})
        updated = vuln.model_copy(
            update={
                "cve_id": merged_cve,
                "cwe_id": merged_cwe,
                "cwe_severity": merged_severity,
                "affected_package": merged_package,
                "affected_repos": affected_repo_ids,
                "dependency_in_use": in_use,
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
                "affected_package": merged_package,
                "affected_repos": affected_repo_ids,
                "dependency_in_use": in_use,
                "usage_location_count": len(usage_locations),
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

        if self._fact_queue is not None:
            transition_fact = FactEnvelope(
                fact_type=FactType.VULNERABILITY_OBSERVED,
                source_watcher="enrichment_workflow",
                external_delivery_id=f"transition:enrichment:{saved.node_id}:{saved.version}",
                ordering_key=f"vuln:{saved.node_id}",
                subject_node_id=saved.node_id,
                subject_node_type=NodeType.VULNERABILITY,
                payload=VulnerabilityFactPayload(
                    source_type=saved.source_type,
                    external_id=saved.external_id,
                    cve_id=saved.cve_id,
                    cwe_id=saved.cwe_id,
                    cwe_severity=saved.cwe_severity,
                    affected_service=saved.affected_service,
                    commit_sha=saved.commit_sha,
                    target_snapshot_id=saved.target_snapshot_id,
                    exposure_tier=saved.exposure_tier,
                    trust_ring=saved.trust_ring,
                    data_sensitivity=list(saved.data_sensitivity),
                    affected_package=saved.affected_package,
                    affected_version=saved.affected_version,
                    affected_repos=list(saved.affected_repos),
                    dependency_in_use=saved.dependency_in_use,
                    enrichment_status=saved.enrichment_status,
                    reachability_verdict=saved.reachability_verdict,
                    repro_status=saved.repro_status,
                ),
            ).with_computed_hash()
            await self._fact_queue.enqueue(transition_fact)

        return EnrichmentOutcome(
            vulnerability_node_id=saved.node_id,
            final_status=final_status,
            reachability_verdict=reachability,
            in_use=in_use,
            affected_repos=affected_repos,
            usage_locations=usage_locations,
            providers_executed=providers_executed,
            stored_artifact_refs=stored_refs,
            repro_hypotheses=hypotheses,
            reasoning_trace_id=trace.decision_id,
            ready_for_repro=final_status == EnrichmentStatus.VALIDATED,
        )
