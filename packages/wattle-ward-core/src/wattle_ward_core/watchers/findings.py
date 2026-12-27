"""VulnerabilityFindingWatcher — FactQueue-native watcher for /webhooks/findings (cve_findings)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import uuid6

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EnrichmentStatus,
    ExposureTier,
    FactType,
    MutatorPrincipal,
    NodeType,
    ReachabilityVerdict,
    ReproStatus,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.facts import FactEnvelope, VulnerabilityFactPayload
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.telemetry import TelemetryProvider
from wattle_ward_core.watchers.base import BaseWatcher

if TYPE_CHECKING:
    from wattle_ward_core.rules.reconciler import FactReconciler


class VulnerabilityFindingWatcher(BaseWatcher):
    """Translates external CVE/SAST/DAST/bounty finding webhooks into VULNERABILITY_OBSERVED facts.

    Routes strictly through FactQueue -> FactReconciler -> core-lifecycle-rules so findings
    receive the same causal FIFO ordering, structural deduplication, reasoning traces, and
    symbolic rule evaluation as every other Wattle Ward webhook.
    """

    def __init__(
        self,
        fact_queue: FactQueue,
        *,
        reconciler: FactReconciler | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        super().__init__(
            fact_queue=fact_queue,
            source_name="cve_findings",
            mutator=MutatorPrincipal.INTAKE_AGENT,
            reconciler=reconciler,
            telemetry=telemetry,
        )

    def build_facts(
        self,
        payload: dict[str, Any],
        *,
        external_delivery_id: str,
    ) -> tuple[list[FactEnvelope], dict[str, Any]]:
        affected_service = str(payload.get("affected_service", ""))
        endpoint_id = str(payload["endpoint_id"]) if payload.get("endpoint_id") else None
        external_id = str(payload["external_id"]) if payload.get("external_id") else None
        cve_id = str(payload["cve_id"]) if payload.get("cve_id") else None
        cwe_id = str(payload["cwe_id"]) if payload.get("cwe_id") else None
        affected_package = (
            str(payload["affected_package"]) if payload.get("affected_package") else None
        )
        affected_version = (
            str(payload["affected_version"]) if payload.get("affected_version") else None
        )

        canonical_id = str(uuid6.uuid7())
        node_id = str(payload.get("node_id") or f"vuln:{external_id or canonical_id[:12]}")
        source_type = VulnerabilitySourceType(
            payload.get("source_type", VulnerabilitySourceType.SAST)
        )
        exposure_tier = ExposureTier(payload.get("exposure_tier", ExposureTier.INTERNAL_VPC))
        trust_ring = TrustRing(payload.get("trust_ring", TrustRing.RING_2))
        sensitivities = [DataSensitivity(s) for s in payload.get("data_sensitivity", [])]
        target_snapshot_id = str(
            payload.get(
                "target_snapshot_id",
                f"snap:{affected_service}:latest" if affected_service else "",
            )
        )
        enrichment_status = EnrichmentStatus(
            payload.get("enrichment_status", EnrichmentStatus.PENDING)
        )
        reachability_verdict = ReachabilityVerdict(
            payload.get("reachability_verdict", ReachabilityVerdict.UNKNOWN)
        )
        repro_status = ReproStatus(payload.get("repro_status", ReproStatus.UNVERIFIED))

        fact = FactEnvelope(
            fact_type=FactType.VULNERABILITY_OBSERVED,
            source_watcher=self.source_name,
            external_delivery_id=external_delivery_id,
            ordering_key=f"vuln:{node_id}",
            subject_node_id=node_id,
            subject_node_type=NodeType.VULNERABILITY,
            payload=VulnerabilityFactPayload(
                source_type=source_type,
                external_id=external_id,
                cve_id=cve_id,
                cwe_id=cwe_id,
                cwe_severity=float(payload.get("cwe_severity", 5.0)),
                affected_service=affected_service,
                endpoint_id=endpoint_id,
                commit_sha=str(payload.get("commit_sha", "")),
                target_snapshot_id=target_snapshot_id,
                exposure_tier=exposure_tier,
                trust_ring=trust_ring,
                data_sensitivity=sensitivities,
                affected_package=affected_package,
                affected_version=affected_version,
                affected_repos=[str(r) for r in payload.get("affected_repos", [])],
                dependency_in_use=(
                    bool(payload["dependency_in_use"])
                    if payload.get("dependency_in_use") is not None
                    else None
                ),
                enrichment_status=enrichment_status,
                reachability_verdict=reachability_verdict,
                repro_status=repro_status,
            ),
        ).with_computed_hash()
        return [fact], {"vulnerability_id": node_id, "deduplicated": False}
