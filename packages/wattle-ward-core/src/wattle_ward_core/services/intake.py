"""VulnerabilityIntakeService — heterogeneous alert normalization and structural deduplication."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import uuid6

from wattle_ward_core.domain.canonical import sha256_canonical
from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EdgeType,
    EnrichmentStatus,
    ExposureTier,
    MutatorPrincipal,
    NodeType,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.services.graph_service import SymbolicGraphService


@dataclass(frozen=True)
class IntakeResult:
    """Outcome of ingesting an alert into the Symbolic Graph."""

    vulnerability: VulnerabilityNode
    deduplicated: bool
    matched_existing_id: str | None = None


class VulnerabilityIntakeService:
    """Normalizes heterogeneous scanner/CVE/bounty findings with structural deduplication."""

    def __init__(self, graph_service: SymbolicGraphService) -> None:
        self._graph = graph_service

    def compute_dedup_fingerprint(
        self,
        *,
        affected_service: str,
        target_endpoint_id: str | None,
        cve_id: str | None,
        cwe_id: str | None,
        affected_package: str | None = None,
    ) -> str:
        return sha256_canonical(
            {
                "affected_service": affected_service.strip().lower(),
                "target_endpoint_id": (target_endpoint_id or "").strip().lower(),
                "cve_id": (cve_id or "").strip().upper(),
                "cwe_id": (cwe_id or "").strip().upper(),
                "affected_package": (affected_package or "").strip().lower(),
            }
        )

    async def ingest_finding(self, payload: dict[str, Any]) -> IntakeResult:
        """Deduplicate against existing VulnerabilityNodes or mint a new UUIDv7 finding."""
        affected_service = str(payload.get("affected_service", ""))
        target_endpoint_id = payload.get("endpoint_id")
        cve_id = payload.get("cve_id")
        cwe_id = payload.get("cwe_id")
        affected_package = payload.get("affected_package")
        external_id = payload.get("external_id")

        fingerprint = self.compute_dedup_fingerprint(
            affected_service=affected_service,
            target_endpoint_id=str(target_endpoint_id) if target_endpoint_id else None,
            cve_id=str(cve_id) if cve_id else None,
            cwe_id=str(cwe_id) if cwe_id else None,
            affected_package=str(affected_package) if affected_package else None,
        )

        # Structural deduplication against live Symbolic Graph
        existing_vulns = await self._graph.list_nodes(NodeType.VULNERABILITY)
        for node in existing_vulns:
            if not isinstance(node, VulnerabilityNode):
                continue
            if node.dedup_fingerprint == fingerprint or (
                external_id and node.external_id == external_id
            ):
                return IntakeResult(
                    vulnerability=node,
                    deduplicated=True,
                    matched_existing_id=node.node_id,
                )

        canonical_id = str(uuid6.uuid7())
        node_id = str(payload.get("node_id") or f"vuln:{external_id or canonical_id[:12]}")
        source_type = VulnerabilitySourceType(
            payload.get("source_type", VulnerabilitySourceType.SAST)
        )
        exposure_tier = ExposureTier(payload.get("exposure_tier", ExposureTier.INTERNAL_VPC))
        trust_ring = TrustRing(payload.get("trust_ring", TrustRing.RING_2))
        sensitivities = [DataSensitivity(s) for s in payload.get("data_sensitivity", [])]

        vuln = VulnerabilityNode(
            node_id=node_id,
            canonical_id=canonical_id,
            external_id=str(external_id) if external_id else None,
            source_type=source_type,
            cve_id=str(cve_id) if cve_id else None,
            cwe_id=str(cwe_id) if cwe_id else None,
            cwe_severity=float(payload.get("cwe_severity", 5.0)),
            affected_service=affected_service,
            commit_sha=str(payload.get("commit_sha", "")),
            target_snapshot_id=str(
                payload.get("target_snapshot_id", f"snap:{affected_service}:latest")
            ),
            dedup_fingerprint=fingerprint,
            enrichment_status=EnrichmentStatus.PENDING,
            exposure_tier=exposure_tier,
            trust_ring=trust_ring,
            data_sensitivity=sensitivities,
            affected_package=str(affected_package) if affected_package else None,
            affected_version=str(payload["affected_version"])
            if payload.get("affected_version")
            else None,
        )

        saved, _ = await self._graph.commit_node(vuln, mutator=MutatorPrincipal.INTAKE_AGENT)

        if target_endpoint_id and await self._graph.get_node(str(target_endpoint_id)) is not None:
            await self._graph.commit_edge(
                edge_type=EdgeType.AFFECTS,
                source_id=saved.node_id,
                target_id=str(target_endpoint_id),
                mutator=MutatorPrincipal.INTAKE_AGENT,
            )
        elif affected_service and await self._graph.get_node(affected_service) is not None:
            await self._graph.commit_edge(
                edge_type=EdgeType.AFFECTS,
                source_id=saved.node_id,
                target_id=affected_service,
                mutator=MutatorPrincipal.INTAKE_AGENT,
            )

        return IntakeResult(vulnerability=saved, deduplicated=False)
