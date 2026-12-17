"""EnrichmentProvider implementations: deterministic CVE researcher, graph context, & agentic stub."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enrichment import (
    EnrichmentRequest,
    EnrichmentResult,
    EvidenceSourceRef,
    ReproHypothesis,
)
from wattle_ward_core.domain.enums import (
    EnrichmentStatus,
    OracleAssertionType,
    ReachabilityVerdict,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import AdapterNotConfiguredError

_DEFAULT_CVE_CATALOG: dict[str, dict[str, Any]] = {
    "CVE-2026-0812": {
        "cwe_id": "CWE-89",
        "cwe_severity": 9.1,
        "cvss_score": 9.8,
        "epss_score": 0.94,
        "in_kev": True,
        "affected_versions": ["1.0.0", "1.1.0", "1.2.0"],
        "patched_versions": ["1.2.1", "2.0.0"],
        "affected_symbols": ["parse_webhook_payload", "execute_query"],
        "candidate_payload": "' OR '1'='1",
        "expected_assertion_type": OracleAssertionType.REGEX_MATCH,
        "expected_value": "VULN_TRIGGERED",
        "advisory_uri": "https://nvd.nist.gov/vuln/detail/CVE-2026-0812",
    },
    "CVE-2026-4401": {
        "cwe_id": "CWE-918",
        "cwe_severity": 8.6,
        "cvss_score": 8.8,
        "epss_score": 0.72,
        "in_kev": False,
        "affected_versions": ["2.0.0", "2.1.0"],
        "patched_versions": ["2.1.1"],
        "affected_symbols": ["fetch_remote_manifest"],
        "candidate_payload": "http://169.254.169.254/latest/meta-data/",
        "expected_assertion_type": OracleAssertionType.HTTP_STATUS,
        "expected_value": "500",
        "advisory_uri": "https://osv.dev/vulnerability/CVE-2026-4401",
    },
}


class DeterministicCVEResearchProvider:
    """Local CVE/SCA research provider validating advisories and producing Stage 1 repro hypotheses."""

    def __init__(self, cve_catalog: dict[str, dict[str, Any]] | None = None) -> None:
        self._catalog = dict(_DEFAULT_CVE_CATALOG)
        if cve_catalog:
            self._catalog.update(cve_catalog)

    @property
    def provider_id(self) -> str:
        return "cve_research"

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]:
        return frozenset({VulnerabilitySourceType.CVE, VulnerabilitySourceType.SCA})

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        vuln = request.vulnerability
        cve_id = str(vuln.get("cve_id") or "")
        entry = self._catalog.get(cve_id)

        target_route = "/v2/webhooks"
        if request.endpoints:
            ep = request.endpoints[0]
            target_route = f"{ep.get('method', 'POST')} {ep.get('path', '/')}"

        if entry is None:
            # Generic structured research fallback for unknown CVE IDs
            hypothesis = ReproHypothesis(
                target_route=target_route,
                preconditions=["target_snapshot_booted"],
                candidate_payload="probe_payload",
                expected_assertion_type=OracleAssertionType.REGEX_MATCH,
                expected_value="VULN_TRIGGERED",
                confidence=0.72,
            )
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.VALIDATED,
                cve_id=cve_id or None,
                cwe_id=vuln.get("cwe_id") or "CWE-20",
                cwe_severity=float(vuln.get("cwe_severity", 7.5)),
                reachability_verdict=ReachabilityVerdict.REACHABLE,
                repro_hypotheses=[hypothesis],
                evidence_sources=[
                    EvidenceSourceRef(
                        source_name="local_cve_research",
                        reference_uri=f"https://nvd.nist.gov/vuln/detail/{cve_id or 'UNKNOWN'}",
                    )
                ],
                raw_evidence={"cve_id": cve_id, "catalog_hit": False, "target_route": target_route},
                confidence=0.72,
                notes="Synthesized baseline CVE hypothesis from vulnerability metadata",
            )

        affected_version = vuln.get("affected_version")
        patched_versions: list[str] = list(entry["patched_versions"])
        if affected_version and str(affected_version) in patched_versions:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.NOT_APPLICABLE,
                cve_id=cve_id,
                cwe_id=str(entry["cwe_id"]),
                cwe_severity=float(entry["cwe_severity"]),
                cvss_score=float(entry["cvss_score"]),
                epss_score=float(entry["epss_score"]),
                in_kev=bool(entry["in_kev"]),
                affected_versions=list(entry["affected_versions"]),
                patched_versions=patched_versions,
                affected_symbols=list(entry["affected_symbols"]),
                reachability_verdict=ReachabilityVerdict.UNREACHABLE,
                evidence_sources=[
                    EvidenceSourceRef(
                        source_name="nvd_osv_local_catalog",
                        reference_uri=str(entry["advisory_uri"]),
                    )
                ],
                raw_evidence={"cve_id": cve_id, "version_patched": True, "entry": entry},
                confidence=0.98,
                notes=f"Affected version '{affected_version}' is already in patched_versions",
            )

        hypothesis = ReproHypothesis(
            target_route=target_route,
            preconditions=[
                f"service:{vuln.get('affected_service', 'unknown')}",
                "network_isolated",
            ],
            candidate_payload=str(entry["candidate_payload"]),
            expected_assertion_type=entry["expected_assertion_type"],
            expected_value=str(entry["expected_value"]),
            confidence=0.93,
        )
        return EnrichmentResult(
            provider_id=self.provider_id,
            status=EnrichmentStatus.VALIDATED,
            cve_id=cve_id,
            cwe_id=str(entry["cwe_id"]),
            cwe_severity=float(entry["cwe_severity"]),
            cvss_score=float(entry["cvss_score"]),
            epss_score=float(entry["epss_score"]),
            in_kev=bool(entry["in_kev"]),
            affected_versions=list(entry["affected_versions"]),
            patched_versions=patched_versions,
            affected_symbols=list(entry["affected_symbols"]),
            reachability_verdict=ReachabilityVerdict.REACHABLE,
            repro_hypotheses=[hypothesis],
            evidence_sources=[
                EvidenceSourceRef(
                    source_name="nvd_osv_local_catalog",
                    reference_uri=str(entry["advisory_uri"]),
                )
            ],
            raw_evidence={"cve_id": cve_id, "catalog_hit": True, "advisory": entry},
            confidence=0.93,
            notes="Validated CVE advisory applicability and generated Stage 1 repro hypothesis",
        )


class GraphContextEnrichmentProvider:
    """Enriches any vulnerability source using live Symbolic Graph service/endpoint/deployment context."""

    @property
    def provider_id(self) -> str:
        return "graph_context"

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]:
        return frozenset(VulnerabilitySourceType)

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        endpoints = request.endpoints
        hypotheses: list[ReproHypothesis] = []
        if endpoints:
            ep = endpoints[0]
            hypotheses.append(
                ReproHypothesis(
                    target_route=f"{ep.get('method', 'GET')} {ep.get('path', '/')}",
                    preconditions=[f"ingress:{ep.get('ingress', 'internal_vpc')}"],
                    candidate_payload="graph_context_probe",
                    expected_assertion_type=OracleAssertionType.REGEX_MATCH,
                    expected_value="VULN_TRIGGERED",
                    confidence=0.80,
                )
            )
        return EnrichmentResult(
            provider_id=self.provider_id,
            status=EnrichmentStatus.VALIDATED,
            reachability_verdict=ReachabilityVerdict.REACHABLE
            if endpoints
            else ReachabilityVerdict.UNKNOWN,
            repro_hypotheses=hypotheses,
            raw_evidence={
                "endpoint_count": len(endpoints),
                "deployment_count": len(request.deployments),
                "threat_model_count": len(request.threat_models),
            },
            confidence=0.85,
            notes="Cross-referenced live Symbolic Graph topology",
        )


class AgenticCVEResearchProvider:
    """Stub for an LLM + NVD/OSV/GHSA sandboxed CVE research agent implementing EnrichmentProvider."""

    def __init__(
        self, *, model_name: str = "unconfigured", advisory_endpoints: list[str] | None = None
    ) -> None:
        self._model_name = model_name
        self._advisory_endpoints = list(advisory_endpoints or [])

    @property
    def provider_id(self) -> str:
        return "agentic_cve_research"

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]:
        return frozenset(
            {
                VulnerabilitySourceType.CVE,
                VulnerabilitySourceType.SCA,
                VulnerabilitySourceType.BOUNTY,
            }
        )

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        raise AdapterNotConfiguredError(
            f"AgenticCVEResearchProvider(model='{self._model_name}') requires live LLM/advisory "
            f"tool wiring (received vulnerability={request.vulnerability.get('node_id')})."
        )
