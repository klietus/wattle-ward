"""OSVLiveEnrichmentProvider — live advisory enrichment against Google OSV API (api.osv.dev)."""

from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field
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


class OSVProviderConfig(BaseModel):
    """Configuration for live OSV.dev advisory queries (no API key required)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    base_url: str = "https://api.osv.dev"
    timeout_s: float = Field(default=5.0, ge=0.1, le=60.0)


def _extract_severity_score(advisory: dict[str, Any]) -> float | None:
    db_specific = advisory.get("database_specific")
    if isinstance(db_specific, dict):
        sev_label = str(db_specific.get("severity", "")).upper()
        label_map = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
        if sev_label in label_map:
            return label_map[sev_label]
    for entry in advisory.get("severity", []):
        if isinstance(entry, dict):
            score_raw = str(entry.get("score", ""))
            try:
                val = float(score_raw)
                if 0.0 <= val <= 10.0:
                    return val
            except ValueError:
                # CVSS vector string — fall back to heuristic if base score not numeric
                if "AV:N" in score_raw and ("C:H" in score_raw or "I:H" in score_raw):
                    return 8.5
    return None


class OSVLiveEnrichmentProvider:
    """Live EnrichmentProvider querying OSV.dev for CVE/GHSA/package advisories & affected symbols."""

    def __init__(
        self,
        config: OSVProviderConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or OSVProviderConfig()
        self._transport = transport

    @property
    def provider_id(self) -> str:
        return "osv_live"

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]:
        return frozenset({VulnerabilitySourceType.CVE, VulnerabilitySourceType.SCA})

    async def _fetch_advisory(
        self,
        *,
        cve_id: str | None,
        package_name: str | None,
        version: str | None,
        ecosystem: str | None,
    ) -> dict[str, Any] | None:
        base = self._config.base_url.rstrip("/")
        async with httpx.AsyncClient(
            timeout=self._config.timeout_s,
            transport=self._transport,
        ) as client:
            if cve_id:
                resp = await client.get(f"{base}/v1/vulns/{cve_id}")
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        return data

            if package_name:
                query_body: dict[str, Any] = {"package": {"name": package_name}}
                if ecosystem:
                    query_body["package"]["ecosystem"] = ecosystem
                if version:
                    query_body["version"] = version
                resp = await client.post(f"{base}/v1/query", json=query_body)
                if resp.status_code == 200:
                    payload = resp.json()
                    vulns = payload.get("vulns", []) if isinstance(payload, dict) else []
                    if vulns and isinstance(vulns[0], dict):
                        return vulns[0]
        return None

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        vuln = request.vulnerability
        cve_id = str(vuln.get("cve_id") or "") or None
        pkg = str(vuln.get("affected_package") or "") or None
        ver = str(vuln.get("affected_version") or "") or None
        eco = str(vuln.get("affected_ecosystem") or "") or None

        try:
            advisory = await self._fetch_advisory(
                cve_id=cve_id,
                package_name=pkg,
                version=ver,
                ecosystem=eco,
            )
        except httpx.HTTPError as exc:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.FAILED,
                cve_id=cve_id,
                notes=f"osv_http_error:{type(exc).__name__}:{exc}",
                confidence=0.0,
            )

        if advisory is None:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.FAILED,
                cve_id=cve_id,
                affected_package=pkg,
                notes=f"osv_advisory_not_found(cve={cve_id}, package={pkg})",
                confidence=0.2,
            )

        osv_id = str(advisory.get("id", cve_id or "OSV-UNKNOWN"))
        aliases = [str(a) for a in advisory.get("aliases", [])]
        resolved_cve = cve_id or next((a for a in aliases if a.startswith("CVE-")), None)

        db_spec = advisory.get("database_specific")
        cwe_ids = (
            [str(c) for c in db_spec.get("cwe_ids", [])]
            if isinstance(db_spec, dict) and isinstance(db_spec.get("cwe_ids"), list)
            else []
        )
        cwe_id = cwe_ids[0] if cwe_ids else (str(vuln["cwe_id"]) if vuln.get("cwe_id") else None)
        sev_score = _extract_severity_score(advisory)

        affected_pkg = pkg
        affected_eco = eco
        affected_versions: list[str] = []
        patched_versions: list[str] = []
        affected_symbols: list[str] = []

        for aff in advisory.get("affected", []):
            if not isinstance(aff, dict):
                continue
            pkg_info = aff.get("package")
            if isinstance(pkg_info, dict):
                if not affected_pkg and pkg_info.get("name"):
                    affected_pkg = str(pkg_info["name"])
                if not affected_eco and pkg_info.get("ecosystem"):
                    affected_eco = str(pkg_info["ecosystem"])
            for v in aff.get("versions", []):
                if str(v) not in affected_versions:
                    affected_versions.append(str(v))
            for rng in aff.get("ranges", []):
                if not isinstance(rng, dict):
                    continue
                for evt in rng.get("events", []):
                    if isinstance(evt, dict) and "fixed" in evt:
                        fixed_v = str(evt["fixed"])
                        if fixed_v not in patched_versions:
                            patched_versions.append(fixed_v)
            eco_spec = aff.get("ecosystem_specific")
            if isinstance(eco_spec, dict):
                for imp in eco_spec.get("imports", []):
                    if isinstance(imp, dict):
                        for sym in imp.get("symbols", []):
                            sym_s = str(sym)
                            if sym_s not in affected_symbols:
                                affected_symbols.append(sym_s)
                for sym in eco_spec.get("symbols", []):
                    sym_s = str(sym)
                    if sym_s not in affected_symbols:
                        affected_symbols.append(sym_s)

        references: list[EvidenceSourceRef] = [
            EvidenceSourceRef(
                source_name="osv.dev",
                reference_uri=f"https://osv.dev/vulnerability/{osv_id}",
            )
        ]
        for ref in advisory.get("references", [])[:5]:
            if isinstance(ref, dict) and ref.get("url"):
                references.append(
                    EvidenceSourceRef(
                        source_name=str(ref.get("type", "advisory")).lower(),
                        reference_uri=str(ref["url"]),
                    )
                )

        if ver and ver in patched_versions:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.NOT_APPLICABLE,
                cve_id=resolved_cve,
                cwe_id=cwe_id,
                cwe_severity=sev_score,
                affected_package=affected_pkg,
                affected_ecosystem=affected_eco,
                affected_versions=affected_versions,
                patched_versions=patched_versions,
                affected_symbols=affected_symbols,
                reachability_verdict=ReachabilityVerdict.UNREACHABLE,
                evidence_sources=references,
                raw_evidence={"osv_id": osv_id, "advisory": advisory},
                confidence=0.97,
                notes=f"Installed version '{ver}' is already patched ({patched_versions})",
            )

        target_route = "/"
        if request.endpoints:
            ep = request.endpoints[0]
            target_route = f"{ep.get('method', 'POST')} {ep.get('path', '/')}"

        hypothesis = ReproHypothesis(
            target_route=target_route,
            preconditions=[
                f"package:{affected_pkg or 'unknown'}",
                *(f"symbol:{s}" for s in affected_symbols[:3]),
            ],
            candidate_payload=f"osv_probe:{osv_id}",
            expected_assertion_type=OracleAssertionType.REGEX_MATCH,
            expected_value="VULN_TRIGGERED",
            confidence=0.88,
        )
        return EnrichmentResult(
            provider_id=self.provider_id,
            status=EnrichmentStatus.VALIDATED,
            cve_id=resolved_cve,
            cwe_id=cwe_id,
            cwe_severity=sev_score,
            cvss_score=sev_score,
            affected_package=affected_pkg,
            affected_ecosystem=affected_eco,
            affected_versions=affected_versions,
            patched_versions=patched_versions,
            affected_symbols=affected_symbols,
            reachability_verdict=ReachabilityVerdict.UNKNOWN,
            repro_hypotheses=[hypothesis],
            evidence_sources=references,
            raw_evidence={"osv_id": osv_id, "advisory": advisory},
            confidence=0.92,
            notes=f"Live OSV advisory '{osv_id}' validated for package '{affected_pkg}'",
        )
