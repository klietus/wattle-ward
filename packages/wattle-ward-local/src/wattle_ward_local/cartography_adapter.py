"""Cartography Neo4j HTTP adapter — CartographyPollingWatcher & CartographyEnrichmentProvider."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

import httpx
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
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.watchers.cartography import (
    CARTOGRAPHY_CYPHER_QUERIES,
    normalize_cartography_snapshot,
)


@dataclass(frozen=True)
class CartographyConfig:
    """Read-only Neo4j HTTP Query API configuration for an external Cartography asset graph."""

    neo4j_url: str = ""
    database: str = "neo4j"
    username: str | None = None
    password: str | None = None
    bearer_token: str | None = None
    timeout_s: float = 10.0
    poll_interval_seconds: float = 120.0
    verify_ssl: bool = True


class Neo4jCypherHTTPClient:
    """Minimal read-only Neo4j HTTP Transactional Cypher client using httpx (zero extra deps)."""

    def __init__(
        self,
        config: CartographyConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    @property
    def configured(self) -> bool:
        return bool(self._config.neo4j_url.strip())

    def _endpoint(self) -> str:
        base = self._config.neo4j_url.rstrip("/")
        return f"{base}/db/{self._config.database}/tx/commit"

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self._config.bearer_token:
            headers["Authorization"] = f"Bearer {self._config.bearer_token}"
        elif self._config.username is not None:
            raw = f"{self._config.username}:{self._config.password or ''}".encode()
            encoded = base64.b64encode(raw).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
        return headers

    async def query(
        self,
        statement: str,
        *,
        parameters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a single read-only Cypher statement and return rows as dicts."""
        if not self.configured:
            return []
        body = {
            "statements": [
                {
                    "statement": statement,
                    "parameters": parameters or {},
                    "resultDataContents": ["row"],
                }
            ]
        }
        async with httpx.AsyncClient(
            timeout=self._config.timeout_s,
            verify=self._config.verify_ssl,
            transport=self._transport,
        ) as client:
            resp = await client.post(self._endpoint(), headers=self._headers(), json=body)
            if resp.status_code != 200:
                return []
            payload = resp.json()
            if not isinstance(payload, dict) or payload.get("errors"):
                return []
            results = payload.get("results") or []
            if not results or not isinstance(results[0], dict):
                return []
            columns = [str(c) for c in (results[0].get("columns") or [])]
            rows: list[dict[str, Any]] = []
            for entry in results[0].get("data") or []:
                if not isinstance(entry, dict):
                    continue
                vals = entry.get("row") or []
                if isinstance(vals, list) and len(vals) == len(columns):
                    rows.append(dict(zip(columns, vals, strict=True)))
            return rows


class CartographyPollingWatcher:
    """Zero-touch PollingWatcher incrementally syncing Cartography Neo4j updates into FactQueue.

    Maintains a monotonic `last_update_tag` watermark so each poll only pulls newly updated
    Cartography nodes/edges while leaving Neo4j strictly untouched (read-only).
    """

    def __init__(
        self,
        config: CartographyConfig,
        *,
        client: Neo4jCypherHTTPClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        initial_update_tag: int = 0,
    ) -> None:
        self._config = config
        self._client = client or Neo4jCypherHTTPClient(config, transport=transport)
        self._last_update_tag = initial_update_tag

    @property
    def watcher_id(self) -> str:
        return "cartography_topology"

    @property
    def default_interval_seconds(self) -> float:
        return self._config.poll_interval_seconds

    @property
    def last_update_tag(self) -> int:
        return self._last_update_tag

    async def poll(self) -> list[FactEnvelope]:
        if not self._client.configured:
            return []
        params = {"since_update_tag": self._last_update_tag}
        snapshot: dict[str, list[dict[str, Any]]] = {}
        max_tag = self._last_update_tag

        for key in (
            "environments",
            "services",
            "ownership_updates",
            "deployments",
            "endpoints",
            "vulnerabilities",
        ):
            rows = await self._client.query(CARTOGRAPHY_CYPHER_QUERIES[key], parameters=params)
            snapshot[key] = rows
            for row in rows:
                raw_tag = row.get("lastupdated")
                if isinstance(raw_tag, (int, float)) and int(raw_tag) > max_tag:
                    max_tag = int(raw_tag)

        facts = normalize_cartography_snapshot(snapshot)
        if max_tag > self._last_update_tag:
            self._last_update_tag = max_tag
        return facts


class CartographyEnrichmentProvider:
    """Unprivileged EnrichmentProvider querying Cartography for live internet & IAM/data paths.

    Answers: 'Is this service exposed to the internet via ALB/Ingress/API Gateway, and can its
    IAM role reach sensitive data stores (S3/GCS/RDS/Secrets)?' Emits typed proposals & CAS
    evidence without directly mutating the Symbolic Graph.
    """

    def __init__(
        self,
        config: CartographyConfig | None = None,
        *,
        client: Neo4jCypherHTTPClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or CartographyConfig()
        self._client = client or Neo4jCypherHTTPClient(self._config, transport=transport)

    @property
    def provider_id(self) -> str:
        return "cartography_cloud_context"

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]:
        return frozenset(VulnerabilitySourceType)

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        vuln = request.vulnerability
        cve_id = str(vuln.get("cve_id") or "") or None
        affected_service = str(vuln.get("affected_service") or "").strip()
        short_service = affected_service.removeprefix("svc:")

        if not self._client.configured or not short_service:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.VALIDATED,
                cve_id=cve_id,
                reachability_verdict=ReachabilityVerdict.UNKNOWN,
                raw_evidence={"cartography_configured": self._client.configured},
                confidence=0.4,
                notes="Cartography Neo4j endpoint not configured or service unspecified.",
            )

        try:
            rows = await self._client.query(
                CARTOGRAPHY_CYPHER_QUERIES["service_blast_radius_context"],
                parameters={
                    "service_id": affected_service,
                    "service_name": short_service,
                    "service_suffix": f"/{short_service}",
                },
            )
        except Exception as exc:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.VALIDATED,
                cve_id=cve_id,
                reachability_verdict=ReachabilityVerdict.UNKNOWN,
                raw_evidence={"error": f"{type(exc).__name__}: {exc}"},
                confidence=0.3,
                notes="Cartography query failed; falling back gracefully.",
            )

        exposed_endpoints: list[dict[str, Any]] = []
        sensitive_data_paths: list[dict[str, Any]] = []
        for row in rows:
            for ep in row.get("endpoints") or []:
                if (
                    isinstance(ep, dict)
                    and (ep.get("id") or ep.get("dnsname"))
                    and ep.get("exposed_internet")
                ):
                    exposed_endpoints.append(ep)
            for dp in row.get("data_paths") or []:
                if isinstance(dp, dict) and dp.get("resource"):
                    sensitive_data_paths.append(dp)

        hypotheses: list[ReproHypothesis] = []
        for ep in exposed_endpoints[:5]:
            path = str(ep.get("path") or "/")
            dns = str(ep.get("dnsname") or "")
            preconditions = [f"cartography_exposed_endpoint:{dns or ep.get('id')}"]
            if sensitive_data_paths:
                preconditions.append(
                    f"iam_data_paths:{len(sensitive_data_paths)}_cloud_datastores_reachable"
                )
            hypotheses.append(
                ReproHypothesis(
                    target_route=path,
                    preconditions=preconditions,
                    candidate_payload=f"probe:{cve_id or short_service}",
                    expected_assertion_type=OracleAssertionType.HTTP_STATUS,
                    expected_value="500",
                    confidence=0.85 if sensitive_data_paths else 0.78,
                )
            )

        if exposed_endpoints:
            verdict = ReachabilityVerdict.REACHABLE
            confidence = 0.9 if sensitive_data_paths else 0.82
        elif rows:
            verdict = ReachabilityVerdict.UNKNOWN
            confidence = 0.7
        else:
            verdict = ReachabilityVerdict.UNKNOWN
            confidence = 0.5

        ref_uri = (
            f"{self._config.neo4j_url.rstrip('/')}/db/{self._config.database}"
            f"#service={short_service}"
        )
        return EnrichmentResult(
            provider_id=self.provider_id,
            status=EnrichmentStatus.VALIDATED,
            cve_id=cve_id,
            reachability_verdict=verdict,
            repro_hypotheses=hypotheses,
            evidence_sources=[
                EvidenceSourceRef(
                    source_name="cartography_neo4j",
                    reference_uri=ref_uri,
                )
            ],
            raw_evidence={
                "service_id": affected_service,
                "matched_rows": len(rows),
                "exposed_endpoints": exposed_endpoints,
                "sensitive_data_paths": sensitive_data_paths,
            },
            confidence=confidence,
            notes=(
                f"Cartography found {len(exposed_endpoints)} internet-exposed endpoint(s) and "
                f"{len(sensitive_data_paths)} IAM-reachable cloud data store(s) for {affected_service}."
            ),
        )
