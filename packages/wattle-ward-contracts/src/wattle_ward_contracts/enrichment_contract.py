"""Reusable contract test suite for EnrichmentProvider plugins."""

from __future__ import annotations

from wattle_ward_core.domain.enrichment import EnrichmentRequest
from wattle_ward_core.ports.enrichment import EnrichmentProvider, RepoInspector


class EnrichmentProviderContractSuite:
    """Subclass and provide an `enrichment_provider` fixture implementing EnrichmentProvider."""

    async def test_enrichment_provider_contract(
        self, enrichment_provider: EnrichmentProvider
    ) -> None:
        assert enrichment_provider.provider_id
        assert len(enrichment_provider.supported_sources) >= 1
        sample_source = next(iter(enrichment_provider.supported_sources))
        req = EnrichmentRequest(
            vulnerability={
                "node_id": "vuln:test",
                "source_type": sample_source.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:payments",
                "affected_package": "payments-parser",
                "affected_version": "1.2.0",
            },
            endpoints=[{"path": "/v2/webhooks", "method": "POST", "ingress": "internet_facing"}],
            deployments=[{"service_id": "svc:payments", "version_tag": "1.2.0"}],
        )
        res = await enrichment_provider.enrich(req)
        assert res.provider_id == enrichment_provider.provider_id
        assert 0.0 <= res.confidence <= 1.0


class RepoInspectorContractSuite:
    """Subclass and provide a `repo_inspector` fixture pre-populated with at least 1 sample repo."""

    async def test_repo_inspector_contract(self, repo_inspector: RepoInspector) -> None:
        repos = await repo_inspector.list_repositories()
        assert len(repos) >= 1
        matches = await repo_inspector.find_dependency_in_repos("pyyaml")
        assert isinstance(matches, list)
        if matches:
            usages = await repo_inspector.find_symbol_usages(
                matches[0].repo_id, "pyyaml", symbols=["load"]
            )
            assert isinstance(usages, list)
