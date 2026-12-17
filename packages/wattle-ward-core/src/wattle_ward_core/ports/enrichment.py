"""EnrichmentProvider & RepoInspector port interfaces for live CVE and code reachability enrichment."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.enrichment import (
    CodeUsageLocation,
    EnrichmentRequest,
    EnrichmentResult,
    RepoDependencyMatch,
)
from wattle_ward_core.domain.enums import VulnerabilitySourceType


@runtime_checkable
class EnrichmentProvider(Protocol):
    """Unprivileged research/enrichment provider returning typed proposals and raw evidence."""

    @property
    def provider_id(self) -> str: ...

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]: ...

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult: ...


@runtime_checkable
class RepoInspector(Protocol):
    """Port for scanning repositories to answer 'which repos have dependency X' and 'is it in use'."""

    async def list_repositories(self) -> list[str]: ...

    async def find_dependency_in_repos(
        self,
        package_name: str,
        *,
        ecosystem: str | None = None,
    ) -> list[RepoDependencyMatch]: ...

    async def find_symbol_usages(
        self,
        repo_id: str,
        package_name: str,
        *,
        symbols: list[str] | None = None,
    ) -> list[CodeUsageLocation]: ...
