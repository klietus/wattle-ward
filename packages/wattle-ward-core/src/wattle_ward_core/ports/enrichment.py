"""EnrichmentProvider port interface for pluggable CVE/SAST/bounty/topology enrichment."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.enrichment import EnrichmentRequest, EnrichmentResult
from wattle_ward_core.domain.enums import VulnerabilitySourceType


@runtime_checkable
class EnrichmentProvider(Protocol):
    """Unprivileged research/enrichment provider returning typed proposals and raw evidence."""

    @property
    def provider_id(self) -> str: ...

    @property
    def supported_sources(self) -> frozenset[VulnerabilitySourceType]: ...

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult: ...
