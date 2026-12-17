"""BaseWatcher — idempotent base class for narrow deterministic graph watchers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from wattle_ward_core.domain.enums import MutatorPrincipal
from wattle_ward_core.services.graph_service import SymbolicGraphService


class BaseWatcher(ABC):
    """Scoped deterministic watcher with external delivery deduplication."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        source_name: str,
        mutator: MutatorPrincipal,
    ) -> None:
        self._graph = graph_service
        self._source_name = source_name
        self._mutator = mutator

    @property
    def source_name(self) -> str:
        return self._source_name

    @property
    def mutator(self) -> MutatorPrincipal:
        return self._mutator

    async def process_event(
        self,
        *,
        external_delivery_id: str,
        payload: dict[str, Any],
        already_deduped: bool = False,
    ) -> dict[str, Any]:
        """Deduplicate external delivery unless already gated, then execute deterministic handler."""
        if not already_deduped:
            is_new = await self._graph.ledger.record_webhook_delivery(
                self._source_name, external_delivery_id
            )
            if not is_new:
                return {"status": "duplicate_ignored", "delivery_id": external_delivery_id}
        return await self.handle(payload)

    @abstractmethod
    async def handle(self, payload: dict[str, Any]) -> dict[str, Any]: ...
