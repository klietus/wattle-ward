"""ProviderRegistry — entry-point discovery for infrastructure adapters and enrichment providers."""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any, Protocol, runtime_checkable

from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import EnrichmentProvider
from wattle_ward_core.ports.execution import (
    DefenseAgent,
    RemediationAgent,
    SandboxRunner,
    SynthesisAgent,
    TrafficReplayEngine,
)
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.security import EdgeEnforcer, KeyVerifier

ADAPTER_ENTRY_POINT_GROUP = "wattle_ward.adapters"
ENRICHMENT_ENTRY_POINT_GROUP = "wattle_ward.enrichment_providers"


@runtime_checkable
class AdapterProvider(Protocol):
    """Factory protocol implemented by local, AWS, GCP, and custom adapter packages."""

    provider_name: str

    def build_graph_store(self, config: dict[str, Any]) -> GraphStore: ...
    def build_ledger_store(self, config: dict[str, Any]) -> LedgerStore: ...
    def build_gate_state_store(self, config: dict[str, Any]) -> GateStateStore: ...
    def build_artifact_store(self, config: dict[str, Any]) -> ArtifactStore: ...
    def build_event_bus(self, config: dict[str, Any], ledger: LedgerStore) -> EventBus: ...
    def build_sandbox_runner(self, config: dict[str, Any]) -> SandboxRunner: ...
    def build_key_verifier(self, config: dict[str, Any]) -> KeyVerifier: ...
    def build_edge_enforcer(self, config: dict[str, Any]) -> EdgeEnforcer: ...


class ProviderRegistry:
    """Discovers adapter and enrichment provider plugins via standard Python entry_points."""

    def __init__(self, *, autodiscover: bool = True) -> None:
        self._adapters: dict[str, Any] = {}
        self._enrichment_factories: dict[str, Any] = {}
        if autodiscover:
            self.discover()

    def discover(self) -> None:
        for ep in entry_points(group=ADAPTER_ENTRY_POINT_GROUP):
            if ep.name not in self._adapters:
                cls_or_obj = ep.load()
                self._adapters[ep.name] = (
                    cls_or_obj() if isinstance(cls_or_obj, type) else cls_or_obj
                )

        for ep in entry_points(group=ENRICHMENT_ENTRY_POINT_GROUP):
            if ep.name not in self._enrichment_factories:
                self._enrichment_factories[ep.name] = ep.load()

    def register_adapter_provider(self, name: str, provider: Any) -> None:
        self._adapters[name] = provider

    def register_enrichment_provider(self, name: str, factory: Any) -> None:
        self._enrichment_factories[name] = factory

    def list_adapter_providers(self) -> list[str]:
        return sorted(self._adapters.keys())

    def list_enrichment_providers(self) -> list[str]:
        return sorted(self._enrichment_factories.keys())

    def get_adapter_provider(self, name: str) -> Any:
        if name not in self._adapters:
            available = ", ".join(self.list_adapter_providers()) or "(none)"
            raise KeyError(
                f"Adapter provider '{name}' is not installed/registered. Available: {available}"
            )
        return self._adapters[name]

    def build_enrichment_providers(self, names: list[str]) -> list[EnrichmentProvider]:
        providers: list[EnrichmentProvider] = []
        for name in names:
            if name not in self._enrichment_factories:
                raise KeyError(
                    f"Enrichment provider '{name}' is not installed/registered. "
                    f"Available: {', '.join(self.list_enrichment_providers()) or '(none)'}"
                )
            factory = self._enrichment_factories[name]
            instance = factory() if callable(factory) else factory
            providers.append(instance)
        return providers

    def build_decision_model(
        self, provider_name: str, config: dict[str, Any]
    ) -> CalibratedDecisionModel:
        provider = self.get_adapter_provider(provider_name)
        model: CalibratedDecisionModel = provider.build_decision_model(config)
        return model

    def build_agents_and_replay(
        self, provider_name: str, config: dict[str, Any]
    ) -> tuple[SynthesisAgent, DefenseAgent, RemediationAgent, TrafficReplayEngine]:
        provider = self.get_adapter_provider(provider_name)
        return (
            provider.build_synthesis_agent(config),
            provider.build_defense_agent(config),
            provider.build_remediation_agent(config),
            provider.build_replay_engine(config),
        )
