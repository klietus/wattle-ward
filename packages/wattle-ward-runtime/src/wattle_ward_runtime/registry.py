"""ProviderRegistry — entry-point discovery for infrastructure adapters and enrichment providers."""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any, Protocol, runtime_checkable

from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.auth import OAuthTokenVerifier, SystemTokenService
from wattle_ward_core.ports.bug_bounty import BugBountyExtractor, BugBountySafetyClassifier
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import EnrichmentProvider, RepoInspector
from wattle_ward_core.ports.execution import (
    DefenseAgent,
    RemediationAgent,
    SandboxRunner,
    SynthesisAgent,
    TrafficReplayEngine,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import PollingWatcher, SchedulerLeaseStore
from wattle_ward_core.ports.security import EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import (
    MetricsProvider,
    NoopTelemetryProvider,
    TelemetryProvider,
)

ADAPTER_ENTRY_POINT_GROUP = "wattle_ward.adapters"
ENRICHMENT_ENTRY_POINT_GROUP = "wattle_ward.enrichment_providers"
METRICS_ENTRY_POINT_GROUP = "wattle_ward.metrics_providers"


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
        self._metrics_factories: dict[str, Any] = {}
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

        for ep in entry_points(group=METRICS_ENTRY_POINT_GROUP):
            if ep.name not in self._metrics_factories:
                self._metrics_factories[ep.name] = ep.load()

    def register_adapter_provider(self, name: str, provider: Any) -> None:
        self._adapters[name] = provider

    def register_enrichment_provider(self, name: str, factory: Any) -> None:
        self._enrichment_factories[name] = factory

    def register_metrics_provider(self, name: str, factory: Any) -> None:
        self._metrics_factories[name] = factory

    def list_adapter_providers(self) -> list[str]:
        return sorted(self._adapters.keys())

    def list_enrichment_providers(self) -> list[str]:
        return sorted(self._enrichment_factories.keys())

    def list_metrics_providers(self) -> list[str]:
        return sorted(self._metrics_factories.keys())

    def get_adapter_provider(self, name: str) -> Any:
        if name not in self._adapters:
            available = ", ".join(self.list_adapter_providers()) or "(none)"
            raise KeyError(
                f"Adapter provider '{name}' is not installed/registered. Available: {available}"
            )
        return self._adapters[name]

    def build_repo_inspector(
        self,
        provider_name: str,
        config: dict[str, Any],
    ) -> RepoInspector | None:
        provider = self.get_adapter_provider(provider_name)
        builder = getattr(provider, "build_repo_inspector", None)
        if callable(builder):
            inspector: RepoInspector = builder(config)
            return inspector
        return None

    def build_enrichment_providers(
        self,
        names: list[str],
        *,
        adapter_provider_name: str = "local",
        config: dict[str, Any] | None = None,
        repo_inspector: RepoInspector | None = None,
    ) -> list[EnrichmentProvider]:
        providers: list[EnrichmentProvider] = []
        adapter_provider = self._adapters.get(adapter_provider_name)
        custom_builder = (
            getattr(adapter_provider, "build_enrichment_provider", None)
            if adapter_provider is not None
            else None
        )
        cfg = config or {}

        for name in names:
            if name not in self._enrichment_factories:
                raise KeyError(
                    f"Enrichment provider '{name}' is not installed/registered. "
                    f"Available: {', '.join(self.list_enrichment_providers()) or '(none)'}"
                )
            if callable(custom_builder):
                configured = custom_builder(name, cfg, repo_inspector)
                if configured is not None:
                    providers.append(configured)
                    continue
            factory = self._enrichment_factories[name]
            instance = factory() if callable(factory) else factory
            providers.append(instance)
        return providers

    def build_metrics_provider(
        self,
        backend_name: str,
        config: dict[str, Any],
        *,
        adapter_provider_name: str = "local",
    ) -> MetricsProvider:
        selected = backend_name.strip().lower()
        if selected in {"local", "prometheus", "otlp", "statsd"}:
            adapter = self._adapters.get(adapter_provider_name)
            builder = getattr(adapter, "build_metrics_provider", None) if adapter else None
            if callable(builder):
                built: MetricsProvider = builder(config, backend=selected)
                return built

        if selected in self._metrics_factories:
            factory = self._metrics_factories[selected]
            instance: MetricsProvider = factory() if callable(factory) else factory
            return instance

        if selected in self._adapters:
            adapter_builder = getattr(self._adapters[selected], "build_metrics_provider", None)
            if callable(adapter_builder):
                built_adapter: MetricsProvider = adapter_builder(config)
                return built_adapter

        available = ", ".join(self.list_metrics_providers()) or "(none)"
        raise KeyError(
            f"Metrics provider '{backend_name}' is not installed/registered. Available: {available}"
        )

    def build_telemetry_provider(
        self,
        adapter_provider_name: str,
        config: dict[str, Any],
        *,
        metrics: MetricsProvider,
    ) -> TelemetryProvider:
        adapter = self._adapters.get(adapter_provider_name)
        builder = getattr(adapter, "build_telemetry_provider", None) if adapter else None
        if callable(builder):
            built: TelemetryProvider = builder(config, metrics=metrics)
            return built
        return NoopTelemetryProvider(metrics=metrics)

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

    def build_bug_bounty_pipeline(
        self, provider_name: str, config: dict[str, Any]
    ) -> tuple[BugBountySafetyClassifier, BugBountyExtractor, BugBountyExtractor]:
        provider = self.get_adapter_provider(provider_name)
        builder = getattr(provider, "build_bug_bounty_pipeline", None)
        if not callable(builder):
            provider = self.get_adapter_provider("local")
            builder = provider.build_bug_bounty_pipeline
        pipeline: tuple[BugBountySafetyClassifier, BugBountyExtractor, BugBountyExtractor] = (
            builder(config)
        )
        return pipeline

    def build_fact_queue(self, provider_name: str, config: dict[str, Any]) -> FactQueue:
        provider = self.get_adapter_provider(provider_name)
        queue: FactQueue = provider.build_fact_queue(config)
        return queue

    def build_rule_set_provider(
        self, provider_name: str, config: dict[str, Any]
    ) -> RuleSetProvider:
        provider = self.get_adapter_provider(provider_name)
        store: RuleSetProvider = provider.build_rule_set_provider(config)
        return store

    def build_scheduler_lease_store(
        self, provider_name: str, config: dict[str, Any]
    ) -> SchedulerLeaseStore:
        provider = self.get_adapter_provider(provider_name)
        store: SchedulerLeaseStore = provider.build_scheduler_lease_store(config)
        return store

    def build_agent_task_queue(self, provider_name: str, config: dict[str, Any]) -> AgentTaskQueue:
        provider = self.get_adapter_provider(provider_name)
        queue: AgentTaskQueue = provider.build_agent_task_queue(config)
        return queue

    def build_system_token_service(
        self, provider_name: str, config: dict[str, Any]
    ) -> SystemTokenService:
        provider = self.get_adapter_provider(provider_name)
        builder = getattr(provider, "build_system_token_service", None)
        if not callable(builder):
            provider = self.get_adapter_provider("local")
            builder = provider.build_system_token_service
        svc: SystemTokenService = builder(config)
        return svc

    def build_oauth_token_verifier(
        self, provider_name: str, config: dict[str, Any]
    ) -> OAuthTokenVerifier:
        provider = self.get_adapter_provider(provider_name)
        builder = getattr(provider, "build_oauth_token_verifier", None)
        if not callable(builder):
            provider = self.get_adapter_provider("local")
            builder = provider.build_oauth_token_verifier
        verifier: OAuthTokenVerifier = builder(config)
        return verifier

    def build_polling_watchers(
        self,
        provider_name: str,
        config: dict[str, Any],
        *,
        repo_inspector: RepoInspector | None = None,
    ) -> list[PollingWatcher]:
        provider = self.get_adapter_provider(provider_name)
        builder = getattr(provider, "build_polling_watchers", None)
        if callable(builder):
            watchers: list[PollingWatcher] = builder(config, repo_inspector=repo_inspector)
            return watchers
        return []
