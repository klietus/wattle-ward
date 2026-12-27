"""GCPAdapterProvider — entry-point factory for GCP Option B adapters."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.execution import SandboxRunner
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import SchedulerLeaseStore
from wattle_ward_core.ports.security import EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import MetricsProvider

from wattle_ward_gcp.cloud_monitoring_metrics import CloudMonitoringMetricsProvider
from wattle_ward_gcp.config import GCPAdapterConfig
from wattle_ward_gcp.firestore_agent_tasks import FirestoreAgentTaskQueue
from wattle_ward_gcp.firestore_ledger import FirestoreGateStateStore, FirestoreLedgerStore
from wattle_ward_gcp.firestore_scheduler_lease import FirestoreSchedulerLeaseStore
from wattle_ward_gcp.gcs_cas import GCSWormArtifactStore
from wattle_ward_gcp.gcs_rule_store import GCSRuleSetProvider
from wattle_ward_gcp.pubsub_fact_queue import PubSubOrderedFactQueue
from wattle_ward_gcp.runtime_stubs import (
    CloudArmorEnforcer,
    CloudKMSKeyVerifier,
    GVisorGCESandboxRunner,
    PubSubEventBus,
)
from wattle_ward_gcp.spanner_graph import SpannerGraphStore


class GCPAdapterProvider:
    """Adapter factory discovered via `[project.entry-points."wattle_ward.adapters"]`."""

    provider_name: str = "gcp"

    def _cfg(self, config: dict[str, Any]) -> GCPAdapterConfig:
        raw = config.get("gcp", {})
        return GCPAdapterConfig.model_validate(raw) if isinstance(raw, dict) else GCPAdapterConfig()

    def build_graph_store(self, config: dict[str, Any]) -> GraphStore:
        return SpannerGraphStore(self._cfg(config))

    def build_ledger_store(self, config: dict[str, Any]) -> LedgerStore:
        return FirestoreLedgerStore(self._cfg(config))

    def build_gate_state_store(self, config: dict[str, Any]) -> GateStateStore:
        return FirestoreGateStateStore(self._cfg(config))

    def build_artifact_store(self, config: dict[str, Any]) -> ArtifactStore:
        return GCSWormArtifactStore(self._cfg(config))

    def build_event_bus(self, config: dict[str, Any], ledger: LedgerStore) -> EventBus:
        return PubSubEventBus(self._cfg(config), ledger=ledger)

    def build_sandbox_runner(self, config: dict[str, Any]) -> SandboxRunner:
        return GVisorGCESandboxRunner(self._cfg(config))

    def build_key_verifier(self, config: dict[str, Any]) -> KeyVerifier:
        return CloudKMSKeyVerifier(self._cfg(config))

    def build_edge_enforcer(self, config: dict[str, Any]) -> EdgeEnforcer:
        return CloudArmorEnforcer(self._cfg(config))

    def build_metrics_provider(self, config: dict[str, Any]) -> MetricsProvider:
        return CloudMonitoringMetricsProvider(self._cfg(config))

    def build_fact_queue(self, config: dict[str, Any]) -> FactQueue:
        return PubSubOrderedFactQueue(self._cfg(config))

    def build_rule_set_provider(self, config: dict[str, Any]) -> RuleSetProvider:
        return GCSRuleSetProvider(self._cfg(config))

    def build_scheduler_lease_store(self, config: dict[str, Any]) -> SchedulerLeaseStore:
        return FirestoreSchedulerLeaseStore(self._cfg(config))

    def build_agent_task_queue(self, config: dict[str, Any]) -> AgentTaskQueue:
        return FirestoreAgentTaskQueue(self._cfg(config))
