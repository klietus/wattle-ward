"""AWSAdapterProvider — entry-point factory for AWS Option A adapters."""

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

from wattle_ward_aws.cloudwatch_metrics import CloudWatchMetricsProvider
from wattle_ward_aws.config import AWSAdapterConfig
from wattle_ward_aws.dynamodb_agent_tasks import DynamoDBAgentTaskQueue
from wattle_ward_aws.dynamodb_ledger import DynamoDBGateStateStore, DynamoDBLedgerStore
from wattle_ward_aws.dynamodb_scheduler_lease import DynamoDBSchedulerLeaseStore
from wattle_ward_aws.neptune_graph import NeptuneGraphStore
from wattle_ward_aws.runtime_stubs import (
    AWSKMSKeyVerifier,
    AWSWAFEnvoyEnforcer,
    EventBridgeMSKEventBus,
    FirecrackerEC2SandboxRunner,
)
from wattle_ward_aws.s3_cas import S3ObjectLockArtifactStore
from wattle_ward_aws.s3_rule_store import S3RuleSetProvider
from wattle_ward_aws.sqs_fact_queue import SQSFIFOFactQueue


class AWSAdapterProvider:
    """Adapter factory discovered via `[project.entry-points."wattle_ward.adapters"]`."""

    provider_name: str = "aws"

    def _cfg(self, config: dict[str, Any]) -> AWSAdapterConfig:
        raw = config.get("aws", {})
        return AWSAdapterConfig.model_validate(raw) if isinstance(raw, dict) else AWSAdapterConfig()

    def build_graph_store(self, config: dict[str, Any]) -> GraphStore:
        return NeptuneGraphStore(self._cfg(config))

    def build_ledger_store(self, config: dict[str, Any]) -> LedgerStore:
        return DynamoDBLedgerStore(self._cfg(config))

    def build_gate_state_store(self, config: dict[str, Any]) -> GateStateStore:
        return DynamoDBGateStateStore(self._cfg(config))

    def build_artifact_store(self, config: dict[str, Any]) -> ArtifactStore:
        return S3ObjectLockArtifactStore(self._cfg(config))

    def build_event_bus(self, config: dict[str, Any], ledger: LedgerStore) -> EventBus:
        return EventBridgeMSKEventBus(self._cfg(config), ledger=ledger)

    def build_sandbox_runner(self, config: dict[str, Any]) -> SandboxRunner:
        return FirecrackerEC2SandboxRunner(self._cfg(config))

    def build_key_verifier(self, config: dict[str, Any]) -> KeyVerifier:
        return AWSKMSKeyVerifier(self._cfg(config))

    def build_edge_enforcer(self, config: dict[str, Any]) -> EdgeEnforcer:
        return AWSWAFEnvoyEnforcer(self._cfg(config))

    def build_metrics_provider(self, config: dict[str, Any]) -> MetricsProvider:
        return CloudWatchMetricsProvider(self._cfg(config))

    def build_fact_queue(self, config: dict[str, Any]) -> FactQueue:
        return SQSFIFOFactQueue(self._cfg(config))

    def build_rule_set_provider(self, config: dict[str, Any]) -> RuleSetProvider:
        return S3RuleSetProvider(self._cfg(config))

    def build_scheduler_lease_store(self, config: dict[str, Any]) -> SchedulerLeaseStore:
        return DynamoDBSchedulerLeaseStore(self._cfg(config))

    def build_agent_task_queue(self, config: dict[str, Any]) -> AgentTaskQueue:
        return DynamoDBAgentTaskQueue(self._cfg(config))
