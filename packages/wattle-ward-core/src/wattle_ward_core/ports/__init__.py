"""Core Protocol port interfaces."""

from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import DeadLetterRecord, EventBus, WorkflowSubscription
from wattle_ward_core.ports.enrichment import EnrichmentProvider, RepoInspector
from wattle_ward_core.ports.execution import (
    DefenseAgent,
    RemediationAgent,
    SandboxExecutionResult,
    SandboxHandle,
    SandboxRunner,
    SynthesisAgent,
    TrafficReplayEngine,
)
from wattle_ward_core.ports.graph import GraphStore, TraversalResult
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.security import (
    AuthorizedKey,
    EdgeEnforcer,
    EnforcementReceipt,
    KeyVerifier,
)
from wattle_ward_core.ports.telemetry import (
    MetricsProvider,
    NoopMetricsProvider,
    NoopTelemetryProvider,
    SpanScope,
    TelemetryProvider,
)

__all__ = [
    "ArtifactStore",
    "AuthorizedKey",
    "CalibratedDecisionModel",
    "DeadLetterRecord",
    "DefenseAgent",
    "EdgeEnforcer",
    "EnforcementReceipt",
    "EnrichmentProvider",
    "EventBus",
    "GateStateStore",
    "GraphStore",
    "KeyVerifier",
    "LedgerStore",
    "MetricsProvider",
    "NoopMetricsProvider",
    "NoopTelemetryProvider",
    "RemediationAgent",
    "RepoInspector",
    "SandboxExecutionResult",
    "SandboxHandle",
    "SandboxRunner",
    "SpanScope",
    "SynthesisAgent",
    "TelemetryProvider",
    "TrafficReplayEngine",
    "TraversalResult",
    "WorkflowSubscription",
]
