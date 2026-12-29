"""Core Protocol port interfaces."""

from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.auth import OAuthTokenVerifier, SystemTokenService
from wattle_ward_core.ports.bug_bounty import (
    BugBountyExtractor,
    BugBountyPlatformParser,
    BugBountySafetyClassifier,
)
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
from wattle_ward_core.ports.facts import EnqueueReceipt, FactDeadLetter, FactQueue, LeasedFact
from wattle_ward_core.ports.graph import GraphStore, TraversalResult
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import PollingWatcher, SchedulerLease, SchedulerLeaseStore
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
    "AgentTaskQueue",
    "ArtifactStore",
    "AuthorizedKey",
    "BugBountyExtractor",
    "BugBountyPlatformParser",
    "BugBountySafetyClassifier",
    "CalibratedDecisionModel",
    "DeadLetterRecord",
    "DefenseAgent",
    "EdgeEnforcer",
    "EnforcementReceipt",
    "EnqueueReceipt",
    "EnrichmentProvider",
    "EventBus",
    "FactDeadLetter",
    "FactQueue",
    "GateStateStore",
    "GraphStore",
    "KeyVerifier",
    "LeasedFact",
    "LedgerStore",
    "MetricsProvider",
    "NoopMetricsProvider",
    "NoopTelemetryProvider",
    "OAuthTokenVerifier",
    "PollingWatcher",
    "RemediationAgent",
    "RepoInspector",
    "RuleSetProvider",
    "SandboxExecutionResult",
    "SandboxHandle",
    "SandboxRunner",
    "SchedulerLease",
    "SchedulerLeaseStore",
    "SpanScope",
    "SynthesisAgent",
    "SystemTokenService",
    "TelemetryProvider",
    "TrafficReplayEngine",
    "TraversalResult",
    "WorkflowSubscription",
]
