"""Domain enumerations for Wattle Ward."""

from __future__ import annotations

from enum import StrEnum


class NodeType(StrEnum):
    ENVIRONMENT = "environment"
    PROJECT = "project"
    APPLICATION = "application"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    PR = "pr"
    DEPLOYMENT = "deployment"
    VULNERABILITY = "vulnerability"
    ORACLE = "oracle"
    CONTROL = "control"
    THREAT_MODEL = "threat_model"
    ADR = "adr"
    TICKET = "ticket"


class EdgeType(StrEnum):
    HOSTS = "hosts"
    OWNS = "owns"
    CONTAINS = "contains"
    HAS_ENVIRONMENT = "has_environment"
    EXPOSES = "exposes"
    DEPLOYS = "deploys"
    DEPLOYED_BY = "deployed_by"
    BOUND_TO = "bound_to"
    PROTECTED_BY = "protected_by"
    AFFECTS = "affects"
    VERIFIED_BY = "verified_by"
    MITIGATES = "mitigates"
    REMEDIATES = "remediates"
    CLOSES = "closes"
    ADVANCES = "advances"
    COMPLETES = "completes"
    BUNDLES = "bundles"
    GOVERNS = "governs"
    ASSUMES = "assumes"
    TRACKS = "tracks"
    CALLS = "calls"


class MutatorPrincipal(StrEnum):
    INFRA_WATCHER = "infra_watcher"
    JIRA_WATCHER = "jira_watcher"
    DOCS_AS_CODE_WATCHER = "docs_as_code_watcher"
    DEPLOYMENT_WATCHER = "deployment_watcher"
    GITHUB_WATCHER = "github_watcher"
    POLICY_WATCHER = "policy_watcher"
    INTAKE_AGENT = "intake_agent"
    ENRICHMENT_PIPELINE = "enrichment_pipeline"
    ORACLE_RUNNER = "oracle_runner"
    MITIGATION_ENGINE = "mitigation_engine"
    NAKED_REPRO_GATE = "naked_repro_gate"
    HITL_ATTESTATION_GATE = "hitl_attestation_gate"
    ROLLBACK_CIRCUIT_BREAKER = "rollback_circuit_breaker"
    BLAST_RADIUS_SCORER = "blast_radius_scorer"
    SYMBOLIC_RECONCILER = "symbolic_reconciler"
    SYSTEM_ADMIN = "system_admin"


class ExposureTier(StrEnum):
    INTERNET_FACING = "internet_facing"
    EDGE_MESH = "edge_mesh"
    INTERNAL_VPC = "internal_vpc"


class EnvironmentKind(StrEnum):
    """Lifecycle classification of an EnvironmentNode (production is NEVER repro-target eligible)."""

    DEV = "dev"
    QA = "qa"
    STAGING = "staging"
    PR_PREVIEW = "pr_preview"
    CANARY = "canary"
    PRODUCTION = "production"


class FactType(StrEnum):
    """Typed fact contract families emitted by watchers onto the FIFO FactQueue."""

    ENVIRONMENT_OBSERVED = "environment_observed"
    APPLICATION_OBSERVED = "application_observed"
    PROJECT_OBSERVED = "project_observed"
    SERVICE_OBSERVED = "service_observed"
    ENDPOINT_OBSERVED = "endpoint_observed"
    DEPLOYMENT_OBSERVED = "deployment_observed"
    PR_OBSERVED = "pr_observed"
    DOCS_INVARIANT_OBSERVED = "docs_invariant_observed"
    TICKET_OBSERVED = "ticket_observed"
    CONTROL_TELEMETRY_OBSERVED = "control_telemetry_observed"
    VULNERABILITY_OBSERVED = "vulnerability_observed"
    AGENT_TASK_REPORTED = "agent_task_reported"
    DERIVED_FACT = "derived_fact"


class AgentTaskKind(StrEnum):
    """Typed task categories dispatched from deterministic workflows to unprivileged agents."""

    ENRICH_FINDING = "enrich_finding"
    SYNTHESIZE_REPRODUCTION = "synthesize_reproduction"
    SYNTHESIZE_MITIGATION = "synthesize_mitigation"
    SYNTHESIZE_PATCH = "synthesize_patch"


class AgentTaskStatus(StrEnum):
    """Lifecycle states for durable asynchronous agent tasks."""

    PENDING = "pending"
    CLAIMED = "claimed"
    RUNNING = "running"
    REPORTED = "reported"
    VERIFIED = "verified"
    REJECTED = "rejected"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class WorkflowRunStatus(StrEnum):
    """Durable workflow run status persisted across worker restarts."""

    PENDING = "pending"
    AWAITING_AGENT = "awaiting_agent"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RulePackState(StrEnum):
    """Lifecycle state machine for flat-storage versioned symbolic rule packs."""

    PROPOSED = "proposed"
    VALIDATED = "validated"
    SHADOW = "shadow"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    ROLLED_BACK = "rolled_back"


class RuleActionType(StrEnum):
    """Finite, typed action vocabulary permitted in symbolic rule packs."""

    SET_NODE_FIELDS = "set_node_fields"
    UPSERT_EDGE = "upsert_edge"
    ADJUST_PRIORITY_SCORE = "adjust_priority_score"
    EMIT_DERIVED_FACT = "emit_derived_fact"
    DISPATCH_WORKFLOW = "dispatch_workflow"


class TrustRing(StrEnum):
    RING_0 = "ring_0"
    RING_1 = "ring_1"
    RING_2 = "ring_2"
    RING_3 = "ring_3"

    @property
    def severity_rank(self) -> int:
        """Lower ring number means higher criticality (Ring 0 is highest)."""
        ranks = {
            TrustRing.RING_0: 0,
            TrustRing.RING_1: 1,
            TrustRing.RING_2: 2,
            TrustRing.RING_3: 3,
        }
        return ranks[self]


class DataSensitivity(StrEnum):
    OPERATIONAL_SAFETY = "operational_safety"
    PCI = "pci"
    PII = "pii"
    INTERNAL = "internal"


class VulnerabilitySourceType(StrEnum):
    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    CVE = "cve"
    CRASHDUMP = "crashdump"
    BOUNTY = "bounty"


class EnrichmentStatus(StrEnum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    VALIDATED = "validated"
    NOT_APPLICABLE = "not_applicable"
    FAILED = "failed"


class ReachabilityVerdict(StrEnum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


class ReproStatus(StrEnum):
    UNVERIFIED = "unverified"
    CONFIRMED = "confirmed"
    NON_REPRODUCIBLE = "non_reproducible"
    FLAKY = "flaky"
    RESOLVED = "resolved"


class OracleAssertionType(StrEnum):
    HTTP_STATUS = "http_status"
    REGEX_MATCH = "regex_match"
    EXIT_CODE = "exit_code"
    COREDUMP = "coredump"


class ValidationStatus(StrEnum):
    PENDING = "pending"
    PASS = "pass"
    FAIL = "fail"


class ControlType(StrEnum):
    WAF_RULE = "waf_rule"
    EBPF_FILTER = "ebpf_filter"
    SOURCE_PATCH = "source_patch"


class LowerEnvValidationStatus(StrEnum):
    PENDING = "pending"
    PASSED = "passed"
    FAILED = "failed"


class EnforcementState(StrEnum):
    DRAFT = "draft"
    SHADOW = "shadow"
    ENFORCED = "enforced"
    QUEUED_FOR_RETIREMENT = "queued_for_retirement"
    RETIRED = "retired"
    ROLLED_BACK = "rolled_back"


class RolloutState(StrEnum):
    PENDING = "pending"
    CANARY = "canary"
    PROD_100 = "prod_100"
    ROLLED_BACK = "rolled_back"


class PRStatus(StrEnum):
    OPEN = "open"
    MERGED = "merged"
    CLOSED = "closed"


class PROriginType(StrEnum):
    VULNERABILITY_FIX = "vulnerability_fix"
    PROJECT_FEATURE = "project_feature"
    MAINTENANCE = "maintenance"


class ProjectState(StrEnum):
    ACTIVE = "active"
    COMPLETED = "completed"
    DEPRECATED = "deprecated"


class TicketState(StrEnum):
    ACTIVE = "active"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    DEPRECATED = "deprecated"


class GateAction(StrEnum):
    ROUTE = "route"
    COALESCE = "coalesce"
    DROP_DUPLICATE = "drop_duplicate"
    DROP_CALIBRATED = "drop_calibrated"
    DEFER = "defer"
    REJECT = "reject"
    ESCALATE = "escalate"


class DebounceMode(StrEnum):
    NONE = "none"
    LEADING = "leading"
    TRAILING = "trailing"
    COALESCE = "coalesce"
