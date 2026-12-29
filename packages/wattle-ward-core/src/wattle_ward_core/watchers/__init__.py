"""Deterministic ingestion watchers."""

from wattle_ward_core.watchers.base import BaseWatcher
from wattle_ward_core.watchers.bug_bounty import (
    DEFAULT_PLATFORM_PARSERS,
    BugBountyWatcher,
    BugcrowdPlatformParser,
    GenericBugBountyPlatformParser,
    HackerOnePlatformParser,
    IntigritiPlatformParser,
    YesWeHackPlatformParser,
    compute_dual_pass_intersection,
    normalize_bug_bounty_payload,
)
from wattle_ward_core.watchers.cartography import (
    CARTOGRAPHY_CYPHER_QUERIES,
    CartographySnapshotWatcher,
    normalize_cartography_deployment,
    normalize_cartography_endpoint,
    normalize_cartography_environment,
    normalize_cartography_ownership,
    normalize_cartography_service,
    normalize_cartography_snapshot,
    normalize_cartography_vulnerability,
)
from wattle_ward_core.watchers.deployment_infra import DeploymentInfraWatcher
from wattle_ward_core.watchers.docs_as_code import DocsAsCodeWatcher
from wattle_ward_core.watchers.edge_telemetry import (
    EdgeTelemetryAlertWatcher,
    EdgeTelemetryIngestOutcome,
    normalize_alertmanager_payload,
)
from wattle_ward_core.watchers.findings import VulnerabilityFindingWatcher
from wattle_ward_core.watchers.github_org import (
    GitHubOrgWebhookWatcher,
    normalize_github_org_event,
)
from wattle_ward_core.watchers.github_pr import GitHubPRWatcher
from wattle_ward_core.watchers.jira_project import JiraProjectWatcher
from wattle_ward_core.watchers.kubernetes_topology import (
    normalize_k8s_deployment,
    normalize_k8s_ingress,
    normalize_k8s_namespace,
)
from wattle_ward_core.watchers.policy_control import PolicyControlWatcher
from wattle_ward_core.watchers.repo_poller import OutOfBandRepoWatcher

__all__ = [
    "CARTOGRAPHY_CYPHER_QUERIES",
    "DEFAULT_PLATFORM_PARSERS",
    "BaseWatcher",
    "BugBountyWatcher",
    "BugcrowdPlatformParser",
    "CartographySnapshotWatcher",
    "DeploymentInfraWatcher",
    "DocsAsCodeWatcher",
    "EdgeTelemetryAlertWatcher",
    "EdgeTelemetryIngestOutcome",
    "GenericBugBountyPlatformParser",
    "GitHubOrgWebhookWatcher",
    "GitHubPRWatcher",
    "HackerOnePlatformParser",
    "IntigritiPlatformParser",
    "JiraProjectWatcher",
    "OutOfBandRepoWatcher",
    "PolicyControlWatcher",
    "VulnerabilityFindingWatcher",
    "YesWeHackPlatformParser",
    "compute_dual_pass_intersection",
    "normalize_alertmanager_payload",
    "normalize_bug_bounty_payload",
    "normalize_cartography_deployment",
    "normalize_cartography_endpoint",
    "normalize_cartography_environment",
    "normalize_cartography_ownership",
    "normalize_cartography_service",
    "normalize_cartography_snapshot",
    "normalize_cartography_vulnerability",
    "normalize_github_org_event",
    "normalize_k8s_deployment",
    "normalize_k8s_ingress",
    "normalize_k8s_namespace",
]
