"""Deterministic ingestion watchers."""

from wattle_ward_core.watchers.base import BaseWatcher
from wattle_ward_core.watchers.deployment_infra import DeploymentInfraWatcher
from wattle_ward_core.watchers.docs_as_code import DocsAsCodeWatcher
from wattle_ward_core.watchers.edge_telemetry import (
    EdgeTelemetryAlertWatcher,
    EdgeTelemetryIngestOutcome,
    normalize_alertmanager_payload,
)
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
    "BaseWatcher",
    "DeploymentInfraWatcher",
    "DocsAsCodeWatcher",
    "EdgeTelemetryAlertWatcher",
    "EdgeTelemetryIngestOutcome",
    "GitHubOrgWebhookWatcher",
    "GitHubPRWatcher",
    "JiraProjectWatcher",
    "OutOfBandRepoWatcher",
    "PolicyControlWatcher",
    "normalize_alertmanager_payload",
    "normalize_github_org_event",
    "normalize_k8s_deployment",
    "normalize_k8s_ingress",
    "normalize_k8s_namespace",
]
