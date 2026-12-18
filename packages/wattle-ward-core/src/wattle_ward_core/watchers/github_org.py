"""GitHubOrgWebhookWatcher — zero-touch org-level native GitHub webhook -> FactEnvelope emitter."""

from __future__ import annotations

import re
from typing import Any

from wattle_ward_core.domain.enums import (
    FactType,
    NodeType,
    PRStatus,
    RolloutState,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.facts import (
    DeploymentFactPayload,
    FactEnvelope,
    PullRequestFactPayload,
    VulnerabilityFactPayload,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.facts import EnqueueReceipt, FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

_VULN_REF_RE = re.compile(r"\b(vuln:[A-Za-z0-9._:-]+|CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_SEVERITY_TO_CVSS: dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "error": 8.0,
    "medium": 5.5,
    "moderate": 5.5,
    "warning": 5.5,
    "low": 3.0,
    "note": 2.0,
}


def _severity_to_cvss(raw: Any) -> float:
    if isinstance(raw, (int, float)):
        return max(0.0, min(10.0, float(raw)))
    label = str(raw or "").strip().lower()
    if label in _SEVERITY_TO_CVSS:
        return _SEVERITY_TO_CVSS[label]
    try:
        return max(0.0, min(10.0, float(label)))
    except ValueError:
        return 7.0


def _extract_vuln_refs(text: str) -> list[str]:
    found: list[str] = []
    for match in _VULN_REF_RE.findall(text):
        normalized = match if match.lower().startswith("vuln:") else f"vuln:{match.upper()}"
        if normalized not in found:
            found.append(normalized)
    return found


def normalize_github_org_event(
    *,
    event_type: str,
    delivery_id: str,
    payload: dict[str, Any],
) -> list[FactEnvelope]:
    """Translate a native GitHub Organization webhook payload into immutable FactEnvelopes.

    Requires ZERO changes to any application repository or CI workflow — configured once at
    the GitHub Organization level (`pull_request`, `deployment_status`, `dependabot_alert`,
    `code_scanning_alert`).
    """
    repo_obj = payload.get("repository") or {}
    repo_full = str(repo_obj.get("full_name") or payload.get("repo") or "unknown/repo")
    service_id = f"svc:{repo_full.split('/')[-1]}"
    ordering_key = f"repo:{repo_full}"
    facts: list[FactEnvelope] = []

    if event_type == "pull_request":
        pr_obj = payload.get("pull_request") or {}
        pr_number = int(pr_obj.get("number") or payload.get("number") or 0)
        if pr_number <= 0:
            return []
        merged = bool(pr_obj.get("merged", False))
        state_raw = str(pr_obj.get("state", "open")).lower()
        if merged:
            pr_status = PRStatus.MERGED
        elif state_raw == "closed":
            pr_status = PRStatus.CLOSED
        else:
            pr_status = PRStatus.OPEN

        title = str(pr_obj.get("title") or f"PR #{pr_number}")
        body = str(pr_obj.get("body") or "")
        head_obj = pr_obj.get("head") or {}
        commit_sha = str(pr_obj.get("merge_commit_sha") or head_obj.get("sha") or "")
        user_obj = pr_obj.get("user") or {}
        author = str(user_obj.get("login") or "")
        remediates = _extract_vuln_refs(f"{title}\n{body}")

        facts.append(
            FactEnvelope(
                fact_type=FactType.PR_OBSERVED,
                source_watcher="github_org",
                external_delivery_id=f"{delivery_id}:pr:{pr_number}",
                ordering_key=ordering_key,
                subject_node_id=f"pr:{repo_full}#{pr_number}",
                subject_node_type=NodeType.PR,
                payload=PullRequestFactPayload(
                    repo=repo_full,
                    pr_number=pr_number,
                    title=title,
                    status=pr_status,
                    commit_sha=commit_sha,
                    author=author,
                    remediates_vuln_ids=remediates,
                ),
            ).with_computed_hash()
        )

    elif event_type == "deployment_status":
        dep = payload.get("deployment") or {}
        status = payload.get("deployment_status") or {}
        env_name = str(dep.get("environment") or status.get("environment") or "staging")
        state = str(status.get("state") or "").lower()
        if state == "success":
            rollout = (
                RolloutState.PROD_100
                if env_name.lower() in {"prod", "production"}
                else RolloutState.CANARY
            )
        elif state in {"failure", "error", "inactive"}:
            rollout = RolloutState.ROLLED_BACK
        else:
            rollout = RolloutState.PENDING

        env_id = f"env:{repo_full.split('/')[-1]}-{env_name}"
        dep_id = f"dep:{service_id}:{env_id}"
        facts.append(
            FactEnvelope(
                fact_type=FactType.DEPLOYMENT_OBSERVED,
                source_watcher="github_org",
                external_delivery_id=f"{delivery_id}:dep:{dep.get('id', env_name)}",
                ordering_key=ordering_key,
                subject_node_id=dep_id,
                subject_node_type=NodeType.DEPLOYMENT,
                payload=DeploymentFactPayload(
                    service_id=service_id,
                    environment_id=env_id,
                    rollout_state=rollout,
                    commit_sha=str(dep.get("sha") or ""),
                    version_tag=str(dep.get("ref") or ""),
                ),
            ).with_computed_hash()
        )

    elif event_type == "dependabot_alert":
        alert = payload.get("alert") or {}
        advisory = alert.get("security_advisory") or {}
        dep_pkg = (alert.get("dependency") or {}).get("package") or {}
        alert_num = alert.get("number") or "0"
        cve_id = advisory.get("cve_id") or advisory.get("ghsa_id")
        cwes = advisory.get("cwes") or []
        cwe_id = str(cwes[0].get("cwe_id")) if cwes and isinstance(cwes[0], dict) else None
        severity = _severity_to_cvss(
            (advisory.get("cvss") or {}).get("score") or advisory.get("severity")
        )
        vuln_node_id = f"vuln:{cve_id}" if cve_id else f"vuln:dependabot:{repo_full}:{alert_num}"

        facts.append(
            FactEnvelope(
                fact_type=FactType.VULNERABILITY_OBSERVED,
                source_watcher="github_org",
                external_delivery_id=f"{delivery_id}:dependabot:{alert_num}",
                ordering_key=ordering_key,
                subject_node_id=vuln_node_id,
                subject_node_type=NodeType.VULNERABILITY,
                payload=VulnerabilityFactPayload(
                    source_type=VulnerabilitySourceType.CVE,
                    cve_id=str(cve_id) if cve_id else None,
                    cwe_id=cwe_id,
                    cwe_severity=severity,
                    affected_service=service_id,
                    affected_package=str(dep_pkg.get("name")) if dep_pkg.get("name") else None,
                ),
            ).with_computed_hash()
        )

    elif event_type == "code_scanning_alert":
        alert = payload.get("alert") or {}
        rule = alert.get("rule") or {}
        alert_num = alert.get("number") or "0"
        rule_id = str(rule.get("id") or f"code-scan-{alert_num}")
        tags = [str(t) for t in rule.get("tags") or []]
        cwe_tag = next((t.split("/")[-1].upper() for t in tags if "cwe-" in t.lower()), None)
        severity = _severity_to_cvss(
            rule.get("security_severity_level") or rule.get("severity") or "medium"
        )
        vuln_node_id = f"vuln:codescan:{repo_full}:{alert_num}"

        facts.append(
            FactEnvelope(
                fact_type=FactType.VULNERABILITY_OBSERVED,
                source_watcher="github_org",
                external_delivery_id=f"{delivery_id}:codescan:{alert_num}",
                ordering_key=ordering_key,
                subject_node_id=vuln_node_id,
                subject_node_type=NodeType.VULNERABILITY,
                payload=VulnerabilityFactPayload(
                    source_type=VulnerabilitySourceType.SAST,
                    cwe_id=cwe_tag,
                    cwe_severity=severity,
                    affected_service=service_id,
                    affected_package=rule_id,
                ),
            ).with_computed_hash()
        )

    return facts


class GitHubOrgWebhookWatcher:
    """Zero-touch GitHub Organization webhook handler emitting typed facts to FIFO FactQueue."""

    def __init__(
        self,
        *,
        fact_queue: FactQueue,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._queue = fact_queue
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def ingest_webhook(
        self,
        *,
        event_type: str,
        delivery_id: str,
        payload: dict[str, Any],
    ) -> list[EnqueueReceipt]:
        facts = normalize_github_org_event(
            event_type=event_type,
            delivery_id=delivery_id,
            payload=payload,
        )
        receipts: list[EnqueueReceipt] = []
        for fact in facts:
            receipt = await self._queue.enqueue(fact)
            receipts.append(receipt)
            if not receipt.deduplicated:
                self._telemetry.metrics.increment(
                    MetricNames.WATCHER_FACTS_EMITTED_TOTAL,
                    tags={"watcher_id": "github_org", "fact_type": fact.fact_type.value},
                )
        return receipts
