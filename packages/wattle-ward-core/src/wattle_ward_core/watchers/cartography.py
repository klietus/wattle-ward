"""CartographyTopologyNormalizer & CartographySnapshotWatcher — Neo4j asset graph -> FactQueue.

Pure Python (zero Neo4j or HTTP dependencies). Translates Cartography graph rows
(AWS, GCP, Kubernetes, GitHub, Okta, CVE/ECR/Artifact Analysis) into immutable,
content-hashed FactEnvelopes while keeping Wattle Ward's Symbolic Graph,
MutationPolicy, OracleNodes, and ControlNodes strictly isolated from Cartography's
periodic Neo4j sync/cleanup jobs.
"""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enums import (
    DataSensitivity,
    EnvironmentKind,
    ExposureTier,
    FactType,
    NodeType,
    RolloutState,
    TrustRing,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.facts import (
    DeploymentFactPayload,
    EndpointFactPayload,
    EnvironmentFactPayload,
    FactEnvelope,
    ServiceFactPayload,
    VulnerabilityFactPayload,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.facts import EnqueueReceipt, FactQueue
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider

# Canonical read-only Cypher queries against Cartography's Neo4j schema using incremental
# `lastupdated > $since_update_tag` watermarking so Wattle Ward never mutates Neo4j.
CARTOGRAPHY_CYPHER_QUERIES: dict[str, str] = {
    "environments": (
        "MATCH (e) "
        "WHERE (e:AWSAccount OR e:GCPProject OR e:KubernetesCluster OR e:KubernetesNamespace) "
        "AND coalesce(e.lastupdated, 0) > $since_update_tag "
        "RETURN labels(e) AS labels, e.id AS id, coalesce(e.name, e.displayname, e.id) AS name, "
        "e.cluster_name AS cluster_name, e.environment AS environment, e.tier AS tier, "
        "e.application_id AS application_id, e.base_url AS base_url, "
        "e.compliance_domains AS compliance_domains, e.lastupdated AS lastupdated"
    ),
    "services": (
        "MATCH (s) "
        "WHERE (s:GitHubRepository OR s:ECSService OR s:KubernetesDeployment "
        "OR s:GCPCloudRunService) "
        "AND coalesce(s.lastupdated, 0) > $since_update_tag "
        "RETURN labels(s) AS labels, s.id AS id, coalesce(s.name, s.fullname, s.id) AS name, "
        "s.giturl AS repo_url, s.namespace AS namespace, s.cluster_name AS cluster_name, "
        "s.application_id AS application_id, s.environment_id AS environment_id, "
        "s.trust_ring AS trust_ring, s.codeowners AS codeowners, "
        "s.data_sensitivity AS data_sensitivity, s.archived AS deprecated, "
        "s.lastupdated AS lastupdated"
    ),
    "deployments": (
        "MATCH (d) "
        "WHERE (d:KubernetesDeployment OR d:ECSService OR d:GCPCloudRunService) "
        "AND coalesce(d.lastupdated, 0) > $since_update_tag "
        "RETURN labels(d) AS labels, d.id AS id, coalesce(d.name, d.id) AS name, "
        "d.service_id AS service_id, d.environment_id AS environment_id, "
        "d.namespace AS namespace, d.cluster_name AS cluster_name, "
        "d.image_digest AS image_digest, d.commit_sha AS commit_sha, "
        "d.version_tag AS version_tag, coalesce(d.replicas, 1) AS replica_count, "
        "d.rollout_state AS rollout_state, d.lastupdated AS lastupdated"
    ),
    "endpoints": (
        "MATCH (ep) "
        "WHERE (ep:LoadBalancerV2 OR ep:APIGatewayRestAPI OR ep:KubernetesIngress "
        "OR ep:GCPForwardingRule) "
        "AND coalesce(ep.lastupdated, 0) > $since_update_tag "
        "RETURN labels(ep) AS labels, ep.id AS id, ep.service_id AS service_id, "
        "coalesce(ep.service_name, ep.name, ep.dnsname, ep.id) AS service_name, "
        "coalesce(ep.method, 'ANY') AS method, coalesce(ep.path, '/') AS path, "
        "coalesce(ep.protocol, ep.scheme, 'https') AS protocol, "
        "coalesce(ep.exposed_internet, ep.scheme = 'internet-facing', false) AS exposed_internet, "
        "coalesce(ep.auth_scheme, 'unknown') AS auth_scheme, "
        "ep.dnsname AS dnsname, ep.lastupdated AS lastupdated"
    ),
    "ownership_updates": (
        "MATCH (t)-[:ADMIN|MAINTAIN|WRITE|OWNS]->(r:GitHubRepository) "
        "WHERE (t:GitHubTeam OR t:OktaGroup) "
        "AND coalesce(r.lastupdated, 0) > $since_update_tag "
        "RETURN r.id AS repo_id, coalesce(r.name, r.fullname) AS service_name, "
        "collect(DISTINCT coalesce(t.slug, t.name)) AS codeowners, "
        "max(coalesce(r.lastupdated, 0)) AS lastupdated"
    ),
    "vulnerabilities": (
        "MATCH (v:CVE) "
        "WHERE coalesce(v.lastupdated, 0) > $since_update_tag "
        "OPTIONAL MATCH (img)-[:HAS_VULNERABILITY|AFFECTED_BY]-(v) "
        "RETURN v.id AS cve_id, v.cwe_id AS cwe_id, "
        "coalesce(v.cvss_score, v.severity_score, 0.0) AS cvss_score, "
        "v.severity AS severity, v.service_id AS service_id, "
        "coalesce(v.service_name, img.repository_name, '') AS service_name, "
        "v.package_name AS affected_package, v.package_version AS affected_version, "
        "v.lastupdated AS lastupdated"
    ),
    "service_blast_radius_context": (
        "MATCH (s) "
        "WHERE (s:KubernetesDeployment OR s:ECSService OR s:GCPCloudRunService "
        "OR s:GitHubRepository) "
        "AND (s.name = $service_name OR s.id = $service_id OR s.fullname ENDS WITH $service_suffix) "
        "OPTIONAL MATCH (ep)-[:ROUTES_TO|EXPOSES|TARGETS*1..2]->(s) "
        "WHERE ep:LoadBalancerV2 OR ep:APIGatewayRestAPI OR ep:KubernetesIngress "
        "OPTIONAL MATCH (s)-[:RUNS_AS|ASSUMES_ROLE|HAS_ROLE*1..2]->(role)-[:CAN_READ|HAS_ACCESS*1..2]->(data) "
        "WHERE data:S3Bucket OR data:GCSBucket OR data:RDSInstance OR data:SecretsManagerSecret "
        "RETURN s.id AS service_id, coalesce(s.name, s.fullname) AS service_name, "
        "collect(DISTINCT {id: ep.id, dnsname: ep.dnsname, path: coalesce(ep.path, '/'), "
        "exposed_internet: coalesce(ep.exposed_internet, ep.scheme = 'internet-facing', false)}) "
        "AS endpoints, "
        "collect(DISTINCT {role: coalesce(role.arn, role.name), "
        "resource: coalesce(data.name, data.id), labels: labels(data), "
        "sensitivity: data.data_sensitivity}) AS data_paths"
    ),
}

_SEVERITY_TO_CVSS: dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "moderate": 5.5,
    "low": 3.0,
    "info": 1.0,
}


def _infer_env_kind(name: str, raw_kind: str | None = None) -> EnvironmentKind:
    text = f"{raw_kind or ''} {name}".lower()
    if "prod" in text:
        return EnvironmentKind.PRODUCTION
    if "stag" in text:
        return EnvironmentKind.STAGING
    if "canary" in text:
        return EnvironmentKind.CANARY
    if "qa" in text:
        return EnvironmentKind.QA
    if "preview" in text or "pr-" in text:
        return EnvironmentKind.PR_PREVIEW
    return EnvironmentKind.DEV


def _infer_trust_ring(env_kind: EnvironmentKind, raw_tier: Any = None) -> TrustRing:
    if raw_tier is not None:
        raw_str = str(raw_tier).strip().lower()
        for ring in TrustRing:
            if ring.value == raw_str:
                return ring
    if env_kind == EnvironmentKind.PRODUCTION:
        return TrustRing.RING_0
    if env_kind in {EnvironmentKind.STAGING, EnvironmentKind.CANARY}:
        return TrustRing.RING_1
    return TrustRing.RING_2


def _parse_sensitivity(raw: Any) -> list[DataSensitivity]:
    if not raw:
        return []
    items = [raw] if isinstance(raw, str) else list(raw)
    parsed: list[DataSensitivity] = []
    for item in items:
        label = str(item).strip().lower()
        for ds in DataSensitivity:
            if ds.value == label and ds not in parsed:
                parsed.append(ds)
    return parsed


def _severity_to_cvss(score: Any, label: Any = None) -> float:
    if isinstance(score, (int, float)) and float(score) > 0.0:
        return max(0.0, min(10.0, float(score)))
    if label:
        key = str(label).strip().lower()
        if key in _SEVERITY_TO_CVSS:
            return _SEVERITY_TO_CVSS[key]
        try:
            return max(0.0, min(10.0, float(key)))
        except ValueError:
            pass
    return 0.0


def _normalize_service_id(raw_id: Any, raw_name: Any) -> str:
    if raw_id and str(raw_id).startswith("svc:"):
        return str(raw_id)
    base = str(raw_name or raw_id or "unknown").strip()
    short = base.split("/")[-1] if "/" in base else base
    return short if short.startswith("svc:") else f"svc:{short}"


def normalize_cartography_environment(row: dict[str, Any]) -> FactEnvelope | None:
    """Convert a Cartography AWSAccount / GCPProject / K8s Cluster or Namespace row to a FactEnvelope."""
    raw_id = str(row.get("id") or "").strip()
    name = str(row.get("name") or raw_id).strip()
    if not name:
        return None
    if name in {"kube-system", "kube-public", "kube-node-lease"}:
        return None
    cluster = str(row.get("cluster_name") or "").strip()
    env_id = (
        raw_id
        if raw_id.startswith("env:")
        else (f"env:{cluster}:{name}" if cluster else f"env:{name}")
    )
    env_kind = _infer_env_kind(name, str(row.get("environment") or ""))
    tier = _infer_trust_ring(env_kind, row.get("tier"))
    app_id = str(row["application_id"]) if row.get("application_id") else None
    base_url = str(row["base_url"]) if row.get("base_url") else None
    compliance = [str(c) for c in (row.get("compliance_domains") or []) if str(c).strip()]
    update_tag = str(row.get("lastupdated") or "0")

    return FactEnvelope(
        fact_type=FactType.ENVIRONMENT_OBSERVED,
        source_watcher="cartography",
        external_delivery_id=f"cartography:env:{env_id}:tag:{update_tag}",
        ordering_key=app_id or env_id,
        subject_node_id=env_id,
        subject_node_type=NodeType.ENVIRONMENT,
        payload=EnvironmentFactPayload(
            name=name,
            environment_kind=env_kind,
            application_id=app_id,
            tier=tier,
            exposure_tier=(
                ExposureTier.INTERNET_FACING
                if bool(row.get("exposed_internet"))
                else ExposureTier.INTERNAL_VPC
            ),
            compliance_domains=compliance,
            cloud_account_ref=cluster or raw_id or None,
            base_url=base_url,
            repro_target_eligible=(env_kind != EnvironmentKind.PRODUCTION and bool(base_url)),
        ),
    ).with_computed_hash()


def normalize_cartography_service(row: dict[str, Any]) -> FactEnvelope | None:
    """Convert a Cartography GitHubRepository / ECSService / K8sDeployment / CloudRun row to SERVICE_OBSERVED."""
    raw_name = str(row.get("name") or row.get("id") or "").strip()
    if not raw_name:
        return None
    svc_id = _normalize_service_id(row.get("id"), raw_name)
    short_name = raw_name.split("/")[-1] if "/" in raw_name else raw_name
    app_id = str(row["application_id"]) if row.get("application_id") else None
    env_id_raw = row.get("environment_id")
    if env_id_raw:
        env_id: str | None = (
            str(env_id_raw) if str(env_id_raw).startswith("env:") else f"env:{env_id_raw}"
        )
    elif row.get("namespace"):
        cluster = str(row.get("cluster_name") or "").strip()
        ns = str(row["namespace"])
        env_id = f"env:{cluster}:{ns}" if cluster else f"env:{ns}"
    else:
        env_id = None

    env_kind = _infer_env_kind(env_id or short_name)
    tier = _infer_trust_ring(env_kind, row.get("trust_ring"))
    codeowners = [str(c) for c in (row.get("codeowners") or []) if str(c).strip()]
    update_tag = str(row.get("lastupdated") or "0")

    return FactEnvelope(
        fact_type=FactType.SERVICE_OBSERVED,
        source_watcher="cartography",
        external_delivery_id=f"cartography:svc:{svc_id}:tag:{update_tag}",
        ordering_key=app_id or svc_id,
        subject_node_id=svc_id,
        subject_node_type=NodeType.SERVICE,
        payload=ServiceFactPayload(
            name=short_name,
            repo_url=str(row.get("repo_url") or ""),
            commit_sha=str(row.get("commit_sha") or ""),
            codeowners=codeowners,
            git_velocity_owner=row.get("git_velocity_owner"),
            routing_issue_queue_ref=row.get("routing_issue_queue_ref"),
            trust_ring=tier,
            data_sensitivity=_parse_sensitivity(row.get("data_sensitivity")),
            deprecated=bool(row.get("deprecated", False)),
            application_id=app_id,
            environment_id=env_id,
        ),
    ).with_computed_hash()


def normalize_cartography_deployment(row: dict[str, Any]) -> FactEnvelope | None:
    """Convert a Cartography K8sDeployment / ECSService / CloudRun row to DEPLOYMENT_OBSERVED."""
    raw_name = str(row.get("name") or row.get("service_id") or "").strip()
    if not raw_name:
        return None
    svc_id = _normalize_service_id(row.get("service_id"), raw_name)
    if row.get("environment_id"):
        raw_env = str(row["environment_id"])
        env_id = raw_env if raw_env.startswith("env:") else f"env:{raw_env}"
    else:
        cluster = str(row.get("cluster_name") or "").strip()
        ns = str(row.get("namespace") or "default")
        env_id = f"env:{cluster}:{ns}" if cluster else f"env:{ns}"

    dep_id = f"dep:{svc_id}:{env_id}"
    raw_rollout = str(row.get("rollout_state") or "").strip().lower()
    rollout = RolloutState.PROD_100
    matched_explicit = False
    for state in RolloutState:
        if state.value == raw_rollout:
            rollout = state
            matched_explicit = True
            break
    if not matched_explicit:
        env_kind = _infer_env_kind(env_id)
        rollout = (
            RolloutState.PROD_100 if env_kind == EnvironmentKind.PRODUCTION else RolloutState.CANARY
        )

    update_tag = str(row.get("lastupdated") or "0")
    return FactEnvelope(
        fact_type=FactType.DEPLOYMENT_OBSERVED,
        source_watcher="cartography",
        external_delivery_id=f"cartography:dep:{dep_id}:tag:{update_tag}",
        ordering_key=str(row.get("application_id") or svc_id),
        subject_node_id=dep_id,
        subject_node_type=NodeType.DEPLOYMENT,
        payload=DeploymentFactPayload(
            service_id=svc_id,
            environment_id=env_id,
            rollout_state=rollout,
            image_digest=str(row.get("image_digest") or ""),
            commit_sha=str(row.get("commit_sha") or ""),
            version_tag=str(row.get("version_tag") or ""),
            replica_count=max(0, int(row.get("replica_count", 1) or 1)),
        ),
    ).with_computed_hash()


def normalize_cartography_endpoint(row: dict[str, Any]) -> FactEnvelope | None:
    """Convert a Cartography LoadBalancerV2 / APIGateway / K8sIngress / ForwardingRule row."""
    svc_id = _normalize_service_id(row.get("service_id"), row.get("service_name") or row.get("id"))
    if svc_id == "svc:unknown":
        return None
    method = str(row.get("method") or "ANY").upper()
    path = str(row.get("path") or "/")
    raw_ep_id = str(row.get("id") or "").strip()
    ep_id = raw_ep_id if raw_ep_id.startswith("ep:") else f"ep:{svc_id}/{method}{path}"
    exposed = bool(row.get("exposed_internet", False))
    ingress = ExposureTier.INTERNET_FACING if exposed else ExposureTier.INTERNAL_VPC
    update_tag = str(row.get("lastupdated") or "0")

    return FactEnvelope(
        fact_type=FactType.ENDPOINT_OBSERVED,
        source_watcher="cartography",
        external_delivery_id=f"cartography:ep:{ep_id}:tag:{update_tag}",
        ordering_key=str(row.get("application_id") or svc_id),
        subject_node_id=ep_id,
        subject_node_type=NodeType.ENDPOINT,
        payload=EndpointFactPayload(
            service_id=svc_id,
            method=method,
            path=path,
            protocol=str(row.get("protocol") or "https"),
            ingress=ingress,
            auth_scheme=str(row.get("auth_scheme") or "unknown"),
        ),
    ).with_computed_hash()


def normalize_cartography_ownership(row: dict[str, Any]) -> FactEnvelope | None:
    """Convert a Cartography GitHubTeam / OktaGroup repo ownership row into a partial Service update."""
    svc_name = str(row.get("service_name") or "").strip()
    if not svc_name:
        return None
    codeowners = [str(c) for c in (row.get("codeowners") or []) if str(c).strip()]
    if not codeowners:
        return None
    svc_id = _normalize_service_id(row.get("service_id"), svc_name)
    formatted_owners = [c if c.startswith("@") else f"@{c}" for c in codeowners]
    update_tag = str(row.get("lastupdated") or "0")

    return FactEnvelope(
        fact_type=FactType.SERVICE_OBSERVED,
        source_watcher="cartography",
        external_delivery_id=f"cartography:owners:{svc_id}:tag:{update_tag}",
        ordering_key=svc_id,
        subject_node_id=svc_id,
        subject_node_type=NodeType.SERVICE,
        payload=ServiceFactPayload(
            codeowners=formatted_owners,
            partial_update=True,
        ),
    ).with_computed_hash()


def normalize_cartography_vulnerability(row: dict[str, Any]) -> FactEnvelope | None:
    """Convert a Cartography CVE / ECRImage / ArtifactAnalysis row into VULNERABILITY_OBSERVED."""
    cve_id = str(row.get("cve_id") or "").strip()
    if not cve_id:
        return None
    svc_id = _normalize_service_id(row.get("service_id"), row.get("service_name") or "unknown")
    vuln_id = str(row.get("node_id") or f"vuln:{cve_id}:{svc_id.removeprefix('svc:')}")
    cvss = _severity_to_cvss(row.get("cvss_score"), row.get("severity"))
    update_tag = str(row.get("lastupdated") or "0")

    return FactEnvelope(
        fact_type=FactType.VULNERABILITY_OBSERVED,
        source_watcher="cartography",
        external_delivery_id=f"cartography:cve:{vuln_id}:tag:{update_tag}",
        ordering_key=svc_id,
        subject_node_id=vuln_id,
        subject_node_type=NodeType.VULNERABILITY,
        payload=VulnerabilityFactPayload(
            source_type=VulnerabilitySourceType.CVE,
            cve_id=cve_id,
            cwe_id=str(row["cwe_id"]) if row.get("cwe_id") else None,
            cwe_severity=cvss,
            affected_service=svc_id,
            affected_package=str(row["affected_package"]) if row.get("affected_package") else None,
            affected_version=str(row["affected_version"]) if row.get("affected_version") else None,
        ),
    ).with_computed_hash()


def normalize_cartography_snapshot(snapshot: dict[str, Any]) -> list[FactEnvelope]:
    """Normalize a full or incremental Cartography snapshot dict into ordered FactEnvelopes.

    Emits in causal order: environments -> services -> ownership_updates -> deployments
    -> endpoints -> vulnerabilities so downstream edges link cleanly during reconciliation.
    """
    facts: list[FactEnvelope] = []
    for env_row in snapshot.get("environments") or []:
        if isinstance(env_row, dict):
            f = normalize_cartography_environment(env_row)
            if f is not None:
                facts.append(f)
    for svc_row in snapshot.get("services") or []:
        if isinstance(svc_row, dict):
            f = normalize_cartography_service(svc_row)
            if f is not None:
                facts.append(f)
    for owner_row in snapshot.get("ownership_updates") or []:
        if isinstance(owner_row, dict):
            f = normalize_cartography_ownership(owner_row)
            if f is not None:
                facts.append(f)
    for dep_row in snapshot.get("deployments") or []:
        if isinstance(dep_row, dict):
            f = normalize_cartography_deployment(dep_row)
            if f is not None:
                facts.append(f)
    for ep_row in snapshot.get("endpoints") or []:
        if isinstance(ep_row, dict):
            f = normalize_cartography_endpoint(ep_row)
            if f is not None:
                facts.append(f)
    for vuln_row in snapshot.get("vulnerabilities") or []:
        if isinstance(vuln_row, dict):
            f = normalize_cartography_vulnerability(vuln_row)
            if f is not None:
                facts.append(f)
    return facts


class CartographySnapshotWatcher:
    """Zero-touch push/webhook watcher ingesting Cartography graph snapshots into FactQueue."""

    def __init__(
        self,
        *,
        fact_queue: FactQueue,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._fact_queue = fact_queue
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def ingest_snapshot(
        self,
        snapshot: dict[str, Any],
        *,
        delivery_id: str | None = None,
    ) -> list[EnqueueReceipt]:
        """Normalize a Cartography sync snapshot and enqueue every FactEnvelope onto FactQueue."""
        facts = normalize_cartography_snapshot(snapshot)
        receipts: list[EnqueueReceipt] = []
        for idx, fact in enumerate(facts):
            if delivery_id:
                fact = fact.model_copy(
                    update={"external_delivery_id": f"{delivery_id}:{idx}:{fact.subject_node_id}"}
                ).with_computed_hash()
            receipt = await self._fact_queue.enqueue(fact)
            receipts.append(receipt)
            self._telemetry.metrics.increment(
                MetricNames.FACTS_ENQUEUED_TOTAL,
                tags={
                    "fact_type": fact.fact_type.value,
                    "source_watcher": "cartography",
                    "deduplicated": str(receipt.deduplicated).lower(),
                },
            )
        return receipts
