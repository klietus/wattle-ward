"""KubernetesTopologyNormalizer — zero-touch K8s Namespace/Deployment/Ingress -> FactEnvelope mapper."""

from __future__ import annotations

from typing import Any

from wattle_ward_core.domain.enums import (
    EnvironmentKind,
    ExposureTier,
    FactType,
    NodeType,
    RolloutState,
    TrustRing,
)
from wattle_ward_core.domain.facts import (
    DeploymentFactPayload,
    EndpointFactPayload,
    EnvironmentFactPayload,
    FactEnvelope,
    ServiceFactPayload,
)


def _infer_env_kind(namespace: str, labels: dict[str, str]) -> EnvironmentKind:
    raw = (labels.get("wattle-ward/environment-kind") or labels.get("env") or namespace).lower()
    if "prod" in raw:
        return EnvironmentKind.PRODUCTION
    if "stag" in raw:
        return EnvironmentKind.STAGING
    if "qa" in raw:
        return EnvironmentKind.QA
    if "canary" in raw:
        return EnvironmentKind.CANARY
    if "preview" in raw or "pr-" in raw:
        return EnvironmentKind.PR_PREVIEW
    return EnvironmentKind.DEV


def _infer_trust_ring(env_kind: EnvironmentKind, labels: dict[str, str]) -> TrustRing:
    explicit = labels.get("wattle-ward/trust-ring", "").lower()
    for ring in TrustRing:
        if ring.value == explicit:
            return ring
    if env_kind == EnvironmentKind.PRODUCTION:
        return TrustRing.RING_0
    if env_kind in {EnvironmentKind.STAGING, EnvironmentKind.CANARY}:
        return TrustRing.RING_1
    return TrustRing.RING_2


def normalize_k8s_namespace(
    ns_obj: dict[str, Any],
    *,
    cluster_name: str = "default",
) -> FactEnvelope | None:
    """Convert a Kubernetes Namespace JSON object into an ENVIRONMENT_OBSERVED FactEnvelope."""
    meta = ns_obj.get("metadata") or {}
    name = str(meta.get("name") or "")
    if not name or name in {"kube-system", "kube-public", "kube-node-lease"}:
        return None
    labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
    annotations = {str(k): str(v) for k, v in (meta.get("annotations") or {}).items()}
    env_kind = _infer_env_kind(name, labels)
    tier = _infer_trust_ring(env_kind, labels)
    app_label = labels.get("app.kubernetes.io/part-of") or labels.get("app")
    app_id = f"app:{app_label}" if app_label else None
    env_id = f"env:{cluster_name}:{name}"
    base_url = annotations.get("wattle-ward/base-url")
    compliance = [
        c.strip() for c in labels.get("wattle-ward/compliance", "").split(",") if c.strip()
    ]
    resource_version = str(meta.get("resourceVersion") or "0")

    return FactEnvelope(
        fact_type=FactType.ENVIRONMENT_OBSERVED,
        source_watcher="kubernetes",
        external_delivery_id=f"k8s:{cluster_name}:ns:{name}:rv:{resource_version}",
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
                if labels.get("wattle-ward/exposure") == "internet_facing"
                else ExposureTier.INTERNAL_VPC
            ),
            compliance_domains=compliance,
            cloud_account_ref=cluster_name,
            base_url=base_url,
            repro_target_eligible=env_kind != EnvironmentKind.PRODUCTION and bool(base_url),
        ),
    ).with_computed_hash()


def normalize_k8s_deployment(
    dep_obj: dict[str, Any],
    *,
    cluster_name: str = "default",
) -> list[FactEnvelope]:
    """Convert a Kubernetes Deployment object into SERVICE_OBSERVED + DEPLOYMENT_OBSERVED facts."""
    meta = dep_obj.get("metadata") or {}
    name = str(meta.get("name") or "")
    namespace = str(meta.get("namespace") or "default")
    if not name:
        return []
    labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
    spec = dep_obj.get("spec") or {}
    status = dep_obj.get("status") or {}
    env_kind = _infer_env_kind(namespace, labels)
    env_id = f"env:{cluster_name}:{namespace}"
    app_label = labels.get("app.kubernetes.io/part-of") or labels.get("app") or name
    app_id = f"app:{app_label}"
    svc_id = f"svc:{name}"
    dep_id = f"dep:{svc_id}:{env_id}"

    desired = int(spec.get("replicas", 1))
    ready = int(status.get("readyReplicas", 0))
    if ready <= 0:
        rollout = RolloutState.PENDING
    elif env_kind == EnvironmentKind.PRODUCTION and ready >= desired:
        rollout = RolloutState.PROD_100
    else:
        rollout = RolloutState.CANARY

    containers = ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
    image = (
        str(containers[0].get("image", ""))
        if containers and isinstance(containers[0], dict)
        else ""
    )
    resource_version = str(meta.get("resourceVersion") or "0")

    return [
        FactEnvelope(
            fact_type=FactType.SERVICE_OBSERVED,
            source_watcher="kubernetes",
            external_delivery_id=f"k8s:{cluster_name}:svc:{namespace}/{name}:rv:{resource_version}",
            ordering_key=app_id,
            subject_node_id=svc_id,
            subject_node_type=NodeType.SERVICE,
            payload=ServiceFactPayload(
                name=name,
                application_id=app_id,
                environment_id=env_id,
                trust_ring=_infer_trust_ring(env_kind, labels),
            ),
        ).with_computed_hash(),
        FactEnvelope(
            fact_type=FactType.DEPLOYMENT_OBSERVED,
            source_watcher="kubernetes",
            external_delivery_id=f"k8s:{cluster_name}:dep:{namespace}/{name}:rv:{resource_version}",
            ordering_key=app_id,
            subject_node_id=dep_id,
            subject_node_type=NodeType.DEPLOYMENT,
            payload=DeploymentFactPayload(
                service_id=svc_id,
                environment_id=env_id,
                rollout_state=rollout,
                image_digest=image,
                version_tag=image.split(":")[-1] if ":" in image else "",
                replica_count=ready or desired,
            ),
        ).with_computed_hash(),
    ]


def normalize_k8s_ingress(
    ing_obj: dict[str, Any],
    *,
    cluster_name: str = "default",
) -> list[FactEnvelope]:
    """Convert a Kubernetes Ingress object into INTERNET_FACING ENDPOINT_OBSERVED facts."""
    meta = ing_obj.get("metadata") or {}
    name = str(meta.get("name") or "")
    namespace = str(meta.get("namespace") or "default")
    resource_version = str(meta.get("resourceVersion") or "0")
    spec = ing_obj.get("spec") or {}
    rules = spec.get("rules") or []

    facts: list[FactEnvelope] = []
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        http_cfg = rule.get("http") or {}
        for p_idx, path_entry in enumerate(http_cfg.get("paths") or []):
            if not isinstance(path_entry, dict):
                continue
            path = str(path_entry.get("path") or "/")
            backend = (path_entry.get("backend") or {}).get("service") or {}
            svc_name = str(backend.get("name") or name)
            svc_id = f"svc:{svc_name}"
            ep_id = f"ep:{svc_id}/ANY{path}"
            facts.append(
                FactEnvelope(
                    fact_type=FactType.ENDPOINT_OBSERVED,
                    source_watcher="kubernetes",
                    external_delivery_id=(
                        f"k8s:{cluster_name}:ing:{namespace}/{name}:{idx}:{p_idx}:rv:{resource_version}"
                    ),
                    ordering_key=svc_id,
                    subject_node_id=ep_id,
                    subject_node_type=NodeType.ENDPOINT,
                    payload=EndpointFactPayload(
                        service_id=svc_id,
                        method="ANY",
                        path=path,
                        protocol="https" if spec.get("tls") else "http",
                        ingress=ExposureTier.INTERNET_FACING,
                    ),
                ).with_computed_hash()
            )
    return facts
