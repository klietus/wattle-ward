"""KubernetesHTTPPollingWatcher — zero-touch read-only K8s API poller emitting FactEnvelopes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.watchers.kubernetes_topology import (
    normalize_k8s_deployment,
    normalize_k8s_ingress,
    normalize_k8s_namespace,
)


@dataclass(frozen=True)
class KubernetesWatcherConfig:
    """Read-only Kubernetes cluster API configuration (ServiceAccount token, zero write perms)."""

    api_server_url: str
    cluster_name: str = "default"
    bearer_token: str | None = None
    namespaces: tuple[str, ...] = ()
    timeout_s: float = 10.0
    poll_interval_seconds: float = 60.0
    verify_ssl: bool = True


class KubernetesHTTPPollingWatcher:
    """Zero-touch PollingWatcher querying read-only Kubernetes API resources via HTTP."""

    def __init__(
        self,
        config: KubernetesWatcherConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    @property
    def watcher_id(self) -> str:
        return f"k8s:{self._config.cluster_name}"

    @property
    def default_interval_seconds(self) -> float:
        return self._config.poll_interval_seconds

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._config.bearer_token:
            headers["Authorization"] = f"Bearer {self._config.bearer_token}"
        return headers

    async def _fetch_items(self, client: httpx.AsyncClient, path: str) -> list[dict[str, Any]]:
        url = f"{self._config.api_server_url.rstrip('/')}{path}"
        resp = await client.get(url, headers=self._headers())
        if resp.status_code != 200:
            return []
        body = resp.json()
        raw_items = body.get("items") if isinstance(body, dict) else None
        if not isinstance(raw_items, list):
            return []
        return [item for item in raw_items if isinstance(item, dict)]

    async def poll(self) -> list[FactEnvelope]:
        facts: list[FactEnvelope] = []
        allowed_ns = set(self._config.namespaces)
        async with httpx.AsyncClient(
            timeout=self._config.timeout_s,
            verify=self._config.verify_ssl,
            transport=self._transport,
        ) as client:
            for ns in await self._fetch_items(client, "/api/v1/namespaces"):
                ns_name = str((ns.get("metadata") or {}).get("name") or "")
                if allowed_ns and ns_name not in allowed_ns:
                    continue
                fact = normalize_k8s_namespace(ns, cluster_name=self._config.cluster_name)
                if fact is not None:
                    facts.append(fact)

            for dep in await self._fetch_items(client, "/apis/apps/v1/deployments"):
                dep_ns = str((dep.get("metadata") or {}).get("namespace") or "default")
                if allowed_ns and dep_ns not in allowed_ns:
                    continue
                facts.extend(normalize_k8s_deployment(dep, cluster_name=self._config.cluster_name))

            for ing in await self._fetch_items(client, "/apis/networking.k8s.io/v1/ingresses"):
                ing_ns = str((ing.get("metadata") or {}).get("namespace") or "default")
                if allowed_ns and ing_ns not in allowed_ns:
                    continue
                facts.extend(normalize_k8s_ingress(ing, cluster_name=self._config.cluster_name))

        return facts
