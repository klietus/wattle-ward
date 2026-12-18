"""OutOfBandRepoWatcher — zero-touch repo poller for dependency CVEs, CODEOWNERS & OpenAPI routes."""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from typing import Any

from wattle_ward_core.domain.enums import (
    ExposureTier,
    FactType,
    NodeType,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.facts import (
    EndpointFactPayload,
    FactEnvelope,
    ServiceFactPayload,
    VulnerabilityFactPayload,
)
from wattle_ward_core.ports.enrichment import RepoInspector

AdvisoryLookupFn = Callable[[str, str | None], Awaitable[list[dict[str, Any]]]]
RepoFileReaderFn = Callable[[str, str], Awaitable[str | None]]

_CODEOWNERS_HANDLE_RE = re.compile(r"@[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?")
_YAML_PATH_RE = re.compile(r"^\s{2}(/[A-Za-z0-9_./{}-]+):\s*$")
_YAML_METHOD_RE = re.compile(r"^\s{4}(get|post|put|patch|delete|head|options):\s*$", re.IGNORECASE)
_SEVERITY_TO_CVSS: dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "moderate": 5.5,
    "low": 3.0,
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


def _parse_codeowners(content: str) -> list[str]:
    owners: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for handle in _CODEOWNERS_HANDLE_RE.findall(stripped):
            if handle not in owners:
                owners.append(handle)
    return owners


def _parse_openapi_routes(content: str) -> list[tuple[str, str]]:
    """Extract (METHOD, /path) pairs from OpenAPI JSON or standard OpenAPI YAML without PyYAML."""
    stripped = content.strip()
    routes: list[tuple[str, str]] = []
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            return []
        paths = doc.get("paths") or {}
        if isinstance(paths, dict):
            for path, methods in paths.items():
                if not isinstance(methods, dict):
                    continue
                for method in methods:
                    if str(method).lower() in {
                        "get",
                        "post",
                        "put",
                        "patch",
                        "delete",
                        "head",
                        "options",
                    }:
                        routes.append((str(method).upper(), str(path)))
        return routes

    current_path: str | None = None
    for line in content.splitlines():
        p_match = _YAML_PATH_RE.match(line)
        if p_match:
            current_path = p_match.group(1)
            continue
        if current_path:
            m_match = _YAML_METHOD_RE.match(line)
            if m_match:
                routes.append((m_match.group(1).upper(), current_path))
    return routes


class OutOfBandRepoWatcher:
    """Zero-touch PollingWatcher inspecting repositories out of band via RepoInspector.

    Discovers:
    1. Service ownership (`CODEOWNERS`) -> `SERVICE_OBSERVED`
    2. API routes (`openapi.json` / `openapi.yaml`) -> `ENDPOINT_OBSERVED`
    3. Vulnerable dependencies (via optional `advisory_lookup` over watched packages) -> `VULNERABILITY_OBSERVED`
    """

    def __init__(
        self,
        *,
        repo_inspector: RepoInspector,
        watched_packages: list[tuple[str, str | None]] | None = None,
        advisory_lookup: AdvisoryLookupFn | None = None,
        file_reader: RepoFileReaderFn | None = None,
        poll_interval_seconds: float = 300.0,
    ) -> None:
        self._inspector = repo_inspector
        self._watched_packages = list(watched_packages or [])
        self._advisory_lookup = advisory_lookup
        self._file_reader = file_reader
        self._interval = poll_interval_seconds

    @property
    def watcher_id(self) -> str:
        return "repo_out_of_band"

    @property
    def default_interval_seconds(self) -> float:
        return self._interval

    async def poll(self) -> list[FactEnvelope]:
        repos = await self._inspector.list_repositories()
        facts: list[FactEnvelope] = []

        # 1. Passive CODEOWNERS + OpenAPI route discovery (zero repo edits)
        for repo_id in repos:
            svc_name = repo_id.split("/")[-1]
            svc_id = f"svc:{svc_name}"
            codeowners: list[str] = []
            if self._file_reader is not None:
                for co_path in (".github/CODEOWNERS", "CODEOWNERS"):
                    raw_co = await self._file_reader(repo_id, co_path)
                    if raw_co:
                        codeowners = _parse_codeowners(raw_co)
                        break

                for spec_path in ("openapi.json", "openapi.yaml", "docs/openapi.yaml"):
                    raw_spec = await self._file_reader(repo_id, spec_path)
                    if raw_spec:
                        for method, path in _parse_openapi_routes(raw_spec):
                            ep_id = f"ep:{svc_id}/{method}{path}"
                            facts.append(
                                FactEnvelope(
                                    fact_type=FactType.ENDPOINT_OBSERVED,
                                    source_watcher=self.watcher_id,
                                    external_delivery_id=f"repo:{repo_id}:ep:{method}:{path}",
                                    ordering_key=f"repo:{repo_id}",
                                    subject_node_id=ep_id,
                                    subject_node_type=NodeType.ENDPOINT,
                                    payload=EndpointFactPayload(
                                        service_id=svc_id,
                                        method=method,
                                        path=path,
                                        ingress=ExposureTier.INTERNAL_VPC,
                                    ),
                                ).with_computed_hash()
                            )
                        break

            facts.append(
                FactEnvelope(
                    fact_type=FactType.SERVICE_OBSERVED,
                    source_watcher=self.watcher_id,
                    external_delivery_id=f"repo:{repo_id}:svc:{','.join(codeowners)}",
                    ordering_key=f"repo:{repo_id}",
                    subject_node_id=svc_id,
                    subject_node_type=NodeType.SERVICE,
                    payload=ServiceFactPayload(
                        name=svc_name,
                        repo_url=repo_id,
                        codeowners=codeowners,
                    ),
                ).with_computed_hash()
            )

        # 2. Out-of-band dependency advisory scan across watched packages
        for package_name, ecosystem in self._watched_packages:
            matches = await self._inspector.find_dependency_in_repos(
                package_name, ecosystem=ecosystem
            )
            if not matches:
                continue
            advisories = (
                await self._advisory_lookup(package_name, ecosystem)
                if self._advisory_lookup is not None
                else []
            )
            for match in matches:
                svc_name = match.repo_id.split("/")[-1]
                svc_id = f"svc:{svc_name}"
                for adv in advisories:
                    cve_id = str(adv.get("cve_id") or adv.get("id") or "")
                    if not cve_id:
                        continue
                    cwe_id = adv.get("cwe_id")
                    severity = _severity_to_cvss(adv.get("severity") or "high")
                    facts.append(
                        FactEnvelope(
                            fact_type=FactType.VULNERABILITY_OBSERVED,
                            source_watcher=self.watcher_id,
                            external_delivery_id=(
                                f"repo:{match.repo_id}:pkg:{package_name}:{cve_id}"
                            ),
                            ordering_key=f"repo:{match.repo_id}",
                            subject_node_id=f"vuln:{cve_id}:{svc_name}",
                            subject_node_type=NodeType.VULNERABILITY,
                            payload=VulnerabilityFactPayload(
                                source_type=VulnerabilitySourceType.CVE,
                                cve_id=cve_id,
                                cwe_id=str(cwe_id) if cwe_id else None,
                                cwe_severity=severity,
                                affected_service=svc_id,
                                affected_package=package_name,
                                affected_version=match.version_spec or None,
                            ),
                        ).with_computed_hash()
                    )

        return facts
