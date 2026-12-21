"""Sidecar Neural-Plane Adapters — Decepticon (Red Cell) & AutoBot (Blue Cell) via HTTP or MCP.

Preserves all Neuro-Symbolic Separation invariants:
- External offensive/defensive sidecars (e.g., BitterSecurity/Decepticon and AutoBot) are strictly
  UNPRIVILEGED and hold zero write permissions to SymbolicGraphService or production controls.
- Every offensive Stage 1 invocation receives deterministic Rules of Engagement (RoE) that block
  production targets, cloud metadata endpoints, and C2/lateral-movement playbooks.
- Distilled `repro.sh` scripts pass deterministic safety filtering and MUST still pass Wattle Ward's
  independent Stage 2 virgin cold-boot verification before any vulnerability is confirmed.
"""

from __future__ import annotations

import base64
import fnmatch
import json
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import uuid6
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from wattle_ward_core.domain.enums import ControlType, OracleAssertionType
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import (
    MitigationProposal,
    OracleSpec,
    RemediationPatchProposal,
    ReportResultPayload,
    RulesOfEngagement,
)
from wattle_ward_core.ports.execution import SandboxHandle, SandboxRunner

from wattle_ward_local.llm_agents import LLMAgentError, validate_synthesized_script

_FORBIDDEN_OFFENSIVE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("sliver", "prohibited C2 implant"),
    ("meterpreter", "prohibited C2 payload"),
    ("msfvenom", "prohibited C2 payload generator"),
    ("mimikatz", "prohibited credential dumper"),
    ("bloodhound", "prohibited AD reconnaissance"),
    ("crontab", "prohibited persistence mechanism"),
    ("/etc/shadow", "prohibited host credential access"),
)

_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata",
    }
)


class SidecarAgentError(WattleWardError):
    """Raised when a Decepticon/AutoBot sidecar violates scope, schema, safety, or transport rules."""


class SidecarAgentConfig(BaseModel):
    """Typed configuration for an HTTP or MCP Streamable-HTTP external agent sidecar."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    endpoint_url: str
    protocol: Literal["http", "mcp"] = "http"
    tool_name: str = "execute"
    api_key: str | None = None
    timeout_s: float = Field(default=120.0, ge=1.0, le=1800.0)
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_playbooks: list[str] = Field(default_factory=lambda: ["web_app_exploit", "api_exploit"])
    prohibited_capabilities: list[str] = Field(
        default_factory=lambda: [
            "c2",
            "lateral_movement",
            "persistence",
            "credential_dumping",
            "active_directory_pivoting",
        ]
    )
    max_duration_s: int = Field(default=180, ge=5, le=1800)
    extra_headers: dict[str, str] = Field(default_factory=dict)


def _is_production_host(hostname: str) -> bool:
    host = hostname.strip().lower()
    if not host:
        return False
    labels = host.split(".")
    return any(
        label in {"prod", "production"} or label.startswith("prod-") or label.endswith("-prod")
        for label in labels
    )


def _host_matches_allowlist(hostname: str, allowed_hosts: list[str]) -> bool:
    host = hostname.strip().lower()
    return any(fnmatch.fnmatch(host, pattern.strip().lower()) for pattern in allowed_hosts)


def build_rules_of_engagement(
    vulnerability: VulnerabilityNode,
    sandbox: SandboxHandle,
    config: SidecarAgentConfig,
) -> RulesOfEngagement:
    """Construct deterministic Rules of Engagement for an offensive Stage 1 sidecar.

    Unconditionally blocks production hostnames, cloud metadata endpoints, and hosts outside
    `config.allowed_hosts` (when configured).
    """
    raw_target = (
        str(sandbox.metadata.get("target_url") or "")
        or str(sandbox.snapshot_id).removeprefix("target:")
    ).strip()

    parsed = urlparse(raw_target) if "://" in raw_target else None
    hostname = (parsed.hostname or "").lower() if parsed else ""

    if hostname:
        if hostname in _METADATA_HOSTS:
            raise SidecarAgentError(
                f"RoE violation: target host '{hostname}' is a blocked cloud metadata endpoint"
            )
        if _is_production_host(hostname):
            raise SidecarAgentError(
                f"RoE violation: target host '{hostname}' appears to be a production environment; "
                "offensive reproduction is restricted strictly to staging/isolated sandboxes"
            )
        if config.allowed_hosts and not _host_matches_allowlist(hostname, config.allowed_hosts):
            raise SidecarAgentError(
                f"RoE violation: target host '{hostname}' is not in allowed_hosts "
                f"{config.allowed_hosts}"
            )
    elif raw_target.lower().startswith(("prod:", "production:")):
        raise SidecarAgentError(
            f"RoE violation: snapshot '{raw_target}' appears to be a production target"
        )

    effective_allowed = list(config.allowed_hosts)
    if hostname and hostname not in effective_allowed:
        effective_allowed.append(hostname)

    return RulesOfEngagement(
        target_url=raw_target or f"sandbox://{sandbox.sandbox_id}/{vulnerability.affected_service}",
        allowed_hosts=effective_allowed,
        allowed_playbooks=list(config.allowed_playbooks),
        prohibited_capabilities=list(config.prohibited_capabilities),
        max_duration_s=config.max_duration_s,
        single_target_only=True,
        production_target_blocked=True,
    )


def validate_sidecar_repro_script(script: str) -> str:
    """Enforce base script safety plus offensive-tool/C2 prohibition on distilled repro.sh."""
    try:
        cleaned = validate_synthesized_script(script)
    except LLMAgentError as exc:
        raise SidecarAgentError(str(exc)) from exc

    lowered = cleaned.lower()
    for pattern, reason in _FORBIDDEN_OFFENSIVE_PATTERNS:
        if pattern in lowered:
            raise SidecarAgentError(
                f"Distilled repro_script rejected by offensive safety filter ({reason})"
            )
    return cleaned


class SidecarAgentClient:
    """Async transport client for external Decepticon / AutoBot sidecars over HTTP or MCP JSON-RPC."""

    def __init__(
        self,
        config: SidecarAgentConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport

    async def invoke(
        self,
        *,
        tool_name: str | None = None,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            **self.config.extra_headers,
        }
        if self.config.api_key:
            headers.setdefault("Authorization", f"Bearer {self.config.api_key}")

        selected_tool = tool_name or self.config.tool_name
        if self.config.protocol == "mcp":
            body: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": f"ww-{uuid6.uuid7()}",
                "method": "tools/call",
                "params": {
                    "name": selected_tool,
                    "arguments": arguments,
                },
            }
        else:
            body = {
                "tool": selected_tool,
                "arguments": arguments,
            }

        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_s,
                transport=self._transport,
            ) as client:
                resp = await client.post(self.config.endpoint_url, headers=headers, json=body)
        except httpx.HTTPError as exc:
            raise SidecarAgentError(
                f"Sidecar '{selected_tool}' transport failed ({type(exc).__name__}): {exc}"
            ) from exc

        if resp.status_code >= 400:
            raise SidecarAgentError(
                f"Sidecar '{selected_tool}' returned HTTP {resp.status_code}: {resp.text[:300]}"
            )

        try:
            raw = resp.json()
        except json.JSONDecodeError as exc:
            raise SidecarAgentError(f"Sidecar returned non-JSON response: {exc}") from exc

        if not isinstance(raw, dict):
            raise SidecarAgentError("Sidecar JSON response must be an object")

        if self.config.protocol == "mcp":
            return self._unwrap_mcp_result(raw)
        if isinstance(raw.get("result"), dict):
            return dict(raw["result"])
        return raw

    @staticmethod
    def _unwrap_mcp_result(raw: dict[str, Any]) -> dict[str, Any]:
        if raw.get("error"):
            raise SidecarAgentError(f"MCP sidecar returned error: {raw['error']}")
        result = raw.get("result")
        if not isinstance(result, dict):
            raise SidecarAgentError("MCP sidecar response missing 'result' object")
        if result.get("isError"):
            raise SidecarAgentError(f"MCP tool call reported error: {result}")
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return dict(structured)
        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    text = str(item.get("text") or "").strip()
                    if not text:
                        continue
                    try:
                        parsed = json.loads(text)
                    except json.JSONDecodeError as exc:
                        raise SidecarAgentError(
                            f"MCP sidecar text content is not valid JSON: {exc}"
                        ) from exc
                    if isinstance(parsed, dict):
                        return parsed
        raise SidecarAgentError("MCP sidecar response contained no JSON object payload")


class _DistilledReproSchema(BaseModel):
    model_config = ConfigDict(extra="ignore")

    repro_script: str
    assertion_type: OracleAssertionType = OracleAssertionType.HTTP_STATUS
    expected_value: str
    session_summary: str = ""
    playbook_used: str = ""


class _AutoBotMitigationSchema(BaseModel):
    model_config = ConfigDict(extra="ignore")

    control_type: ControlType = ControlType.WAF_RULE
    mitigation_artifact: str
    rollback_spec: str
    target_cwe_id: str | None = None
    rationale: str = ""


class _AutoBotRemediationSchema(BaseModel):
    model_config = ConfigDict(extra="ignore")

    target_files: list[str] = Field(min_length=1)
    unified_diff: str
    summary: str
    line_churn: int = Field(default=1, ge=0)


class DecepticonSynthesisAgent:
    """Stage 1 SynthesisAgent backed by a BitterSecurity/Decepticon sidecar (HTTP or MCP).

    Sends locked-down Rules of Engagement + enrichment hypotheses, receives a distilled
    self-contained `repro.sh` + `OracleSpec`, filters out any C2/destructive constructs, and
    smoke-tests it in the Stage 1 sandbox. Independent Stage 2 cold-boot validation remains the
    sole authority to confirm exploitability.
    """

    def __init__(
        self,
        config: SidecarAgentConfig,
        *,
        client: SidecarAgentClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._client = client or SidecarAgentClient(config, transport=transport)

    async def synthesize_reproduction(
        self,
        vulnerability: VulnerabilityNode,
        sandbox: SandboxHandle,
        runner: SandboxRunner,
    ) -> ReportResultPayload:
        roe = build_rules_of_engagement(vulnerability, sandbox, self._config)
        arguments: dict[str, Any] = {
            "output_contract": "ReportResultPayload",
            "distill_standalone_repro": True,
            "rules_of_engagement": roe.model_dump(mode="json"),
            "vulnerability": {
                "node_id": vulnerability.node_id,
                "cve_id": vulnerability.cve_id,
                "cwe_id": vulnerability.cwe_id,
                "cwe_severity": vulnerability.cwe_severity,
                "affected_service": vulnerability.affected_service,
                "affected_package": vulnerability.affected_package,
                "affected_version": vulnerability.affected_version,
                "repro_hypotheses": list(vulnerability.repro_hypotheses),
            },
            "sandbox": {
                "sandbox_id": sandbox.sandbox_id,
                "snapshot_id": sandbox.snapshot_id,
                "bound_controls": list(sandbox.bound_controls),
            },
        }
        raw = await self._client.invoke(tool_name="synthesize_repro", arguments=arguments)
        try:
            parsed = _DistilledReproSchema.model_validate(raw)
        except ValidationError as exc:
            raise SidecarAgentError(
                f"Decepticon sidecar returned invalid ReportResultPayload schema: {exc}"
            ) from exc

        script = validate_sidecar_repro_script(parsed.repro_script)
        exec_res = await runner.exec_script(sandbox, script)
        trace_obj = {
            "sidecar": "decepticon",
            "protocol": self._config.protocol,
            "sandbox_id": sandbox.sandbox_id,
            "playbook_used": parsed.playbook_used,
            "session_summary": parsed.session_summary,
            "roe_target": roe.target_url,
            "stage1_exit_code": exec_res.exit_code,
            "stage1_stdout": exec_res.stdout[:2000],
            "stage1_stderr": exec_res.stderr[:2000],
        }
        trace_b64 = base64.b64encode(json.dumps(trace_obj, sort_keys=True).encode("utf-8")).decode(
            "ascii"
        )
        return ReportResultPayload(
            repro_script=script,
            oracle_spec=OracleSpec(
                assertion_type=parsed.assertion_type,
                expected_value=parsed.expected_value,
            ),
            execution_trace=trace_b64,
        )


class AutoBotDefenseAgent:
    """DefenseAgent backed by a BitterSecurity/AutoBot Blue-Cell sidecar (HTTP or MCP)."""

    def __init__(
        self,
        config: SidecarAgentConfig,
        *,
        client: SidecarAgentClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._client = client or SidecarAgentClient(config, transport=transport)

    async def synthesize_mitigation(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> MitigationProposal:
        arguments: dict[str, Any] = {
            "output_contract": "MitigationProposal",
            "mode": "blue",
            "vulnerability": {
                "node_id": vulnerability.node_id,
                "cve_id": vulnerability.cve_id,
                "cwe_id": vulnerability.cwe_id,
                "affected_service": vulnerability.affected_service,
            },
            "oracle": {
                "node_id": oracle.node_id,
                "assertion_type": oracle.assertion_type.value,
                "expected_value": oracle.expected_value,
            },
            "repro_script": repro_script,
            "trace_data": trace_data[:4000],
        }
        raw = await self._client.invoke(tool_name="synthesize_mitigation", arguments=arguments)
        try:
            parsed = _AutoBotMitigationSchema.model_validate(raw)
        except ValidationError as exc:
            raise SidecarAgentError(
                f"AutoBot defense sidecar returned invalid MitigationProposal schema: {exc}"
            ) from exc

        if not parsed.mitigation_artifact.strip() or not parsed.rollback_spec.strip():
            raise SidecarAgentError(
                "AutoBot defense sidecar must return non-empty mitigation_artifact and rollback_spec"
            )
        return MitigationProposal(
            control_type=parsed.control_type,
            mitigation_artifact=parsed.mitigation_artifact,
            rollback_spec=parsed.rollback_spec,
            target_cwe_id=parsed.target_cwe_id or vulnerability.cwe_id,
            metadata={
                "sidecar": "autobot",
                "protocol": self._config.protocol,
                "rationale": parsed.rationale,
            },
        )


class AutoBotRemediationAgent:
    """RemediationAgent backed by a BitterSecurity/AutoBot Blue-Cell sidecar (HTTP or MCP)."""

    def __init__(
        self,
        config: SidecarAgentConfig,
        *,
        client: SidecarAgentClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._client = client or SidecarAgentClient(config, transport=transport)

    async def synthesize_patch(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> RemediationPatchProposal:
        arguments: dict[str, Any] = {
            "output_contract": "RemediationPatchProposal",
            "mode": "blue",
            "vulnerability": {
                "node_id": vulnerability.node_id,
                "cve_id": vulnerability.cve_id,
                "cwe_id": vulnerability.cwe_id,
                "affected_service": vulnerability.affected_service,
                "affected_package": vulnerability.affected_package,
                "affected_version": vulnerability.affected_version,
            },
            "oracle": {
                "node_id": oracle.node_id,
                "assertion_type": oracle.assertion_type.value,
                "expected_value": oracle.expected_value,
            },
            "repro_script": repro_script,
            "trace_data": trace_data[:8000],
        }
        raw = await self._client.invoke(tool_name="synthesize_patch", arguments=arguments)
        try:
            parsed = _AutoBotRemediationSchema.model_validate(raw)
        except ValidationError as exc:
            raise SidecarAgentError(
                f"AutoBot remediation sidecar returned invalid patch schema: {exc}"
            ) from exc

        if not parsed.unified_diff.strip():
            raise SidecarAgentError("AutoBot remediation sidecar returned empty unified_diff")
        return RemediationPatchProposal(
            target_files=list(parsed.target_files),
            unified_diff=parsed.unified_diff,
            summary=parsed.summary,
            line_churn=parsed.line_churn,
        )
