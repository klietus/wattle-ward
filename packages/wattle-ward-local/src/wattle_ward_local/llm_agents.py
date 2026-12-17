"""Typed OpenAI-compatible LLM agents (Synthesis, Defense, Remediation, Agentic CVE Research).

Strictly preserves the Neuro-Symbolic Separation of Concerns:
- All LLM agents are strictly UNPRIVILEGED and NEVER mutate graph state or production edge rules.
- Every model response is validated against frozen Pydantic v2 contracts before leaving the adapter.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from wattle_ward_core.domain.enrichment import (
    EnrichmentRequest,
    EnrichmentResult,
    ReproHypothesis,
)
from wattle_ward_core.domain.enums import (
    ControlType,
    EnrichmentStatus,
    OracleAssertionType,
    ReachabilityVerdict,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import (
    MitigationProposal,
    OracleSpec,
    RemediationPatchProposal,
    ReportResultPayload,
)
from wattle_ward_core.ports.execution import SandboxHandle, SandboxRunner

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
_MAX_SCRIPT_BYTES = 32_768
_FORBIDDEN_SCRIPT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("rm -rf /", "destructive filesystem wipe"),
    ("mkfs.", "filesystem formatting"),
    (":(){:|:&};:", "fork bomb"),
    ("169.254.169.254", "cloud metadata SSRF"),
    ("169.254.170.2", "ECS task metadata SSRF"),
    ("metadata.google.internal", "GCP metadata SSRF"),
)


class LLMAgentError(WattleWardError):
    """Raised when an LLM provider returns an HTTP, JSON, schema, or safety violation."""


class LLMAgentConfig(BaseModel):
    """Configuration for any OpenAI-compatible structured JSON LLM endpoint."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    endpoint_url: str = "https://api.openai.com/v1/chat/completions"
    model: str = "gpt-4.1-mini"
    api_key: str | None = None
    timeout_s: float = Field(default=30.0, ge=1.0, le=180.0)
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    max_tokens: int = Field(default=2048, ge=128, le=16384)
    extra_headers: dict[str, str] = Field(default_factory=dict)


def validate_synthesized_script(script: str) -> str:
    """Deterministic safety filter applied to LLM-generated repro.sh before sandbox execution."""
    cleaned = script.strip()
    if not cleaned:
        raise LLMAgentError("Synthesized repro_script is empty")
    if len(cleaned.encode("utf-8")) > _MAX_SCRIPT_BYTES:
        raise LLMAgentError(f"Synthesized repro_script exceeds {_MAX_SCRIPT_BYTES} byte limit")
    lowered = cleaned.lower()
    for pattern, reason in _FORBIDDEN_SCRIPT_PATTERNS:
        if pattern in lowered:
            raise LLMAgentError(f"Synthesized repro_script rejected by safety filter ({reason})")
    return cleaned + ("\n" if not cleaned.endswith("\n") else "")


def _parse_json_object(raw_content: str) -> dict[str, Any]:
    text = raw_content.strip()
    fence_match = _JSON_FENCE_RE.search(text)
    if fence_match:
        text = fence_match.group(1).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMAgentError(f"LLM returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LLMAgentError("LLM JSON response must be a JSON object")
    return parsed


class OpenAICompatibleLLMClient:
    """Minimal async client targeting OpenAI-compatible `/chat/completions` JSON endpoints."""

    def __init__(
        self,
        config: LLMAgentConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config or LLMAgentConfig()
        self._transport = transport

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_payload: dict[str, Any],
    ) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", **self.config.extra_headers}
        if self.config.api_key:
            headers.setdefault("Authorization", f"Bearer {self.config.api_key}")

        body = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(user_payload, sort_keys=True, default=str)},
            ],
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_s,
                headers=headers,
                transport=self._transport,
            ) as client:
                resp = await client.post(self.config.endpoint_url, json=body)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise LLMAgentError(
                f"LLM completion request failed ({type(exc).__name__}): {exc}"
            ) from exc

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMAgentError("LLM response missing non-empty 'choices' list")
        first = choices[0]
        message = first.get("message") if isinstance(first, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LLMAgentError("LLM response missing message content")
        return _parse_json_object(content)


class _SynthesisOutputSchema(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    repro_script: str
    assertion_type: OracleAssertionType
    expected_value: str


class _DefenseOutputSchema(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    control_type: ControlType = ControlType.WAF_RULE
    mitigation_artifact: str = Field(min_length=1)
    rollback_spec: str = Field(min_length=1)
    target_cwe_id: str | None = None
    rationale: str = ""


class _RemediationOutputSchema(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    target_files: list[str] = Field(min_length=1)
    unified_diff: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    line_churn: int = Field(ge=1)


class _CVEResearchOutputSchema(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cwe_id: str | None = None
    cwe_severity: float | None = Field(default=None, ge=0.0, le=10.0)
    affected_package: str | None = None
    affected_ecosystem: str | None = None
    affected_symbols: list[str] = Field(default_factory=list)
    patched_versions: list[str] = Field(default_factory=list)
    reachability_verdict: ReachabilityVerdict = ReachabilityVerdict.UNKNOWN
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    notes: str = ""
    repro_hypotheses: list[ReproHypothesis] = Field(default_factory=list)


class LLMSynthesisAgent:
    """Unprivileged Stage 1 LLM agent generating strictly validated `repro.sh` + `OracleSpec`."""

    _SYSTEM_PROMPT = (
        "You are an unprivileged Stage 1 vulnerability reproduction synthesis agent for Wattle Ward. "
        "Emit ONLY a JSON object with keys: repro_script (POSIX /bin/sh script), "
        "assertion_type (one of: exit_code, http_status, regex_match, coredump_present), "
        "and expected_value (string). Never target production or cloud metadata IPs. "
        "Use $WATTLE_TARGET_BASE_URL when probing remote staging endpoints."
    )

    def __init__(self, client: OpenAICompatibleLLMClient) -> None:
        self._client = client

    async def synthesize_reproduction(
        self,
        vulnerability: VulnerabilityNode,
        sandbox: SandboxHandle,
        runner: SandboxRunner,
    ) -> ReportResultPayload:
        raw = await self._client.complete_json(
            system_prompt=self._SYSTEM_PROMPT,
            user_payload={
                "vulnerability": {
                    "node_id": vulnerability.node_id,
                    "cve_id": vulnerability.cve_id,
                    "cwe_id": vulnerability.cwe_id,
                    "affected_service": vulnerability.affected_service,
                    "affected_package": vulnerability.affected_package,
                    "affected_version": vulnerability.affected_version,
                    "affected_repos": vulnerability.affected_repos,
                    "repro_hypotheses": vulnerability.repro_hypotheses,
                },
                "sandbox": {
                    "snapshot_id": sandbox.snapshot_id,
                    "target_base_url": sandbox.metadata.get("target_base_url", ""),
                },
            },
        )
        try:
            parsed = _SynthesisOutputSchema.model_validate(raw)
        except ValidationError as exc:
            raise LLMAgentError(f"Synthesis output failed contract validation: {exc}") from exc

        safe_script = validate_synthesized_script(parsed.repro_script)
        probe = await runner.exec_script(sandbox, safe_script)
        trace_raw = (
            f"llm_model={self._client.config.model};"
            f"stage1_rc={probe.exit_code};"
            f"http_status={probe.http_status};"
            f"stdout={probe.stdout.strip()[:1024]}"
        ).encode()
        trace_b64 = base64.b64encode(trace_raw).decode("ascii")

        return ReportResultPayload(
            repro_script=safe_script,
            oracle_spec=OracleSpec(
                assertion_type=parsed.assertion_type,
                expected_value=parsed.expected_value,
            ),
            execution_trace=trace_b64,
        )


class LLMDefenseAgent:
    """Unprivileged LLM agent proposing declarative WAF/eBPF rules and matching `rollback_spec`."""

    _SYSTEM_PROMPT = (
        "You are an unprivileged mitigation synthesis agent for Wattle Ward. "
        "Emit ONLY a JSON object with keys: control_type (waf_rule, ebpf_filter, or rate_limit), "
        "mitigation_artifact (declarative rule string), rollback_spec (deterministic reversal manifest), "
        "target_cwe_id (string or null), and rationale (string)."
    )

    def __init__(self, client: OpenAICompatibleLLMClient) -> None:
        self._client = client

    async def synthesize_mitigation(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> MitigationProposal:
        raw = await self._client.complete_json(
            system_prompt=self._SYSTEM_PROMPT,
            user_payload={
                "vulnerability_id": vulnerability.node_id,
                "cve_id": vulnerability.cve_id,
                "cwe_id": vulnerability.cwe_id,
                "affected_service": vulnerability.affected_service,
                "oracle_spec_hash": oracle.oracle_spec_hash,
                "repro_script": repro_script,
                "trace_excerpt": trace_data[:2048],
            },
        )
        try:
            parsed = _DefenseOutputSchema.model_validate(raw)
        except ValidationError as exc:
            raise LLMAgentError(f"Defense output failed contract validation: {exc}") from exc

        return MitigationProposal(
            control_type=parsed.control_type,
            mitigation_artifact=parsed.mitigation_artifact,
            rollback_spec=parsed.rollback_spec,
            target_cwe_id=parsed.target_cwe_id or vulnerability.cwe_id,
            metadata={
                "llm_model": self._client.config.model,
                "oracle_hash": oracle.oracle_spec_hash,
                "rationale": parsed.rationale,
            },
        )


class LLMRemediationAgent:
    """Unprivileged LLM coding agent emitting minimal-churn unified diffs for root-cause fixes."""

    _SYSTEM_PROMPT = (
        "You are an unprivileged code remediation agent for Wattle Ward. "
        "Emit ONLY a JSON object with keys: target_files (list of repo paths), "
        "unified_diff (minimal-churn git unified diff string), summary (string), "
        "and line_churn (positive integer)."
    )

    def __init__(self, client: OpenAICompatibleLLMClient) -> None:
        self._client = client

    async def synthesize_patch(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> RemediationPatchProposal:
        raw = await self._client.complete_json(
            system_prompt=self._SYSTEM_PROMPT,
            user_payload={
                "vulnerability_id": vulnerability.node_id,
                "cve_id": vulnerability.cve_id,
                "cwe_id": vulnerability.cwe_id,
                "affected_service": vulnerability.affected_service,
                "affected_package": vulnerability.affected_package,
                "affected_repos": vulnerability.affected_repos,
                "oracle_spec_hash": oracle.oracle_spec_hash,
                "repro_script": repro_script,
                "trace_excerpt": trace_data[:2048],
            },
        )
        try:
            parsed = _RemediationOutputSchema.model_validate(raw)
        except ValidationError as exc:
            raise LLMAgentError(f"Remediation output failed contract validation: {exc}") from exc

        return RemediationPatchProposal(
            target_files=parsed.target_files,
            unified_diff=parsed.unified_diff,
            summary=parsed.summary,
            line_churn=parsed.line_churn,
        )


class LLMCVEResearchProvider:
    """Agentic LLM EnrichmentProvider analyzing CVEs/bounties into typed repro hypotheses."""

    provider_id: str = "llm_cve_research"
    supported_sources: frozenset[VulnerabilitySourceType] = frozenset(
        {
            VulnerabilitySourceType.CVE,
            VulnerabilitySourceType.SCA,
            VulnerabilitySourceType.SAST,
            VulnerabilitySourceType.DAST,
            VulnerabilitySourceType.BOUNTY,
        }
    )

    _SYSTEM_PROMPT = (
        "You are an unprivileged CVE & vulnerability research enrichment agent for Wattle Ward. "
        "Emit ONLY a JSON object with keys: cwe_id, cwe_severity (0-10), affected_package, "
        "affected_ecosystem, affected_symbols (list), patched_versions (list), "
        "reachability_verdict (reachable|unreachable|unknown), confidence (0-1), notes, "
        "and repro_hypotheses (list of {target_route, preconditions, candidate_payload, "
        "expected_assertion_type, expected_value, confidence})."
    )

    def __init__(self, client: OpenAICompatibleLLMClient | None = None) -> None:
        self._client = client or OpenAICompatibleLLMClient()

    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        try:
            raw = await self._client.complete_json(
                system_prompt=self._SYSTEM_PROMPT,
                user_payload={
                    "vulnerability": request.vulnerability,
                    "service": request.service,
                    "endpoints": request.endpoints,
                    "deployments": request.deployments,
                },
            )
            parsed = _CVEResearchOutputSchema.model_validate(raw)
        except (LLMAgentError, ValidationError) as exc:
            return EnrichmentResult(
                provider_id=self.provider_id,
                status=EnrichmentStatus.FAILED,
                confidence=0.0,
                notes=f"llm_enrichment_error:{exc}",
            )

        return EnrichmentResult(
            provider_id=self.provider_id,
            status=EnrichmentStatus.VALIDATED,
            cve_id=request.vulnerability.get("cve_id"),
            cwe_id=parsed.cwe_id,
            cwe_severity=parsed.cwe_severity,
            affected_package=parsed.affected_package,
            affected_ecosystem=parsed.affected_ecosystem,
            affected_symbols=parsed.affected_symbols,
            patched_versions=parsed.patched_versions,
            reachability_verdict=parsed.reachability_verdict,
            repro_hypotheses=parsed.repro_hypotheses,
            raw_evidence={"llm_model": self._client.config.model, "response": raw},
            confidence=parsed.confidence,
            notes=parsed.notes or f"Enriched by {self._client.config.model}",
        )
