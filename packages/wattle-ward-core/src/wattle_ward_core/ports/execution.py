"""Execution & Neural-Plane port interfaces (Sandbox, Synthesis, Defense, Remediation, Replay)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import (
    MitigationProposal,
    RemediationPatchProposal,
    ReplayResult,
    ReportResultPayload,
)


@dataclass(frozen=True)
class SandboxHandle:
    """Opaque handle referencing an ephemeral isolated execution sandbox."""

    sandbox_id: str
    snapshot_id: str
    network_isolated: bool = True
    bound_controls: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SandboxExecutionResult:
    """Raw deterministic execution outcome returned by a SandboxRunner."""

    exit_code: int
    stdout: str
    stderr: str
    http_status: int | None = None
    coredump_detected: bool = False
    duration_ms: float = 0.0


@runtime_checkable
class SandboxRunner(Protocol):
    """Isolated ephemeral execution runner (Subprocess, Firecracker EC2, gVisor GCE)."""

    async def provision(
        self,
        snapshot_id: str,
        *,
        controls: list[str] | None = None,
        network_isolated: bool = True,
        patch_diff: str | None = None,
    ) -> SandboxHandle: ...

    async def exec_script(
        self,
        handle: SandboxHandle,
        script: str,
        *,
        timeout_s: float = 15.0,
    ) -> SandboxExecutionResult: ...

    async def run_regression_suite(
        self,
        handle: SandboxHandle,
        *,
        timeout_s: float = 30.0,
    ) -> SandboxExecutionResult: ...

    async def destroy(self, handle: SandboxHandle) -> None: ...


@runtime_checkable
class SynthesisAgent(Protocol):
    """Unprivileged Stage 1 agent constrained strictly to emitting ReportResultPayload."""

    async def synthesize_reproduction(
        self,
        vulnerability: VulnerabilityNode,
        sandbox: SandboxHandle,
        runner: SandboxRunner,
    ) -> ReportResultPayload: ...


@runtime_checkable
class DefenseAgent(Protocol):
    """Unprivileged defense agent emitting declarative WAF/eBPF rules and rollback_spec."""

    async def synthesize_mitigation(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> MitigationProposal: ...


@runtime_checkable
class RemediationAgent(Protocol):
    """Unprivileged coding agent emitting minimal-churn unified diffs for root-cause fixes."""

    async def synthesize_patch(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> RemediationPatchProposal: ...


@runtime_checkable
class TrafficReplayEngine(Protocol):
    """Historical anonymized production traffic replay engine."""

    async def evaluate(
        self,
        *,
        mitigation_artifact: str,
        corpus_id: str,
    ) -> ReplayResult: ...
