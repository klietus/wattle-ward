"""Deterministic local neural-plane mock agents and traffic replay engine for dev/CI."""

from __future__ import annotations

import base64

from wattle_ward_core.domain.enums import ControlType, OracleAssertionType
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import (
    MitigationProposal,
    OracleSpec,
    RemediationPatchProposal,
    ReplayResult,
    ReportResultPayload,
)
from wattle_ward_core.ports.execution import SandboxHandle, SandboxRunner


class DeterministicSynthesisAgent:
    """Deterministic Stage 1 synthesis agent generating a real executable repro.sh."""

    async def synthesize_reproduction(
        self,
        vulnerability: VulnerabilityNode,
        sandbox: SandboxHandle,
        runner: SandboxRunner,
    ) -> ReportResultPayload:
        # The generated repro script succeeds (triggers VULN_TRIGGERED) when the target
        # is unpatched AND no WAF/eBPF control is bound, and is blocked (HTTP 403 / patched)
        # when either a control is bound or the snapshot is patched!
        script = (
            "#!/bin/sh\n"
            'if [ "$WATTLE_BOUND_CONTROLS" = "1" ]; then\n'
            "  echo 'HTTP_STATUS:403'\n"
            "  echo 'BLOCKED_BY_CONTROL'\n"
            "  exit 1\n"
            "fi\n"
            'if [ "$WATTLE_PATCHED" = "1" ]; then\n'
            "  echo 'HTTP_STATUS:200'\n"
            "  echo 'REMEDIATED_SAFE'\n"
            "  exit 0\n"
            "fi\n"
            "echo 'HTTP_STATUS:500'\n"
            f"echo 'VULN_TRIGGERED:{vulnerability.cve_id or vulnerability.cwe_id or vulnerability.node_id}'\n"
            "exit 0\n"
        )
        probe = await runner.exec_script(sandbox, script)
        trace_raw = f"stage1_probe_rc={probe.exit_code};stdout={probe.stdout.strip()}".encode()
        trace_b64 = base64.b64encode(trace_raw).decode("ascii")

        return ReportResultPayload(
            repro_script=script,
            oracle_spec=OracleSpec(
                assertion_type=OracleAssertionType.REGEX_MATCH,
                expected_value="VULN_TRIGGERED",
            ),
            execution_trace=trace_b64,
        )


class DeterministicDefenseAgent:
    """Deterministic defense agent synthesizing declarative WAF rule + matching rollback_spec."""

    async def synthesize_mitigation(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> MitigationProposal:
        rule_id = f"waf-{vulnerability.node_id.replace(':', '-')}"
        mitigation = (
            f'SecRule REQUEST_URI "@beginsWith /" '
            f"\"id:990001,phase:2,deny,status:403,msg:'Block {vulnerability.cwe_id or 'exploit'} ({rule_id})'\""
        )
        rollback = f"SecRuleRemoveById 990001 # rollback {rule_id}"
        return MitigationProposal(
            control_type=ControlType.WAF_RULE,
            mitigation_artifact=mitigation,
            rollback_spec=rollback,
            target_cwe_id=vulnerability.cwe_id,
            metadata={"oracle_hash": oracle.oracle_spec_hash},
        )


class DeterministicRemediationAgent:
    """Deterministic coding agent emitting minimal-churn unified diffs for source remediation."""

    async def synthesize_patch(
        self,
        vulnerability: VulnerabilityNode,
        oracle: OracleNode,
        repro_script: str,
        trace_data: str,
    ) -> RemediationPatchProposal:
        target_file = f"services/{vulnerability.affected_service or 'app'}/handler.py"
        diff = (
            f"--- a/{target_file}\n"
            f"+++ b/{target_file}\n"
            "@@ -10,3 +10,5 @@\n"
            "-    return execute_raw(user_input)\n"
            "+    sanitized = validate_strict_input(user_input)\n"
            "+    return execute_parameterized(sanitized)\n"
        )
        return RemediationPatchProposal(
            target_files=[target_file],
            unified_diff=diff,
            summary=f"Parameterized input handling to remediate {vulnerability.cwe_id or vulnerability.node_id}",
            line_churn=3,
        )


class LocalTrafficReplayEngine:
    """Deterministic historical production traffic replay evaluator (configurable FP rate for tests)."""

    def __init__(
        self,
        *,
        evaluated_requests: int = 10_000_000,
        false_positives: int = 0,
        p99_latency_delta_ms: float = 0.08,
    ) -> None:
        self._evaluated = evaluated_requests
        self._fps = false_positives
        self._latency = p99_latency_delta_ms

    async def evaluate(
        self,
        *,
        mitigation_artifact: str,
        corpus_id: str,
    ) -> ReplayResult:
        # Allow rules containing 'HIGH_FP_SIMULATION' to trigger FP gate rejection deterministically
        fps = self._fps
        if "HIGH_FP_SIMULATION" in mitigation_artifact:
            fps = max(100, int(self._evaluated * 0.01))
        rate = fps / self._evaluated
        return ReplayResult(
            corpus_id=corpus_id,
            evaluated_requests=self._evaluated,
            false_positives=fps,
            false_positive_rate=rate,
            p99_latency_delta_ms=self._latency,
        )
