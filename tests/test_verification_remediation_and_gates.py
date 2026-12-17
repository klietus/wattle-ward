"""Two-stage verification, oracle evaluator, code remediation, Naked Repro Gate & CI regression gate."""

from __future__ import annotations

from pathlib import Path

from wattle_ward_core.domain.enums import (
    EnforcementState,
    OracleAssertionType,
    PRStatus,
    ReproStatus,
    ValidationStatus,
)
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.verification import OracleSpec, ShadowTelemetryDigest
from wattle_ward_core.ports.execution import SandboxExecutionResult
from wattle_ward_core.services.oracle_evaluator import DeterministicOracleEvaluator
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def test_deterministic_oracle_evaluator_all_assertion_types() -> None:
    ev = DeterministicOracleEvaluator()
    assert (
        ev.evaluate(
            OracleSpec(assertion_type=OracleAssertionType.EXIT_CODE, expected_value="0"),
            SandboxExecutionResult(exit_code=0, stdout="", stderr=""),
        ).oracle_matched
        is True
    )
    assert (
        ev.evaluate(
            OracleSpec(assertion_type=OracleAssertionType.HTTP_STATUS, expected_value="500"),
            SandboxExecutionResult(exit_code=0, stdout="HTTP_STATUS:500\n", stderr=""),
        ).oracle_matched
        is True
    )
    assert (
        ev.evaluate(
            OracleSpec(assertion_type=OracleAssertionType.REGEX_MATCH, expected_value="BOOM"),
            SandboxExecutionResult(exit_code=0, stdout="x", stderr="BOOM!"),
        ).oracle_matched
        is True
    )
    res_core = ev.evaluate(
        OracleSpec(assertion_type=OracleAssertionType.COREDUMP, expected_value="true"),
        SandboxExecutionResult(exit_code=139, stdout="", stderr="segfault", coredump_detected=True),
    )
    assert res_core.status == ValidationStatus.PASS


async def test_two_stage_remediation_naked_repro_retire_and_lock(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        await c.deployment_watcher.handle({"kind": "service", "node_id": "svc:api", "name": "api"})
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:rce",
                "cve_id": "CVE-2026-0812",
                "cwe_id": "CWE-89",
                "affected_service": "svc:api",
                "target_snapshot_id": "snap:api:vulnerable-v1",
            }
        )
        vuln_id = intake.vulnerability.node_id

        # Stage 1 synthesis + Stage 2 independent virgin cold-boot validation
        ver = await c.verification_workflow.execute(vuln_id)
        assert ver.stage1_sandbox_id != ver.stage2_sandbox_id
        assert ver.stage2_validation.oracle_matched is True
        assert ver.vulnerability.repro_status == ReproStatus.CONFIRMED
        assert ver.oracle.regression_test_registered is True

        # Code Remediation Workflow (Correlate -> Fix -> Test)
        rem = await c.remediation_workflow.generate_and_verify_patch(vuln_id)
        assert rem.repro_defeated is True
        assert rem.regression_suite_passed is True
        assert rem.ready_for_appsec_pr is True

        # Synthesize mitigation, shadow, compile bundle, and Ed25519 HITL enforce
        mit = await c.mitigation_workflow.synthesize_and_shadow(
            vuln_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.05,
            ),
        )
        assert mit.evidence_bundle is not None
        kp = generate_ed25519_keypair("sec@infra.internal")
        c.key_verifier.register_key(kp.authorized_key)
        challenge = await c.attestation_gate.request_enforcement_token(
            mit.evidence_bundle.bundle_id
        )
        enforced_ctrl, _ = await c.attestation_gate.submit_attestation(kp.sign_challenge(challenge))
        assert enforced_ctrl.enforcement_state == EnforcementState.ENFORCED

        # Case A: Incomplete fix PR (unpatched image) -> Naked Repro Gate LOCKS stopgap in ENFORCED
        await c.github_watcher.handle(
            {
                "repo": "org/api",
                "pr_number": 100,
                "title": "Bad fix attempt",
                "status": PRStatus.MERGED.value,
                "commit_sha": "badfix",
                "candidate_image_digest": "snap:api:still-vulnerable",
                "remediates_vuln_ids": [vuln_id],
            }
        )
        bad_outcomes = await c.naked_repro_workflow.evaluate_merged_pr("pr:org/api#100")
        assert len(bad_outcomes) == 1
        assert bad_outcomes[0].repro_defeated is False
        assert bad_outcomes[0].incomplete_remediation_alert is True
        assert enforced_ctrl.node_id in bad_outcomes[0].locked_control_ids
        ctrl_after_bad = await c.graph_service.get_node(enforced_ctrl.node_id)
        assert isinstance(ctrl_after_bad, ControlNode)
        assert ctrl_after_bad.enforcement_state == EnforcementState.ENFORCED

        # CI Regression Gate against unpatched image FAILS
        bad_ci = await c.regression_gate_workflow.evaluate_release_candidate(
            service_id="svc:api",
            candidate_image_digest="snap:api:still-vulnerable",
        )
        assert bad_ci.passed is False

        # Case B: Complete fix PR (patched image) -> Naked Repro Gate RETIRES stopgap cleanly
        await c.github_watcher.handle(
            {
                "repo": "org/api",
                "pr_number": 101,
                "title": "Real fix",
                "status": PRStatus.MERGED.value,
                "commit_sha": "realfix",
                "candidate_image_digest": "snap:api:patched-v2",
                "remediates_vuln_ids": [vuln_id],
            }
        )
        good_outcomes = await c.naked_repro_workflow.evaluate_merged_pr("pr:org/api#101")
        assert len(good_outcomes) == 1
        assert good_outcomes[0].repro_defeated is True
        assert enforced_ctrl.node_id in good_outcomes[0].retired_control_ids

        ctrl_retired = await c.graph_service.get_node(enforced_ctrl.node_id)
        assert isinstance(ctrl_retired, ControlNode)
        assert ctrl_retired.enforcement_state == EnforcementState.RETIRED
        vuln_resolved = await c.graph_service.get_node(vuln_id)
        assert isinstance(vuln_resolved, VulnerabilityNode)
        assert vuln_resolved.repro_status == ReproStatus.RESOLVED

        # CI Regression Gate against patched image PASSES
        good_ci = await c.regression_gate_workflow.evaluate_release_candidate(
            service_id="svc:api",
            candidate_image_digest="snap:api:patched-v2",
        )
        assert good_ci.passed is True
        assert len(good_ci.checks) == 1

        # Also test CI Regression Gate with retire_stopgaps_on_pass=True on a fresh enforced control
        intake2 = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:ci-retire",
                "cwe_id": "CWE-79",
                "affected_service": "svc:ci-retire",
                "target_snapshot_id": "snap:ci:vuln",
            }
        )
        await c.verification_workflow.execute(intake2.vulnerability.node_id)
        mit2 = await c.mitigation_workflow.synthesize_and_shadow(
            intake2.vulnerability.node_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.04,
            ),
        )
        assert mit2.evidence_bundle is not None
        chal2 = await c.attestation_gate.request_enforcement_token(mit2.evidence_bundle.bundle_id)
        enf2, _ = await c.attestation_gate.submit_attestation(kp.sign_challenge(chal2))
        ci_retire = await c.regression_gate_workflow.evaluate_release_candidate(
            service_id="svc:ci-retire",
            candidate_image_digest="snap:ci:patched",
            retire_stopgaps_on_pass=True,
        )
        assert ci_retire.passed is True
        assert enf2.node_id in ci_retire.retired_control_ids
