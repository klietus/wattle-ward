"""Governance tests: Ed25519 HITL attestation, replay FP block, zero-auth rollback & circuit breaker."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from wattle_ward_core.domain.enums import EnforcementState
from wattle_ward_core.domain.errors import (
    AttestationVerificationError,
    ConcurrencyConflictError,
    ReplayThresholdExceededError,
)
from wattle_ward_core.domain.governance import GatewayTelemetrySample
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_local.mock_agents import LocalTrafficReplayEngine
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


async def test_hitl_attestation_security_and_post_rollback_replay_prevention(
    tmp_path: Path,
) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        intake = await c.intake_service.ingest_finding(
            {"node_id": "vuln:hitl", "affected_service": "svc:pay", "cwe_id": "CWE-89"}
        )
        await c.verification_workflow.execute(intake.vulnerability.node_id)
        mit = await c.mitigation_workflow.synthesize_and_shadow(
            intake.vulnerability.node_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.07,
            ),
        )
        assert mit.evidence_bundle is not None
        bundle_hash = mit.evidence_bundle.bundle_id

        authorized_kp = generate_ed25519_keypair("sec-eng@infra.internal", key_id="yk-1")
        rogue_kp = generate_ed25519_keypair("rogue@evil.invalid", key_id="yk-rogue")
        c.key_verifier.register_key(authorized_kp.authorized_key)

        now = int(time.time())
        challenge = await c.attestation_gate.request_enforcement_token(bundle_hash, now_epoch=now)

        # 1. Rogue/unauthorized signer MUST be rejected
        with pytest.raises(AttestationVerificationError):
            await c.attestation_gate.submit_attestation(
                rogue_kp.sign_challenge(challenge), now_epoch=now + 10
            )

        # 2. Expired token MUST be rejected
        valid_token = authorized_kp.sign_challenge(challenge)
        with pytest.raises(AttestationVerificationError):
            await c.attestation_gate.submit_attestation(
                valid_token, now_epoch=challenge.expires_at + 1
            )

        # 3. Tampered signature MUST be rejected
        tampered = valid_token.model_copy(update={"signature": "00" * 64})
        with pytest.raises(AttestationVerificationError):
            await c.attestation_gate.submit_attestation(tampered, now_epoch=now + 10)

        # 4. Valid Ed25519 signature promotes shadow -> enforced
        ctrl, receipt = await c.attestation_gate.submit_attestation(valid_token, now_epoch=now + 10)
        assert ctrl.enforcement_state == EnforcementState.ENFORCED
        assert receipt.mode == "enforced"

        # 5. Replaying the exact same token MUST fail (single-use challenge nonce burned!)
        with pytest.raises(AttestationVerificationError):
            await c.attestation_gate.submit_attestation(valid_token, now_epoch=now + 20)

        # 6. Zero-auth atomic rollback executes <100ms and forces rolled_back
        rb_receipt = await c.rollback_engine.rollback_for_vulnerability(
            intake.vulnerability.node_id,
            reason="operator_panic_button",
            trigger_source="manual_http",
        )
        assert rb_receipt.within_slo is True
        assert rb_receipt.duration_ms < 100.0
        assert await c.edge_enforcer.get_active_mode(ctrl.node_id) == "rolled_back"
        rolled = await c.graph_service.get_node(ctrl.node_id)
        assert isinstance(rolled, ControlNode)
        assert rolled.enforcement_state == EnforcementState.ROLLED_BACK

        # 7. Requesting enforcement token on rolled_back control MUST fail until re-shadowed
        with pytest.raises(AttestationVerificationError):
            await c.attestation_gate.request_enforcement_token(bundle_hash)


async def test_replay_fp_threshold_blocks_mitigation(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        c.mitigation_workflow._replay = LocalTrafficReplayEngine(
            evaluated_requests=100_000, false_positives=5
        )
        intake = await c.intake_service.ingest_finding(
            {"node_id": "vuln:fp", "affected_service": "svc:pay"}
        )
        await c.verification_workflow.execute(intake.vulnerability.node_id)
        with pytest.raises(ReplayThresholdExceededError):
            await c.mitigation_workflow.synthesize_and_shadow(intake.vulnerability.node_id)


async def test_circuit_breaker_30s_sustained_and_rollback_conflict_retry(tmp_path: Path) -> None:
    settings = WattleWardSettings(data_dir=str(tmp_path), enable_reactive_workflows=False)
    async with WattleWardContainer(settings) as c:
        intake = await c.intake_service.ingest_finding(
            {"node_id": "vuln:cb", "affected_service": "svc:pay"}
        )
        await c.verification_workflow.execute(intake.vulnerability.node_id)
        mit = await c.mitigation_workflow.synthesize_and_shadow(
            intake.vulnerability.node_id,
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
        chal = await c.attestation_gate.request_enforcement_token(mit.evidence_bundle.bundle_id)
        ctrl, _ = await c.attestation_gate.submit_attestation(kp.sign_challenge(chal))

        # Inject a one-time ConcurrencyConflictError to prove ZeroAuthRollbackEngine retries & wins!
        original_commit = c.graph_service.commit_node
        failed_once = {"flag": False}

        async def _flaky_commit(*args: object, **kwargs: object) -> object:
            if not failed_once["flag"]:
                failed_once["flag"] = True
                raise ConcurrencyConflictError("simulated telemetry watcher race")
            return await original_commit(*args, **kwargs)  # type: ignore[arg-type]

        c.graph_service.commit_node = _flaky_commit  # type: ignore[method-assign]

        t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
        # Transient spike < 30s does NOT trigger rollback
        assert (
            await c.circuit_breaker.observe(
                GatewayTelemetrySample(
                    control_id=ctrl.node_id,
                    timestamp=t0,
                    error_5xx_delta_pct=0.08,
                    p99_latency_delta_ms=1.0,
                )
            )
            is None
        )
        assert (
            await c.circuit_breaker.observe(
                GatewayTelemetrySample(
                    control_id=ctrl.node_id,
                    timestamp=t0 + timedelta(seconds=15),
                    error_5xx_delta_pct=0.08,
                    p99_latency_delta_ms=1.0,
                )
            )
            is None
        )
        # Sustained >= 30s triggers immediate zero-auth rollback (even across optimistic-lock race!)
        receipt = await c.circuit_breaker.observe(
            GatewayTelemetrySample(
                control_id=ctrl.node_id,
                timestamp=t0 + timedelta(seconds=31),
                error_5xx_delta_pct=0.08,
                p99_latency_delta_ms=1.0,
            )
        )
        assert receipt is not None
        assert receipt.trigger_source == "circuit_breaker"
        assert failed_once["flag"] is True
        final_ctrl = await c.graph_service.get_node(ctrl.node_id)
        assert isinstance(final_ctrl, ControlNode)
        assert final_ctrl.enforcement_state == EnforcementState.ROLLED_BACK
