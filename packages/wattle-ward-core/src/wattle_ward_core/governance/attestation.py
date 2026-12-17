"""HITLAttestationGate — single-use challenge-nonce Ed25519 enforcement authorization."""

from __future__ import annotations

import base64
import secrets
import time
from datetime import UTC, datetime

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_canonical
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    LowerEnvValidationStatus,
    MutatorPrincipal,
    NodeType,
    ReproStatus,
)
from wattle_ward_core.domain.errors import AttestationVerificationError
from wattle_ward_core.domain.governance import (
    AttestationChallenge,
    AttestationSubject,
    HITLAttestationToken,
)
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.domain.verification import EvidenceBundle
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.security import EdgeEnforcer, EnforcementReceipt, KeyVerifier
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_core.workflows.mitigation import MAX_FALSE_POSITIVE_RATE


class HITLAttestationGate:
    """Enforces all roll-forward prerequisites and single-use Ed25519 HITL tokens."""

    def __init__(
        self,
        *,
        graph_service: SymbolicGraphService,
        artifacts: ArtifactStore,
        key_verifier: KeyVerifier,
        enforcer: EdgeEnforcer,
        token_ttl_seconds: int = 3600,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._graph = graph_service
        self._artifacts = artifacts
        self._key_verifier = key_verifier
        self._enforcer = enforcer
        self._ttl = token_ttl_seconds
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    async def request_enforcement_token(
        self,
        bundle_hash: str,
        *,
        now_epoch: int | None = None,
    ) -> AttestationChallenge:
        """Validate all roll-forward gates and mint a single-use challenge for hardware signing."""
        if not await self._artifacts.exists(bundle_hash):
            raise AttestationVerificationError(f"EvidenceBundle '{bundle_hash}' not found in CAS")

        bundle_data = await self._artifacts.get_json(bundle_hash)
        bundle = EvidenceBundle.model_validate(bundle_data)

        control = await self._find_control_by_bundle(bundle_hash)
        if control is None:
            raise AttestationVerificationError(
                f"No ControlNode associated with EvidenceBundle '{bundle_hash}'"
            )

        if control.enforcement_state != EnforcementState.SHADOW:
            raise AttestationVerificationError(
                f"ControlNode '{control.node_id}' must be in 'shadow' state (got '{control.enforcement_state.value}')"
            )

        if control.lower_env_validation != LowerEnvValidationStatus.PASSED:
            raise AttestationVerificationError(
                f"ControlNode '{control.node_id}' has not passed lower-environment validation"
            )

        if (
            control.false_positive_score is None
            or control.false_positive_score > MAX_FALSE_POSITIVE_RATE
        ):
            raise AttestationVerificationError(
                f"ControlNode '{control.node_id}' false_positive_score exceeds threshold"
            )

        if bundle.shadow_telemetry_digest.false_positive_probability > MAX_FALSE_POSITIVE_RATE:
            raise AttestationVerificationError(
                "Shadow telemetry false_positive_probability exceeds 0.0001% threshold"
            )

        vuln = await self._find_mitigated_vuln(control.node_id)
        if vuln is None or vuln.repro_status != ReproStatus.CONFIRMED:
            raise AttestationVerificationError(
                f"Mitigated VulnerabilityNode for '{control.node_id}' is not in 'confirmed' repro_status"
            )

        issued_at = now_epoch if now_epoch is not None else int(time.time())
        expires_at = issued_at + self._ttl
        nonce = secrets.token_hex(16)

        subject = AttestationSubject(
            vuln_id=vuln.node_id,
            control_id=control.node_id,
            bundle_hash=bundle_hash,
            mitigation_artifact_hash=control.mitigation_artifact_hash,
            rollback_spec_hash=control.rollback_spec_hash,
            control_state_version_hash=control.state_version_hash,
            challenge_nonce=nonce,
        )
        signing_preview = canonical_json_bytes(
            {
                "token_type": "HITL_ENFORCEMENT_AUTHORIZATION",
                "issued_at": issued_at,
                "expires_at": expires_at,
                "subject": subject.model_dump(mode="python"),
            }
        )
        challenge = AttestationChallenge(
            challenge_nonce=nonce,
            subject=subject,
            issued_at=issued_at,
            expires_at=expires_at,
            signing_payload_b64=base64.b64encode(signing_preview).decode("ascii"),
        )
        await self._graph.ledger.store_challenge(challenge)
        return challenge

    async def submit_attestation(
        self,
        token: HITLAttestationToken,
        *,
        now_epoch: int | None = None,
    ) -> tuple[ControlNode, EnforcementReceipt]:
        """Verify Ed25519 signature, TTL, hashes, and single-use nonce; promote to enforced."""
        now = now_epoch if now_epoch is not None else int(time.time())

        if token.token_type != "HITL_ENFORCEMENT_AUTHORIZATION":
            raise AttestationVerificationError(f"Unsupported token_type '{token.token_type}'")

        if now < token.issued_at or now >= token.expires_at:
            raise AttestationVerificationError("Attestation token is expired or not yet valid")

        # Verify cryptographic signature before burning challenge or mutating state
        signature_ok = self._key_verifier.verify_signature(
            signer_identity=token.signer_identity,
            key_id=token.key_id,
            message=token.canonical_signing_bytes(),
            signature_hex=token.signature,
        )
        if not signature_ok:
            raise AttestationVerificationError(
                f"Ed25519 signature verification failed for signer '{token.signer_identity}'"
            )

        # Verify live ControlNode matches all bound hashes BEFORE burning nonce
        raw_ctrl = await self._graph.get_node(token.subject.control_id)
        if not isinstance(raw_ctrl, ControlNode):
            raise AttestationVerificationError(
                f"ControlNode '{token.subject.control_id}' not found"
            )
        ctrl = raw_ctrl

        if ctrl.enforcement_state != EnforcementState.SHADOW:
            raise AttestationVerificationError(
                f"ControlNode '{ctrl.node_id}' is in state '{ctrl.enforcement_state.value}', expected 'shadow'"
            )
        if ctrl.state_version_hash != token.subject.control_state_version_hash:
            raise AttestationVerificationError(
                "ControlNode state_version_hash changed since challenge issuance (re-attestation required)"
            )
        if ctrl.evidence_bundle_hash != token.subject.bundle_hash:
            raise AttestationVerificationError("EvidenceBundle hash mismatch")
        if ctrl.mitigation_artifact_hash != token.subject.mitigation_artifact_hash:
            raise AttestationVerificationError("Mitigation artifact hash mismatch")
        if ctrl.rollback_spec_hash != token.subject.rollback_spec_hash:
            raise AttestationVerificationError("Rollback spec hash mismatch")

        # Atomically consume single-use challenge nonce
        consumed = await self._graph.ledger.consume_challenge(token.subject.challenge_nonce)
        if consumed is None:
            raise AttestationVerificationError(
                "Challenge nonce missing or already consumed (replay rejected)"
            )
        if consumed.subject != token.subject:
            raise AttestationVerificationError("Token subject does not match issued challenge")
        if now >= consumed.expires_at:
            raise AttestationVerificationError("Issued challenge has expired")

        # Fetch CAS-verified mitigation artifact and enforce at edge
        artifact = (await self._artifacts.get_bytes(ctrl.mitigation_artifact_ref)).decode("utf-8")
        receipt = await self._enforcer.enforce(ctrl.node_id, artifact, token)

        token_hash = sha256_canonical(token)
        enforced_ctrl = ctrl.model_copy(
            update={
                "enforcement_state": EnforcementState.ENFORCED,
                "hitl_attestation_token_hash": token_hash,
                "rollout_timestamp": datetime.now(UTC),
            }
        )
        saved_ctrl, _ = await self._graph.commit_node(
            enforced_ctrl,
            mutator=MutatorPrincipal.HITL_ATTESTATION_GATE,
            expected_version=ctrl.version,
        )
        self._telemetry.metrics.increment(
            MetricNames.HITL_ATTESTATIONS_TOTAL,
            tags={"outcome": "enforced", "signer": token.signer_identity},
        )
        self._telemetry.metrics.increment(
            MetricNames.MITIGATION_ENFORCED_TOTAL,
            tags={"control_type": saved_ctrl.control_type},
        )
        return saved_ctrl, receipt

    async def _find_control_by_bundle(self, bundle_hash: str) -> ControlNode | None:
        for node in await self._graph.list_nodes(NodeType.CONTROL):
            if isinstance(node, ControlNode) and node.evidence_bundle_hash == bundle_hash:
                return node
        return None

    async def _find_mitigated_vuln(self, control_id: str) -> VulnerabilityNode | None:
        edges = await self._graph.graph.get_edges(
            source_id=control_id, edge_type=EdgeType.MITIGATES
        )
        for edge in edges:
            node = await self._graph.get_node(edge.target_id)
            if isinstance(node, VulnerabilityNode):
                return node
        return None
