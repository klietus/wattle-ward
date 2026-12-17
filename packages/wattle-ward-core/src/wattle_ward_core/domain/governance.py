"""Governance models: Ed25519 HITL attestation tokens, challenges, rollback receipts, telemetry."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.canonical import canonical_json_bytes


class AttestationSubject(BaseModel):
    """Cryptographically bound target artifacts for an enforcement promotion."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vuln_id: str
    control_id: str
    bundle_hash: str
    mitigation_artifact_hash: str
    rollback_spec_hash: str
    control_state_version_hash: str
    challenge_nonce: str


class AttestationChallenge(BaseModel):
    """Short-lived single-use challenge issued for hardware-key Ed25519 signing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    challenge_nonce: str
    subject: AttestationSubject
    issued_at: int
    expires_at: int
    signing_payload_b64: str


class HITLAttestationToken(BaseModel):
    """Signed short-lived Ed25519 enforcement authorization token."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    token_type: str = "HITL_ENFORCEMENT_AUTHORIZATION"
    issued_at: int
    expires_at: int
    subject: AttestationSubject
    signer_identity: str
    key_id: str = "default"
    signature: str  # hex-encoded Ed25519 signature over canonical signing payload

    def canonical_signing_bytes(self) -> bytes:
        payload = {
            "token_type": self.token_type,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "subject": self.subject.model_dump(mode="python"),
            "signer_identity": self.signer_identity,
            "key_id": self.key_id,
        }
        return canonical_json_bytes(payload)


class RollbackReceipt(BaseModel):
    """Structured immutable audit receipt emitted by zero-auth atomic rollback."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    control_id: str
    vulnerability_id: str | None = None
    rollback_spec_hash: str
    reason: str
    trigger_source: str  # manual_http | manual_mcp | circuit_breaker
    executed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_ms: float = Field(ge=0.0)
    within_slo: bool
    reopened_vulnerability_ids: list[str] = Field(default_factory=list)
    anomaly_alert_emitted: bool = False


class GatewayTelemetrySample(BaseModel):
    """Live ingress health telemetry sample evaluated by CircuitBreakerMonitor."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    control_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    error_5xx_delta_pct: float = Field(ge=0.0)
    p99_latency_delta_ms: float = Field(ge=0.0)
