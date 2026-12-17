"""Security & enforcement port interfaces (KeyVerifier and EdgeEnforcer)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.governance import HITLAttestationToken


@dataclass(frozen=True)
class AuthorizedKey:
    """Public verification key entry for an authorized AppSec engineer."""

    signer_identity: str
    key_id: str
    public_key_bytes: bytes
    revoked: bool = False


@dataclass(frozen=True)
class EnforcementReceipt:
    """Confirmation returned by an EdgeEnforcer upon shadow, enforce, or rollback."""

    control_id: str
    mode: str  # shadow | enforced | rolled_back
    duration_ms: float
    confirmed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    edge_target: str = "local"


@runtime_checkable
class KeyVerifier(Protocol):
    """Cryptographic Ed25519 signature verifier port (Local, AWS KMS, Cloud KMS)."""

    def register_key(self, key: AuthorizedKey) -> None: ...

    def revoke_key(self, signer_identity: str, key_id: str) -> None: ...

    def verify_signature(
        self,
        *,
        signer_identity: str,
        key_id: str,
        message: bytes,
        signature_hex: str,
    ) -> bool: ...


@runtime_checkable
class EdgeEnforcer(Protocol):
    """Edge mitigation enforcer port (Local In-Memory, AWS WAF/Envoy, GCP Cloud Armor)."""

    async def deploy_shadow(
        self, control_id: str, mitigation_artifact: str
    ) -> EnforcementReceipt: ...

    async def enforce(
        self,
        control_id: str,
        mitigation_artifact: str,
        attestation_token: HITLAttestationToken,
    ) -> EnforcementReceipt: ...

    async def rollback(self, control_id: str, rollback_spec: str) -> EnforcementReceipt: ...

    async def get_active_mode(self, control_id: str) -> str | None: ...
