"""LocalEd25519KeyVerifier — cryptography-backed Ed25519 key registry and signing helpers."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from wattle_ward_core.domain.governance import AttestationChallenge, HITLAttestationToken
from wattle_ward_core.domain.rules import (
    RulePromotionAttestationToken,
    RulePromotionChallenge,
)
from wattle_ward_core.ports.security import AuthorizedKey


@dataclass(frozen=True)
class Ed25519KeyPair:
    """Test/operator Ed25519 keypair bundle (private key stays strictly client-side)."""

    authorized_key: AuthorizedKey
    private_key: Ed25519PrivateKey  # gitleaks:allow

    def sign_bytes(self, message: bytes) -> str:
        return self.private_key.sign(message).hex()

    def sign_challenge(self, challenge: AttestationChallenge) -> HITLAttestationToken:
        unsigned = HITLAttestationToken(
            issued_at=challenge.issued_at,
            expires_at=challenge.expires_at,
            subject=challenge.subject,
            signer_identity=self.authorized_key.signer_identity,
            key_id=self.authorized_key.key_id,
            signature="",
        )
        sig_hex = self.sign_bytes(unsigned.canonical_signing_bytes())
        return unsigned.model_copy(update={"signature": sig_hex})

    def sign_rule_promotion_challenge(
        self, challenge: RulePromotionChallenge
    ) -> RulePromotionAttestationToken:
        unsigned = RulePromotionAttestationToken(
            issued_at=challenge.issued_at,
            expires_at=challenge.expires_at,
            subject=challenge.subject,
            signer_identity=self.authorized_key.signer_identity,
            key_id=self.authorized_key.key_id,
            signature="",
        )
        sig_hex = self.sign_bytes(unsigned.canonical_signing_bytes())
        return unsigned.model_copy(update={"signature": sig_hex})


def generate_ed25519_keypair(
    signer_identity: str,
    *,
    key_id: str = "yubikey-1",
) -> Ed25519KeyPair:
    """Generate a fresh Ed25519 keypair for an authorized AppSec engineer."""
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return Ed25519KeyPair(
        authorized_key=AuthorizedKey(
            signer_identity=signer_identity,
            key_id=key_id,
            public_key_bytes=pub_bytes,
            revoked=False,
        ),
        private_key=priv,
    )


def load_authorized_keys_from_file(path: str | Path) -> list[AuthorizedKey]:
    """Load authorized AppSec Ed25519 public keys from a JSON file (list or {'keys': [...]})."""
    raw: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = raw.get("keys", []) if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ValueError(
            f"Authorized keys file '{path}' must contain a JSON list or {{'keys': [...]}}"
        )
    loaded: list[AuthorizedKey] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        if "public_key_hex" in item:
            pub_bytes = bytes.fromhex(str(item["public_key_hex"]))
        elif "public_key_b64" in item:
            pub_bytes = base64.b64decode(str(item["public_key_b64"]))
        else:
            raise ValueError(
                f"Authorized key entry for '{item.get('signer_identity')}' missing "
                "'public_key_hex' or 'public_key_b64'"
            )
        loaded.append(
            AuthorizedKey(
                signer_identity=str(item["signer_identity"]),
                key_id=str(item["key_id"]),
                public_key_bytes=pub_bytes,
                revoked=bool(item.get("revoked", False)),
            )
        )
    return loaded


class LocalEd25519KeyVerifier:
    """In-memory Ed25519 KeyVerifier checking authorized AppSec public keys."""

    def __init__(self) -> None:
        self._keys: dict[tuple[str, str], AuthorizedKey] = {}

    def register_key(self, key: AuthorizedKey) -> None:
        self._keys[(key.signer_identity, key.key_id)] = key

    def revoke_key(self, signer_identity: str, key_id: str) -> None:
        existing = self._keys.get((signer_identity, key_id))
        if existing is not None:
            self._keys[(signer_identity, key_id)] = AuthorizedKey(
                signer_identity=existing.signer_identity,
                key_id=existing.key_id,
                public_key_bytes=existing.public_key_bytes,
                revoked=True,
            )

    def verify_signature(
        self,
        *,
        signer_identity: str,
        key_id: str,
        message: bytes,
        signature_hex: str,
    ) -> bool:
        entry = self._keys.get((signer_identity, key_id))
        if entry is None or entry.revoked:
            return False
        try:
            sig_bytes = bytes.fromhex(signature_hex)
            pub = Ed25519PublicKey.from_public_bytes(entry.public_key_bytes)
            pub.verify(sig_bytes, message)
            return True
        except (ValueError, InvalidSignature):
            return False
