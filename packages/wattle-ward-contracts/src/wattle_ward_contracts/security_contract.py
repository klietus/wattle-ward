"""Reusable contract test suites for KeyVerifier and EdgeEnforcer adapters."""

from __future__ import annotations

from wattle_ward_core.domain.governance import AttestationSubject, HITLAttestationToken
from wattle_ward_core.ports.security import AuthorizedKey, EdgeEnforcer, KeyVerifier


class KeyVerifierContractSuite:
    """Subclass and provide `key_verifier` and `ed25519_signer` fixtures."""

    def test_verify_valid_invalid_and_revoked(
        self,
        key_verifier: KeyVerifier,
        ed25519_signer: tuple[AuthorizedKey, object],
    ) -> None:
        auth_key, sign_fn = ed25519_signer
        assert callable(sign_fn)
        key_verifier.register_key(auth_key)

        msg = b"canonical-hitl-payload"
        sig_hex = str(sign_fn(msg))

        assert (
            key_verifier.verify_signature(
                signer_identity=auth_key.signer_identity,
                key_id=auth_key.key_id,
                message=msg,
                signature_hex=sig_hex,
            )
            is True
        )
        assert (
            key_verifier.verify_signature(
                signer_identity=auth_key.signer_identity,
                key_id=auth_key.key_id,
                message=b"tampered-payload",
                signature_hex=sig_hex,
            )
            is False
        )

        key_verifier.revoke_key(auth_key.signer_identity, auth_key.key_id)
        assert (
            key_verifier.verify_signature(
                signer_identity=auth_key.signer_identity,
                key_id=auth_key.key_id,
                message=msg,
                signature_hex=sig_hex,
            )
            is False
        )


class EdgeEnforcerContractSuite:
    """Subclass and provide an `edge_enforcer` fixture implementing EdgeEnforcer."""

    async def test_shadow_enforce_and_fast_rollback(self, edge_enforcer: EdgeEnforcer) -> None:
        r_shadow = await edge_enforcer.deploy_shadow("ctrl:1", "SecRule ARGS '@rx union'")
        assert r_shadow.mode == "shadow"
        assert await edge_enforcer.get_active_mode("ctrl:1") == "shadow"

        token = HITLAttestationToken(
            issued_at=100,
            expires_at=200,
            subject=AttestationSubject(
                vuln_id="v1",
                control_id="ctrl:1",
                bundle_hash="sha256:b",
                mitigation_artifact_hash="sha256:m",
                rollback_spec_hash="sha256:r",
                control_state_version_hash="sha256:s",
                challenge_nonce="n1",
            ),
            signer_identity="sec@internal",
            signature="deadbeef",
        )
        r_enf = await edge_enforcer.enforce("ctrl:1", "SecRule ARGS '@rx union'", token)
        assert r_enf.mode == "enforced"
        assert await edge_enforcer.get_active_mode("ctrl:1") == "enforced"

        r_rb = await edge_enforcer.rollback("ctrl:1", "REMOVE ctrl:1")
        assert r_rb.mode == "rolled_back"
        assert r_rb.duration_ms < 100.0
        assert await edge_enforcer.get_active_mode("ctrl:1") == "rolled_back"
