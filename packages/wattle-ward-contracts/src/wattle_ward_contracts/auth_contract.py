"""Reusable SystemTokenService contract test suite (JWT security, rotation, revocation)."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from wattle_ward_core.domain.auth import Permission, Role, permissions_for_roles
from wattle_ward_core.domain.errors import AuthenticationError
from wattle_ward_core.ports.auth import SystemTokenService


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class SystemTokenServiceContractSuite:
    """Subclass and supply a `token_service` fixture to verify SystemTokenService security."""

    @pytest.fixture
    async def token_service(self) -> SystemTokenService:  # pragma: no cover - overridden
        raise NotImplementedError

    async def test_issue_verify_rotate_refresh_revoke_and_attack_rejections(
        self, token_service: SystemTokenService
    ) -> None:
        t0 = datetime(2026, 8, 1, 12, 0, 0, tzinfo=UTC)
        roles = [Role.APPSEC]
        perms = permissions_for_roles(roles)

        # 1. Issue short-lived EdDSA System JWT + refresh token
        pair = await token_service.issue_token_pair(
            subject="alice@corp.internal",
            roles=roles,
            permissions=perms,
            idp="okta",
            email="alice@corp.internal",
            now=t0,
        )
        assert pair.token_type == "Bearer"
        assert pair.expires_in <= 900
        assert len(pair.access_token.split(".")) == 3

        # 2. Valid token verifies cleanly and yields expected principal
        principal = await token_service.verify_access_token(pair.access_token, now=t0)
        assert principal.sub == "alice@corp.internal"
        assert principal.email == "alice@corp.internal"
        assert principal.idp == "okta"
        assert Role.APPSEC in principal.roles
        assert principal.has_permission(Permission.ROLLBACK_EXECUTE)
        assert principal.has_permission(Permission.RULES_PROMOTE)

        # 3. Refresh token MUST NOT be accepted as an access bearer token
        with pytest.raises(AuthenticationError):
            await token_service.verify_access_token(pair.refresh_token, now=t0)

        # 4. Reject `alg: "none"` attack
        none_hdr = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
        fake_body = _b64url(
            json.dumps(
                {
                    "iss": "wattle-ward",
                    "sub": "attacker",
                    "aud": "wattle-ward-api",
                    "exp": int((t0 + timedelta(minutes=10)).timestamp()),
                    "iat": int(t0.timestamp()),
                    "nbf": int(t0.timestamp()),
                    "jti": "jwt-none",
                    "token_type": "access",
                    "roles": ["admin"],
                    "permissions": [p.value for p in Permission],
                }
            ).encode("utf-8")
        )
        with pytest.raises(AuthenticationError):
            await token_service.verify_access_token(f"{none_hdr}.{fake_body}.", now=t0)

        # 5. Reject tampered payload signature
        parts = pair.access_token.split(".")
        tampered = f"{parts[0]}.{fake_body}.{parts[2]}"
        with pytest.raises(AuthenticationError):
            await token_service.verify_access_token(tampered, now=t0)

        # 6. Reject expired token
        with pytest.raises(AuthenticationError):
            await token_service.verify_access_token(
                pair.access_token,
                now=t0 + timedelta(seconds=pair.expires_in + 120),
            )

        # 7. Key rotation keeps previous tokens valid & exposes both keys in JWKS
        new_kid = await token_service.rotate_signing_key()
        jwks = token_service.get_jwks()
        kids = {k.kid for k in jwks.keys}
        assert new_kid in kids
        assert len(jwks.keys) >= 2
        assert (await token_service.verify_access_token(pair.access_token, now=t0)).sub == (
            "alice@corp.internal"
        )

        # 8. Single-use refresh rotation + reuse detection revokes entire token family
        rotated = await token_service.refresh_token_pair(
            pair.refresh_token, now=t0 + timedelta(minutes=1)
        )
        assert rotated.access_token != pair.access_token
        assert rotated.refresh_token != pair.refresh_token

        # Replaying old refresh token triggers family revocation!
        with pytest.raises(AuthenticationError):
            await token_service.refresh_token_pair(
                pair.refresh_token, now=t0 + timedelta(minutes=2)
            )
        # Newly rotated refresh token from the compromised family is now rejected too!
        with pytest.raises(AuthenticationError):
            await token_service.refresh_token_pair(
                rotated.refresh_token, now=t0 + timedelta(minutes=2)
            )

        # 9. Explicit JTI revocation immediately blocks an otherwise valid access token
        fresh = await token_service.issue_token_pair(
            subject="bob@corp.internal",
            roles=[Role.VIEWER],
            permissions=permissions_for_roles([Role.VIEWER]),
            now=t0,
        )
        await token_service.revoke_jti(fresh.jti, reason="compromised")
        assert await token_service.is_revoked(fresh.jti) is True
        with pytest.raises(AuthenticationError):
            await token_service.verify_access_token(fresh.access_token, now=t0)
