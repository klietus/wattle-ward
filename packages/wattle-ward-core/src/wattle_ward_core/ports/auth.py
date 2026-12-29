"""AuthN/AuthZ port interfaces — System JWT issuer/verifier and OAuth2/OIDC token verifier."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.auth import (
    AuthPrincipal,
    JWKSDocument,
    OAuthIdentity,
    Permission,
    Role,
    TokenPair,
)


@runtime_checkable
class SystemTokenService(Protocol):
    """Asymmetric System JWT issuer, verifier, refresh rotator, and revocation store."""

    async def initialize(self) -> None: ...

    async def close(self) -> None: ...

    async def issue_token_pair(
        self,
        *,
        subject: str,
        roles: list[Role],
        permissions: list[Permission],
        idp: str = "oauth",
        email: str | None = None,
        now: datetime | None = None,
    ) -> TokenPair: ...

    async def verify_access_token(
        self,
        token: str,
        *,
        now: datetime | None = None,
    ) -> AuthPrincipal: ...

    async def refresh_token_pair(
        self,
        refresh_token: str,
        *,
        now: datetime | None = None,
    ) -> TokenPair: ...

    async def revoke_jti(
        self,
        jti: str,
        *,
        expires_at: datetime | None = None,
        reason: str = "revoked",
    ) -> None: ...

    async def is_revoked(self, jti: str) -> bool: ...

    async def rotate_signing_key(self) -> str:
        """Mint a new active signing key (`kid`) while keeping prior keys valid for verification."""
        ...

    def get_jwks(self) -> JWKSDocument: ...


@runtime_checkable
class OAuthTokenVerifier(Protocol):
    """External OAuth2/OIDC token & authorization-code verifier producing OAuthIdentity."""

    @property
    def provider_name(self) -> str: ...

    async def verify_oauth_token(
        self,
        token: str,
        *,
        token_hint: str = "access_token",
    ) -> OAuthIdentity: ...

    async def exchange_authorization_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> OAuthIdentity: ...

    def build_authorize_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str | None = None,
        scope: str = "openid profile email",
    ) -> str: ...
