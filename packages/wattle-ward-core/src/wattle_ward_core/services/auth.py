"""AuthService — OAuth2/OIDC to System JWT token exchange, refresh rotation, revocation, and RBAC."""

from __future__ import annotations

from datetime import datetime

from wattle_ward_core.domain.auth import (
    AuthPrincipal,
    JWKSDocument,
    OAuthIdentity,
    OAuthRoleMapping,
    OAuthTokenExchangeRequest,
    Permission,
    TokenPair,
    map_oauth_identity_to_roles,
    permissions_for_roles,
)
from wattle_ward_core.domain.errors import AuthenticationError, AuthorizationError
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.auth import OAuthTokenVerifier, SystemTokenService
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider


class AuthService:
    """Deterministic AuthN/AuthZ orchestrator trading external OAuth tokens for short-lived System JWTs."""

    def __init__(
        self,
        *,
        token_service: SystemTokenService,
        oauth_verifier: OAuthTokenVerifier,
        role_mapping: OAuthRoleMapping | None = None,
        telemetry: TelemetryProvider | None = None,
    ) -> None:
        self._tokens = token_service
        self._oauth = oauth_verifier
        self._role_mapping = role_mapping or OAuthRoleMapping()
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()

    @property
    def token_service(self) -> SystemTokenService:
        return self._tokens

    @property
    def oauth_verifier(self) -> OAuthTokenVerifier:
        return self._oauth

    def get_jwks(self) -> JWKSDocument:
        return self._tokens.get_jwks()

    def build_authorize_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str | None = None,
        scope: str = "openid profile email",
    ) -> str:
        return self._oauth.build_authorize_url(
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=code_challenge,
            scope=scope,
        )

    async def exchange_oauth_token(
        self,
        request: OAuthTokenExchangeRequest,
        *,
        now: datetime | None = None,
    ) -> tuple[TokenPair, OAuthIdentity]:
        """Verify external OAuth2/OIDC credential and issue a short-lived Wattle Ward System JWT pair."""
        with self._telemetry.start_span(
            "auth.oauth_token_exchange",
            attributes={"grant_type": request.grant_type, "provider": self._oauth.provider_name},
        ):
            try:
                if request.grant_type == "authorization_code":
                    if not request.code or not request.redirect_uri:
                        raise AuthenticationError(
                            "authorization_code grant requires both 'code' and 'redirect_uri'"
                        )
                    identity = await self._oauth.exchange_authorization_code(
                        code=request.code,
                        redirect_uri=request.redirect_uri,
                        code_verifier=request.code_verifier,
                    )
                else:
                    if not request.subject_token:
                        raise AuthenticationError(
                            "OAuth token exchange requires a non-empty 'subject_token'"
                        )
                    token_hint = (
                        "id_token"
                        if (
                            request.grant_type == "oidc_id_token"
                            or request.subject_token_type
                            == "urn:ietf:params:oauth:token-type:id_token"
                        )
                        else "access_token"
                    )
                    identity = await self._oauth.verify_oauth_token(
                        request.subject_token,
                        token_hint=token_hint,
                    )

                roles = map_oauth_identity_to_roles(identity, self._role_mapping)
                perms = permissions_for_roles(roles)
                pair = await self._tokens.issue_token_pair(
                    subject=identity.subject,
                    roles=roles,
                    permissions=perms,
                    idp=identity.provider,
                    email=identity.email,
                    now=now,
                )
            except AuthenticationError:
                self._telemetry.metrics.increment(
                    MetricNames.AUTH_TOKEN_EXCHANGES_TOTAL,
                    tags={"provider": self._oauth.provider_name, "outcome": "denied"},
                )
                raise

            self._telemetry.metrics.increment(
                MetricNames.AUTH_TOKEN_EXCHANGES_TOTAL,
                tags={"provider": identity.provider, "outcome": "ok"},
            )
            return pair, identity

    async def refresh_system_token(
        self,
        refresh_token: str,
        *,
        now: datetime | None = None,
    ) -> TokenPair:
        """Rotate a single-use refresh token into a fresh System JWT pair."""
        try:
            pair = await self._tokens.refresh_token_pair(refresh_token, now=now)
        except AuthenticationError:
            self._telemetry.metrics.increment(
                MetricNames.AUTH_REFRESH_TOTAL, tags={"outcome": "denied"}
            )
            raise
        self._telemetry.metrics.increment(MetricNames.AUTH_REFRESH_TOTAL, tags={"outcome": "ok"})
        return pair

    async def revoke_token(
        self,
        *,
        jti: str,
        expires_at: datetime | None = None,
        reason: str = "user_logout",
    ) -> None:
        await self._tokens.revoke_jti(jti, expires_at=expires_at, reason=reason)
        self._telemetry.metrics.increment(
            MetricNames.AUTH_REVOCATIONS_TOTAL, tags={"reason": reason}
        )

    async def authenticate_bearer(
        self,
        token: str,
        *,
        now: datetime | None = None,
    ) -> AuthPrincipal:
        """Verify an incoming System Access JWT and return its AuthPrincipal."""
        try:
            principal = await self._tokens.verify_access_token(token, now=now)
        except AuthenticationError:
            self._telemetry.metrics.increment(
                MetricNames.AUTH_REQUESTS_TOTAL, tags={"outcome": "unauthenticated"}
            )
            self._telemetry.metrics.increment(
                MetricNames.AUTH_DENIALS_TOTAL, tags={"kind": "authn"}
            )
            raise
        self._telemetry.metrics.increment(
            MetricNames.AUTH_REQUESTS_TOTAL, tags={"outcome": "authenticated"}
        )
        return principal

    def authorize(
        self,
        principal: AuthPrincipal,
        required_permission: Permission | None = None,
    ) -> None:
        """Enforce RBAC permission on an already-authenticated principal."""
        if required_permission is None:
            return
        if not principal.has_permission(required_permission):
            self._telemetry.metrics.increment(
                MetricNames.AUTH_DENIALS_TOTAL,
                tags={"kind": "authz", "permission": required_permission.value},
            )
            raise AuthorizationError(
                f"Principal '{principal.sub}' lacks required permission '{required_permission.value}'"
            )
