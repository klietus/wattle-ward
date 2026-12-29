"""Pure-Python AuthN/AuthZ, RBAC, OAuth2/OIDC identity, and System JWT domain contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

import uuid6
from pydantic import BaseModel, ConfigDict, Field


class Role(StrEnum):
    """Wattle Ward RBAC roles mapped from external OAuth2/OIDC groups and scopes."""

    VIEWER = "viewer"
    RESPONDER = "responder"
    OPERATOR = "operator"
    APPSEC = "appsec"
    AGENT_WORKER = "agent_worker"
    ADMIN = "admin"


class Permission(StrEnum):
    """Fine-grained control-plane authorization permissions."""

    GRAPH_READ = "graph:read"
    TELEMETRY_READ = "telemetry:read"
    RULES_READ = "rules:read"
    RULES_PROPOSE = "rules:propose"
    RULES_PROMOTE = "rules:promote"
    MITIGATION_BUNDLE = "mitigation:bundle"
    MITIGATION_ENFORCE = "mitigation:enforce"
    ROLLBACK_EXECUTE = "rollback:execute"
    CI_REGRESSION_GATE = "ci:regression_gate"
    AGENT_TASK_CLAIM = "agent_task:claim"
    AGENT_TASK_REPORT = "agent_task:report"
    AGENT_TASK_MANAGE = "agent_task:manage"
    SCHEDULER_MANAGE = "scheduler:manage"
    SOC_SIMULATE = "soc:simulate"
    AUTH_ADMIN = "auth:admin"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    # Every authenticated human/operator role may trigger emergency rollback (AuthN-gated,
    # zero Ed25519 HITL approval required) to preserve Operational Asymmetry while blocking
    # unauthenticated anonymous rollback abuse.
    Role.VIEWER: frozenset(
        {
            Permission.GRAPH_READ,
            Permission.TELEMETRY_READ,
            Permission.RULES_READ,
            Permission.ROLLBACK_EXECUTE,
        }
    ),
    Role.RESPONDER: frozenset(
        {
            Permission.GRAPH_READ,
            Permission.TELEMETRY_READ,
            Permission.RULES_READ,
            Permission.ROLLBACK_EXECUTE,
        }
    ),
    Role.OPERATOR: frozenset(
        {
            Permission.GRAPH_READ,
            Permission.TELEMETRY_READ,
            Permission.RULES_READ,
            Permission.ROLLBACK_EXECUTE,
            Permission.CI_REGRESSION_GATE,
            Permission.SCHEDULER_MANAGE,
            Permission.AGENT_TASK_MANAGE,
            Permission.SOC_SIMULATE,
        }
    ),
    Role.APPSEC: frozenset(
        {
            Permission.GRAPH_READ,
            Permission.TELEMETRY_READ,
            Permission.RULES_READ,
            Permission.RULES_PROPOSE,
            Permission.RULES_PROMOTE,
            Permission.MITIGATION_BUNDLE,
            Permission.MITIGATION_ENFORCE,
            Permission.ROLLBACK_EXECUTE,
            Permission.CI_REGRESSION_GATE,
            Permission.AGENT_TASK_MANAGE,
            Permission.SOC_SIMULATE,
        }
    ),
    Role.AGENT_WORKER: frozenset(
        {
            Permission.GRAPH_READ,
            Permission.RULES_READ,
            Permission.AGENT_TASK_CLAIM,
            Permission.AGENT_TASK_REPORT,
        }
    ),
    Role.ADMIN: frozenset(Permission),
}


def permissions_for_roles(roles: list[Role] | tuple[Role, ...] | set[Role]) -> list[Permission]:
    """Compute sorted union of RBAC permissions granted by `roles`."""
    granted: set[Permission] = set()
    for role in roles:
        granted.update(ROLE_PERMISSIONS.get(role, frozenset()))
    return sorted(granted, key=lambda p: p.value)


class OAuthIdentity(BaseModel):
    """Verified external identity extracted from an OAuth2/OIDC provider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: str
    subject: str
    email: str | None = None
    name: str | None = None
    groups: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    raw_claims: dict[str, Any] = Field(default_factory=dict)


class OAuthRoleMapping(BaseModel):
    """Deterministic mapping from IdP groups/scopes to Wattle Ward RBAC roles."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    default_role: Role = Role.VIEWER
    admin_groups: list[str] = Field(default_factory=lambda: ["wattle-admin", "security-admins"])
    appsec_groups: list[str] = Field(default_factory=lambda: ["wattle-appsec", "appsec"])
    operator_groups: list[str] = Field(default_factory=lambda: ["wattle-operator", "sre", "ops"])
    responder_groups: list[str] = Field(
        default_factory=lambda: ["wattle-responder", "soc", "oncall"]
    )
    agent_groups: list[str] = Field(default_factory=lambda: ["wattle-agent", "automation-agents"])


def map_oauth_identity_to_roles(
    identity: OAuthIdentity,
    mapping: OAuthRoleMapping | None = None,
) -> list[Role]:
    """Map verified OAuth groups and scopes into deterministic Wattle Ward RBAC roles."""
    cfg = mapping or OAuthRoleMapping()
    tokens = {g.strip().lower() for g in identity.groups if g.strip()} | {
        s.strip().lower() for s in identity.scopes if s.strip()
    }
    roles: set[Role] = set()

    def _matches(candidates: list[str]) -> bool:
        return any(c.strip().lower() in tokens for c in candidates if c.strip())

    if _matches(cfg.admin_groups) or "wattle:admin" in tokens:
        roles.add(Role.ADMIN)
    if _matches(cfg.appsec_groups) or "wattle:appsec" in tokens:
        roles.add(Role.APPSEC)
    if _matches(cfg.operator_groups) or "wattle:operator" in tokens:
        roles.add(Role.OPERATOR)
    if _matches(cfg.responder_groups) or "wattle:responder" in tokens:
        roles.add(Role.RESPONDER)
    if _matches(cfg.agent_groups) or "wattle:agent" in tokens:
        roles.add(Role.AGENT_WORKER)

    if not roles:
        roles.add(cfg.default_role)
    return sorted(roles, key=lambda r: r.value)


class SystemJWTClaims(BaseModel):
    """Verified claims carried inside a short-lived Wattle Ward System JWT."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    iss: str
    sub: str
    aud: str
    exp: int
    iat: int
    nbf: int
    jti: str = Field(default_factory=lambda: f"jwt-{uuid6.uuid7()}")
    token_type: Literal["access", "refresh"] = "access"
    roles: list[Role] = Field(default_factory=list)
    permissions: list[Permission] = Field(default_factory=list)
    idp: str = "oauth"
    email: str | None = None
    family_id: str | None = None


class AuthPrincipal(BaseModel):
    """Authenticated & authorized caller context attached to every protected request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sub: str
    email: str | None = None
    idp: str = "oauth"
    jti: str
    roles: list[Role] = Field(default_factory=list)
    permissions: list[Permission] = Field(default_factory=list)
    expires_at: datetime

    def has_permission(self, permission: Permission) -> bool:
        if Role.ADMIN in self.roles:
            return True
        return permission in self.permissions


class TokenPair(BaseModel):
    """Short-lived System Access JWT + rotatable Refresh Token returned by token exchange."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    token_type: Literal["Bearer"] = "Bearer"
    access_token: str
    expires_in: int = Field(ge=1)
    refresh_token: str
    refresh_expires_in: int = Field(ge=1)
    jti: str
    scope: str = ""
    roles: list[Role] = Field(default_factory=list)
    permissions: list[Permission] = Field(default_factory=list)
    issued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class JWKSKey(BaseModel):
    """Public JWK entry (RFC 8037 OKP Ed25519) exposed at `/.well-known/jwks.json`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kid: str
    kty: Literal["OKP"] = "OKP"
    crv: Literal["Ed25519"] = "Ed25519"
    use: Literal["sig"] = "sig"
    alg: Literal["EdDSA"] = "EdDSA"
    x: str


class JWKSDocument(BaseModel):
    """Standard JSON Web Key Set response exposing active & rotated public verification keys."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    keys: list[JWKSKey] = Field(default_factory=list)


class OAuthTokenExchangeRequest(BaseModel):
    """Request to trade an external OAuth2/OIDC token or authorization code for a System JWT."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    grant_type: Literal[
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "oauth_access_token",
        "oidc_id_token",
        "authorization_code",
    ] = "urn:ietf:params:oauth:grant-type:token-exchange"
    subject_token: str | None = None
    subject_token_type: Literal[
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:id_token",
    ] = "urn:ietf:params:oauth:token-type:access_token"
    code: str | None = None
    redirect_uri: str | None = None
    code_verifier: str | None = None


class RefreshTokenRequest(BaseModel):
    """Single-use refresh token rotation request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    refresh_token: str


class RevokeTokenRequest(BaseModel):
    """Request to explicitly revoke an access or refresh token by `jti` (or current bearer)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    jti: str | None = None
    reason: str = "user_logout"
