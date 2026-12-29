"""Webhook HMAC verification, Bearer System JWT extraction, and declarative AuthN/AuthZ route policies."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Literal

from wattle_ward_core.domain.auth import Permission
from wattle_ward_core.domain.errors import AuthenticationError, WebhookSignatureError

SECURITY_RESPONSE_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}


def compute_webhook_signature(secret: str, raw_body: bytes) -> str:
    """Compute `sha256=<hex>` HMAC signature over raw webhook body bytes."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    *,
    env: str,
    secret: str | None,
    raw_body: bytes,
    signature_header: str | None,
) -> None:
    """Verify HMAC signature unless running in explicit dev mode with no secret configured."""
    if not secret:
        if env == "dev":
            return
        raise WebhookSignatureError(
            "WATTLE_WEBHOOK_SECRET must be configured outside WATTLE_ENV=dev"
        )

    if not signature_header:
        raise WebhookSignatureError("Missing webhook HMAC signature header")

    expected = compute_webhook_signature(secret, raw_body)
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise WebhookSignatureError("Invalid webhook HMAC-SHA256 signature")


def extract_bearer_token(authorization_header: str | None) -> str:
    """Extract a Bearer JWT from the `Authorization` header (never from query strings)."""
    if not authorization_header:
        raise AuthenticationError("Missing Authorization Bearer token")
    parts = authorization_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthenticationError("Authorization header must use 'Bearer <token>' format")
    return parts[1].strip()


@dataclass(frozen=True)
class RouteAuthPolicy:
    """AuthN/AuthZ enforcement requirement for an HTTP `(method, path)` pair."""

    mode: Literal["public", "webhook_hmac", "agent_callback_or_jwt", "authn_only", "permission"]
    permission: Permission | None = None


def resolve_route_policy(method: str, path: str) -> RouteAuthPolicy:
    """Resolve fail-closed AuthN/AuthZ policy for every Wattle Ward HTTP endpoint."""
    m = method.upper()
    p = path.rstrip("/") or "/"

    # 1. Public discovery, health probes, OAuth token exchange & static SOC UI shell
    if m == "GET" and (
        p
        in {
            "/",
            "/soc",
            "/healthz",
            "/readyz",
            "/.well-known/jwks.json",
            "/auth/oauth/authorize-url",
        }
        or p.startswith("/soc/assets/")
    ):
        return RouteAuthPolicy(mode="public")
    if m == "POST" and p in {"/auth/token/exchange", "/auth/token/refresh"}:
        return RouteAuthPolicy(mode="public")

    # 2. External webhooks verified via HMAC-SHA256 signature
    if m == "POST" and p.startswith("/webhooks/"):
        return RouteAuthPolicy(mode="webhook_hmac")

    # 3. Emergency rollbacks & self-service auth endpoints: strictly behind AuthN!
    #    (No elevated AppSec HITL approval required for rollback, preserving <100ms
    #    Operational Asymmetry while blocking unauthenticated rollback abuse.)
    if m == "POST" and (
        p.startswith("/emergency/rollback/") or p.startswith("/emergency/rules/rollback/")
    ):
        return RouteAuthPolicy(mode="authn_only", permission=Permission.ROLLBACK_EXECUTE)
    if (m == "GET" and p == "/auth/me") or (m == "POST" and p == "/auth/token/revoke"):
        return RouteAuthPolicy(mode="authn_only")

    # 4. Agent report callback: accepts per-task X-Wattle-Callback-Token / active lease OR JWT
    if m == "POST" and p.startswith("/agent-tasks/") and p.endswith("/report"):
        return RouteAuthPolicy(
            mode="agent_callback_or_jwt", permission=Permission.AGENT_TASK_REPORT
        )

    # 5. Fine-grained RBAC AuthZ policies
    if m == "GET" and p in {"/metrics", "/telemetry/snapshot", "/gates/metrics"}:
        return RouteAuthPolicy(mode="permission", permission=Permission.TELEMETRY_READ)
    if m == "GET" and (
        p
        in {
            "/reachability/dependency",
            "/facts/queue/stats",
            "/scheduler/status",
            "/api/soc/snapshot",
            "/api/soc/stream",
            "/agent-tasks",
            "/workflows/runs",
        }
        or p.startswith("/applications/")
        or p.startswith("/agent-tasks/")
        or p.startswith("/workflows/runs/")
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.GRAPH_READ)

    if (m == "GET" and (p in {"/rules/dsl", "/rules/packs"} or p.startswith("/rules/packs/"))) or (
        m == "POST" and p == "/rules/dry-run"
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.RULES_READ)

    if m == "POST" and (
        p == "/rules/proposals"
        or (
            p.startswith("/rules/proposals/") and (p.endswith("/validate") or p.endswith("/shadow"))
        )
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.RULES_PROPOSE)

    if (
        m == "POST"
        and p.startswith("/rules/proposals/")
        and (p.endswith("/challenge") or p.endswith("/promote"))
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.RULES_PROMOTE)

    if m == "POST" and p.startswith("/mitigations/") and p.endswith("/evidence-bundle"):
        return RouteAuthPolicy(mode="permission", permission=Permission.MITIGATION_BUNDLE)

    if m == "POST" and p == "/ci/regression-gate":
        return RouteAuthPolicy(mode="permission", permission=Permission.CI_REGRESSION_GATE)

    if m == "POST" and (
        p in {"/gates/flush", "/facts/reconcile/drain", "/scheduler/tick"}
        or (p.startswith("/scheduler/jobs/") and p.endswith("/run"))
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.SCHEDULER_MANAGE)

    if m == "POST" and (
        p == "/agent-tasks/claim" or (p.startswith("/agent-tasks/") and p.endswith("/heartbeat"))
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.AGENT_TASK_CLAIM)

    if m == "POST" and (
        p == "/agent-tasks/reap" or (p.startswith("/agent-tasks/") and p.endswith("/cancel"))
    ):
        return RouteAuthPolicy(mode="permission", permission=Permission.AGENT_TASK_MANAGE)

    if m == "POST" and p == "/api/soc/simulate":
        return RouteAuthPolicy(mode="permission", permission=Permission.SOC_SIMULATE)

    if m == "POST" and p == "/auth/keys/rotate":
        return RouteAuthPolicy(mode="permission", permission=Permission.AUTH_ADMIN)

    # Fail-closed default for any unknown/newly added route
    return RouteAuthPolicy(mode="permission", permission=Permission.AUTH_ADMIN)
