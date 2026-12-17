"""Constant-time HMAC-SHA256 webhook signature verification."""

from __future__ import annotations

import hashlib
import hmac

from wattle_ward_core.domain.errors import WebhookSignatureError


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
