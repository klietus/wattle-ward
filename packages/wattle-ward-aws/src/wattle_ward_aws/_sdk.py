"""Lazy AWS SDK (`boto3`) loader so base installs remain lightweight and contract-testable."""

from __future__ import annotations

import importlib
from typing import Any

from wattle_ward_core.domain.errors import AdapterNotConfiguredError


def require_boto3_client(
    service_name: str,
    *,
    region: str,
    adapter_name: str,
    endpoint_url: str | None = None,
) -> Any:
    """Lazily construct a `boto3` client or raise `AdapterNotConfiguredError` if SDK is absent."""
    try:
        boto3 = importlib.import_module("boto3")
    except ImportError as exc:
        raise AdapterNotConfiguredError(
            f"{adapter_name} requires 'boto3' (install with `pip install wattle-ward-aws[sdk]`)."
        ) from exc

    kwargs: dict[str, Any] = {"region_name": region}
    if endpoint_url:
        kwargs["endpoint_url"] = endpoint_url
    return boto3.client(service_name, **kwargs)


def require_boto3_resource(
    service_name: str,
    *,
    region: str,
    adapter_name: str,
) -> Any:
    """Lazily construct a `boto3` resource or raise `AdapterNotConfiguredError` if SDK is absent."""
    try:
        boto3 = importlib.import_module("boto3")
    except ImportError as exc:
        raise AdapterNotConfiguredError(
            f"{adapter_name} requires 'boto3' (install with `pip install wattle-ward-aws[sdk]`)."
        ) from exc
    return boto3.resource(service_name, region_name=region)


def is_aws_error_code(exc: BaseException, *codes: str) -> bool:
    """Inspect a botocore ClientError (or compatible test double) for specific error codes."""
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        err = resp.get("Error")
        if isinstance(err, dict):
            code = str(err.get("Code", ""))
            if code in codes:
                return True
    name = type(exc).__name__
    return name in codes
