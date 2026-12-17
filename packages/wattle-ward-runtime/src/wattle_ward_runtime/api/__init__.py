"""FastAPI HTTP control plane for webhooks, CI regression gates, and zero-auth rollback."""

from wattle_ward_runtime.api.app import create_app

__all__ = ["create_app"]
