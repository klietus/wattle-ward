"""12-factor Pydantic settings for Wattle Ward runtime."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class WattleWardSettings(BaseSettings):
    """Environment-driven settings (`WATTLE_*`) selecting adapters, security, and server config."""

    model_config = SettingsConfigDict(
        env_prefix="WATTLE_",
        env_file=".env",
        extra="ignore",
    )

    env: Literal["dev", "staging", "prod"] = "dev"
    host: str = "127.0.0.1"
    port: int = 8000
    data_dir: str = Field(default_factory=lambda: str(Path(tempfile.gettempdir()) / "wattle-ward"))
    webhook_secret: str | None = None
    mcp_mode: Literal["readonly", "full"] = "readonly"

    # Per-port backend selection (resolved via entry_points)
    graph_backend: str = "local"
    ledger_backend: str = "local"
    artifacts_backend: str = "local"
    gate_state_backend: str = "local"
    bus_backend: str = "local"
    sandbox_backend: str = "local"
    key_verifier_backend: str = "local"
    enforcer_backend: str = "local"

    # Calibrated Decision Model (local | jev via TypeSafe AI System One API)
    decision_model_provider: str = "local"
    decision_model_backend: str = "local"
    jev_endpoint: str = "https://api.typesafe.ai/v1/systemone"
    jev_model_id: str = "jev-latest"
    jev_model_version: str = "systemone"
    jev_api_key: str | None = None
    jev_timeout_ms: int = Field(default=600, ge=10, le=30000)

    # Enrichment providers enabled (comma-separated entry-point names)
    enrichment_providers: str = "cve_research,graph_context"

    # Reactive bus & governance settings
    max_hops: int = 8
    hitl_token_ttl_seconds: int = 3600
    enable_reactive_workflows: bool = True

    def to_adapter_config(self) -> dict[str, Any]:
        return {
            "data_dir": self.data_dir,
            "max_hops": self.max_hops,
            "decision_model_backend": self.decision_model_backend,
            "jev_endpoint": self.jev_endpoint,
            "jev_model_id": self.jev_model_id,
            "jev_model_version": self.jev_model_version,
            "jev_api_key": self.jev_api_key,
            "jev_timeout_ms": self.jev_timeout_ms,
        }

    def enrichment_provider_names(self) -> list[str]:
        return [name.strip() for name in self.enrichment_providers.split(",") if name.strip()]
