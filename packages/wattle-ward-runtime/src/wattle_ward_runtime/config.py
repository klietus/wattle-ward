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
    enrichment_providers: str = "cve_research,code_reachability,graph_context"
    osv_endpoint: str = "https://api.osv.dev"
    osv_timeout_s: float = Field(default=5.0, ge=0.1, le=60.0)
    repo_roots: str = ""

    # Telemetry & pluggable MetricsProvider (local | prometheus | otlp | statsd | aws_cloudwatch | gcp_monitoring)
    metrics_backend: str = "local"
    telemetry_service_name: str = "wattle-ward"
    structured_logs: bool = False
    otlp_endpoint: str = "http://127.0.0.1:4318/v1/metrics"
    otlp_api_key: str | None = None
    otlp_timeout_s: float = Field(default=3.0, ge=0.1, le=30.0)
    statsd_host: str = "127.0.0.1"
    statsd_port: int = Field(default=8125, ge=1, le=65535)
    statsd_prefix: str = "wattle_ward"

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
            "osv_endpoint": self.osv_endpoint,
            "osv_timeout_s": self.osv_timeout_s,
            "repo_roots": self.repo_root_paths(),
            "metrics_backend": self.metrics_backend,
            "telemetry_service_name": self.telemetry_service_name,
            "structured_logs": self.structured_logs,
            "otlp_endpoint": self.otlp_endpoint,
            "otlp_api_key": self.otlp_api_key,
            "otlp_timeout_s": self.otlp_timeout_s,
            "statsd_host": self.statsd_host,
            "statsd_port": self.statsd_port,
            "statsd_prefix": self.statsd_prefix,
        }

    def repo_root_paths(self) -> list[str]:
        return [p.strip() for p in self.repo_roots.split(",") if p.strip()]

    def enrichment_provider_names(self) -> list[str]:
        return [name.strip() for name in self.enrichment_providers.split(",") if name.strip()]
