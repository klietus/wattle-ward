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
    fact_queue_backend: str = "local"
    watchers_auto_reconcile: bool = True
    rules_backend: str = "local"
    rules_dir: str | None = None
    preload_default_rules: bool = True
    scheduler_lease_backend: str = "local"
    agent_task_queue_backend: str = "local"
    workflow_execution_mode: Literal["sync", "async_queue"] = "sync"
    agent_task_lease_seconds: float = Field(default=120.0, ge=5.0, le=3600.0)
    agent_task_max_in_flight_per_group: int = Field(default=1, ge=1, le=100)
    agent_task_reap_interval_s: float = Field(default=15.0, ge=0.1, le=3600.0)

    # Scaled-out worker & zero-touch out-of-band poller configuration
    worker_id: str | None = None
    worker_roles: str = "all"
    reconciler_poll_interval_s: float = Field(default=2.0, ge=0.01, le=3600.0)
    maintenance_poll_interval_s: float = Field(default=15.0, ge=0.01, le=3600.0)
    k8s_api_server: str | None = None
    k8s_cluster_name: str = "default"
    k8s_bearer_token: str | None = None
    k8s_namespaces: str = ""
    k8s_poll_interval_s: float = Field(default=60.0, ge=1.0, le=86400.0)
    repo_poll_interval_s: float = Field(default=300.0, ge=1.0, le=86400.0)
    cartography_neo4j_url: str | None = None
    cartography_neo4j_database: str = "neo4j"
    cartography_neo4j_user: str | None = None
    cartography_neo4j_password: str | None = None
    cartography_neo4j_token: str | None = None
    cartography_poll_interval_s: float = Field(default=120.0, ge=1.0, le=86400.0)
    cartography_timeout_s: float = Field(default=10.0, ge=0.5, le=120.0)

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
    repo_inspector_backend: Literal["local", "github"] = "local"
    repo_roots: str = ""
    github_api_url: str = "https://api.github.com"
    github_token: str | None = None
    github_org: str | None = None
    github_repos: str = ""

    # Historical / shadow HTTP traffic replay engine (local simulator | http live corpus replay)
    replay_backend: Literal["local", "http"] = "local"
    replay_target_url: str = "http://127.0.0.1:8080"
    replay_corpus_dir: str | None = None
    replay_timeout_s: float = Field(default=5.0, ge=0.1, le=60.0)

    # Sandbox execution mode (subprocess | saas_staging | saas_docker)
    sandbox_mode: Literal["subprocess", "saas_staging", "saas_docker"] = "subprocess"
    staging_allowed_hosts: str = ""
    staging_default_target_url: str | None = None
    staging_allow_private_networks: bool = False
    staging_docker_probe_image: str = "alpine:3.21"
    staging_auth_header_name: str | None = None
    staging_auth_token: str | None = None
    staging_regression_health_path: str | None = None

    # Neural-plane LLM & external sidecar agents (local | llm | decepticon | autobot)
    agent_backend: Literal["local", "llm"] = "local"
    synthesis_backend: Literal["local", "llm", "decepticon"] | None = None
    defense_backend: Literal["local", "llm", "autobot"] | None = None
    remediation_backend: Literal["local", "llm", "autobot"] | None = None
    llm_endpoint: str = "https://api.openai.com/v1/chat/completions"
    llm_model: str = "gpt-4.1-mini"
    llm_api_key: str | None = None
    llm_timeout_s: float = Field(default=30.0, ge=1.0, le=180.0)
    llm_temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    decepticon_endpoint: str = "http://127.0.0.1:8091/api/v1/repro"
    decepticon_protocol: Literal["http", "mcp"] = "http"
    decepticon_api_key: str | None = None
    decepticon_timeout_s: float = Field(default=120.0, ge=1.0, le=1800.0)
    autobot_endpoint: str = "http://127.0.0.1:8092/api/v1/blue"
    autobot_protocol: Literal["http", "mcp"] = "http"
    autobot_api_key: str | None = None
    autobot_timeout_s: float = Field(default=60.0, ge=1.0, le=1800.0)
    purple_team_max_bypass_rounds: int = Field(default=0, ge=0, le=5)

    # Multi-platform Bug Bounty Watcher (Step 1 safety/injection gate + Step 2 dual-pass + Jev)
    bounty_digest_backend: Literal["local", "llm"] = "local"
    bounty_pass_b_model: str | None = None
    bounty_arbiter_confidence_floor: float = Field(default=0.75, ge=0.0, le=1.0)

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
    authorized_keys_path: str | None = None
    enable_reactive_workflows: bool = True
    serve_background_loops: bool = True
    serve_background_interval_s: float = Field(default=5.0, ge=0.1, le=300.0)

    # AuthN / AuthZ (OAuth2/OIDC -> short-lived EdDSA System JWTs)
    auth_enabled: bool | None = None
    auth_backend: str = "local"
    jwt_issuer: str = "wattle-ward"
    jwt_audience: str = "wattle-ward-api"
    jwt_access_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    jwt_refresh_ttl_seconds: int = Field(default=604_800, ge=300, le=2_592_000)
    jwt_key_path: str | None = None
    oauth_provider: str = "oidc"
    oauth_issuer: str | None = None
    oauth_audience: str | None = None
    oauth_client_id: str | None = None
    oauth_client_secret: str | None = None
    oauth_authorize_url: str | None = None
    oauth_token_url: str | None = None
    oauth_userinfo_url: str | None = None
    oauth_introspection_url: str | None = None
    oauth_jwks_url: str | None = None
    oauth_allow_dev_tokens: bool = False
    oauth_default_role: str = "viewer"
    oauth_admin_groups: str = "wattle-admin,security-admins"
    oauth_appsec_groups: str = "wattle-appsec,appsec"
    oauth_operator_groups: str = "wattle-operator,sre,ops"
    oauth_responder_groups: str = "wattle-responder,soc,oncall"
    oauth_agent_groups: str = "wattle-agent,automation-agents"

    def is_auth_enabled(self) -> bool:
        """Fail-closed outside WATTLE_ENV=dev unless explicitly overridden."""
        if self.auth_enabled is not None:
            return self.auth_enabled
        return self.env != "dev"

    def to_adapter_config(self) -> dict[str, Any]:
        return {
            "data_dir": self.data_dir,
            "rules_dir": self.rules_dir,
            "authorized_keys_path": self.authorized_keys_path,
            "max_hops": self.max_hops,
            "decision_model_backend": self.decision_model_backend,
            "jev_endpoint": self.jev_endpoint,
            "jev_model_id": self.jev_model_id,
            "jev_model_version": self.jev_model_version,
            "jev_api_key": self.jev_api_key,
            "jev_timeout_ms": self.jev_timeout_ms,
            "osv_endpoint": self.osv_endpoint,
            "osv_timeout_s": self.osv_timeout_s,
            "repo_inspector_backend": self.repo_inspector_backend,
            "repo_roots": self.repo_root_paths(),
            "github_api_url": self.github_api_url,
            "github_token": self.github_token,
            "github_org": self.github_org,
            "github_repos": self.github_repo_list(),
            "replay_backend": self.replay_backend,
            "replay_target_url": self.replay_target_url,
            "replay_corpus_dir": self.replay_corpus_dir,
            "replay_timeout_s": self.replay_timeout_s,
            "sandbox_mode": self.sandbox_mode,
            "staging_allowed_hosts": self.staging_allowed_host_list(),
            "staging_default_target_url": self.staging_default_target_url,
            "staging_allow_private_networks": self.staging_allow_private_networks,
            "staging_docker_probe_image": self.staging_docker_probe_image,
            "staging_auth_header_name": self.staging_auth_header_name,
            "staging_auth_token": self.staging_auth_token,
            "staging_regression_health_path": self.staging_regression_health_path,
            "agent_backend": self.agent_backend,
            "synthesis_backend": self.synthesis_backend,
            "defense_backend": self.defense_backend,
            "remediation_backend": self.remediation_backend,
            "llm_endpoint": self.llm_endpoint,
            "llm_model": self.llm_model,
            "llm_api_key": self.llm_api_key,
            "llm_timeout_s": self.llm_timeout_s,
            "llm_temperature": self.llm_temperature,
            "decepticon_endpoint": self.decepticon_endpoint,
            "decepticon_protocol": self.decepticon_protocol,
            "decepticon_api_key": self.decepticon_api_key,
            "decepticon_timeout_s": self.decepticon_timeout_s,
            "autobot_endpoint": self.autobot_endpoint,
            "autobot_protocol": self.autobot_protocol,
            "autobot_api_key": self.autobot_api_key,
            "autobot_timeout_s": self.autobot_timeout_s,
            "purple_team_max_bypass_rounds": self.purple_team_max_bypass_rounds,
            "bounty_digest_backend": self.bounty_digest_backend,
            "bounty_pass_b_model": self.bounty_pass_b_model,
            "bounty_arbiter_confidence_floor": self.bounty_arbiter_confidence_floor,
            "metrics_backend": self.metrics_backend,
            "telemetry_service_name": self.telemetry_service_name,
            "structured_logs": self.structured_logs,
            "otlp_endpoint": self.otlp_endpoint,
            "otlp_api_key": self.otlp_api_key,
            "otlp_timeout_s": self.otlp_timeout_s,
            "statsd_host": self.statsd_host,
            "statsd_port": self.statsd_port,
            "statsd_prefix": self.statsd_prefix,
            "k8s_api_server": self.k8s_api_server,
            "k8s_cluster_name": self.k8s_cluster_name,
            "k8s_bearer_token": self.k8s_bearer_token,
            "k8s_namespaces": self.k8s_namespace_list(),
            "k8s_poll_interval_s": self.k8s_poll_interval_s,
            "repo_poll_interval_s": self.repo_poll_interval_s,
            "cartography_neo4j_url": self.cartography_neo4j_url,
            "cartography_neo4j_database": self.cartography_neo4j_database,
            "cartography_neo4j_user": self.cartography_neo4j_user,
            "cartography_neo4j_password": self.cartography_neo4j_password,
            "cartography_neo4j_token": self.cartography_neo4j_token,
            "cartography_poll_interval_s": self.cartography_poll_interval_s,
            "cartography_timeout_s": self.cartography_timeout_s,
            "jwt_issuer": self.jwt_issuer,
            "jwt_audience": self.jwt_audience,
            "jwt_access_ttl_seconds": self.jwt_access_ttl_seconds,
            "jwt_refresh_ttl_seconds": self.jwt_refresh_ttl_seconds,
            "jwt_key_path": self.jwt_key_path,
            "oauth_provider": self.oauth_provider,
            "oauth_issuer": self.oauth_issuer,
            "oauth_audience": self.oauth_audience,
            "oauth_client_id": self.oauth_client_id,
            "oauth_client_secret": self.oauth_client_secret,
            "oauth_authorize_url": self.oauth_authorize_url,
            "oauth_token_url": self.oauth_token_url,
            "oauth_userinfo_url": self.oauth_userinfo_url,
            "oauth_introspection_url": self.oauth_introspection_url,
            "oauth_jwks_url": self.oauth_jwks_url,
            "oauth_allow_dev_tokens": (self.oauth_allow_dev_tokens and self.env == "dev"),
        }

    def k8s_namespace_list(self) -> list[str]:
        return [ns.strip() for ns in self.k8s_namespaces.split(",") if ns.strip()]

    def worker_role_set(self) -> set[str]:
        return {r.strip().lower() for r in self.worker_roles.split(",") if r.strip()} or {"all"}

    def repo_root_paths(self) -> list[str]:
        return [p.strip() for p in self.repo_roots.split(",") if p.strip()]

    def github_repo_list(self) -> list[str]:
        return [r.strip() for r in self.github_repos.split(",") if r.strip()]

    def staging_allowed_host_list(self) -> list[str]:
        return [h.strip() for h in self.staging_allowed_hosts.split(",") if h.strip()]

    def enrichment_provider_names(self) -> list[str]:
        return [name.strip() for name in self.enrichment_providers.split(",") if name.strip()]
