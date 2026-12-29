"""LocalAdapterProvider — entry-point factory wiring all local/Docker adapters & Jev model."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.auth import OAuthTokenVerifier, SystemTokenService
from wattle_ward_core.ports.bug_bounty import BugBountyExtractor, BugBountySafetyClassifier
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import EnrichmentProvider, RepoInspector
from wattle_ward_core.ports.execution import (
    DefenseAgent,
    RemediationAgent,
    SandboxRunner,
    SynthesisAgent,
    TrafficReplayEngine,
)
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import PollingWatcher, SchedulerLeaseStore
from wattle_ward_core.ports.security import EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import MetricsProvider, TelemetryProvider
from wattle_ward_core.watchers.repo_poller import OutOfBandRepoWatcher

from wattle_ward_local.bug_bounty_adapters import (
    DeterministicBugBountyClassifier,
    DeterministicBugBountyExtractor,
    LLMBugBountyClassifier,
    LLMBugBountyExtractor,
)
from wattle_ward_local.cartography_adapter import (
    CartographyConfig,
    CartographyEnrichmentProvider,
    CartographyPollingWatcher,
)
from wattle_ward_local.code_reachability import (
    CodeReachabilityEnrichmentProvider,
    LocalFilesystemRepoInspector,
)
from wattle_ward_local.decision_models import (
    DeterministicRuleDecisionModel,
    JevDecisionModelConfig,
    JevHTTPDecisionModel,
)
from wattle_ward_local.ed25519_keys import (
    LocalEd25519KeyVerifier,
    load_authorized_keys_from_file,
)
from wattle_ward_local.enrichment_providers import (
    DeterministicCVEResearchProvider,
    GraphContextEnrichmentProvider,
)
from wattle_ward_local.flat_rule_store import FlatFileRuleSetProvider
from wattle_ward_local.github_integration import GitHubIntegrationConfig, GitHubRepoInspector
from wattle_ward_local.k8s_watcher import KubernetesHTTPPollingWatcher, KubernetesWatcherConfig
from wattle_ward_local.llm_agents import (
    LLMAgentConfig,
    LLMCVEResearchProvider,
    LLMDefenseAgent,
    LLMRemediationAgent,
    LLMSynthesisAgent,
    OpenAICompatibleLLMClient,
)
from wattle_ward_local.local_cas import LocalCASArtifactStore
from wattle_ward_local.local_jwt import Ed25519SystemTokenService
from wattle_ward_local.memory_bus import InMemoryAsyncEventBus
from wattle_ward_local.memory_enforcer import InMemoryEdgeEnforcer
from wattle_ward_local.mock_agents import (
    DeterministicDefenseAgent,
    DeterministicRemediationAgent,
    DeterministicSynthesisAgent,
    LocalTrafficReplayEngine,
)
from wattle_ward_local.oauth_provider import HTTPOAuthTokenVerifier, OAuthVerifierConfig
from wattle_ward_local.osv_enrichment import OSVLiveEnrichmentProvider, OSVProviderConfig
from wattle_ward_local.saas_sandbox import SaaSStagingSandboxConfig, SaaSStagingSandboxRunner
from wattle_ward_local.sidecar_agents import (
    AutoBotDefenseAgent,
    AutoBotRemediationAgent,
    DecepticonSynthesisAgent,
    SidecarAgentConfig,
)
from wattle_ward_local.sqlite_agent_tasks import SQLiteAgentTaskQueue
from wattle_ward_local.sqlite_fact_queue import SQLiteFIFOFactQueue
from wattle_ward_local.sqlite_gate_state import SQLiteGateStateStore
from wattle_ward_local.sqlite_graph import SQLiteGraphStore
from wattle_ward_local.sqlite_ledger import SQLiteLedgerStore
from wattle_ward_local.sqlite_scheduler_lease import SQLiteSchedulerLeaseStore
from wattle_ward_local.sqlite_store import SharedSQLiteDatabase
from wattle_ward_local.subprocess_sandbox import SubprocessSandboxRunner
from wattle_ward_local.telemetry import (
    InMemoryMetricsProvider,
    OTLPConfig,
    OTLPHTTPMetricsProvider,
    PrometheusMetricsProvider,
    StatsDConfig,
    StatsDMetricsProvider,
    StructuredTelemetryProvider,
)
from wattle_ward_local.traffic_replay import HTTPTrafficReplayConfig, HTTPTrafficReplayEngine


class LocalAdapterProvider:
    """Adapter factory discovered via `[project.entry-points."wattle_ward.adapters"]`."""

    provider_name: str = "local"

    def __init__(self) -> None:
        self._shared_dbs: dict[str, SharedSQLiteDatabase] = {}

    def _default_data_dir(self) -> str:
        return str(Path(tempfile.gettempdir()) / "wattle-ward")

    def _get_shared_db(self, config: dict[str, Any]) -> SharedSQLiteDatabase:
        data_dir = str(config.get("data_dir") or self._default_data_dir())
        db_path = ":memory:" if data_dir == ":memory:" else str(Path(data_dir) / "wattle_ward.db")
        existing = self._shared_dbs.get(db_path)
        if existing is None or existing.is_closed:
            db = SharedSQLiteDatabase(db_path)
            self._shared_dbs[db_path] = db
            return db
        return existing

    def build_graph_store(self, config: dict[str, Any]) -> GraphStore:
        return SQLiteGraphStore(self._get_shared_db(config))

    def build_ledger_store(self, config: dict[str, Any]) -> LedgerStore:
        return SQLiteLedgerStore(self._get_shared_db(config))

    def build_gate_state_store(self, config: dict[str, Any]) -> GateStateStore:
        return SQLiteGateStateStore(self._get_shared_db(config))

    def build_fact_queue(self, config: dict[str, Any]) -> FactQueue:
        return SQLiteFIFOFactQueue(self._get_shared_db(config))

    def build_rule_set_provider(self, config: dict[str, Any]) -> RuleSetProvider:
        rules_dir = config.get("rules_dir")
        if rules_dir:
            return FlatFileRuleSetProvider(Path(str(rules_dir)))
        data_dir = str(config.get("data_dir") or self._default_data_dir())
        target_dir = (
            Path(tempfile.mkdtemp(prefix="wattle-ward-rules-"))
            if data_dir == ":memory:"
            else Path(data_dir) / "rules"
        )
        return FlatFileRuleSetProvider(target_dir)

    def build_scheduler_lease_store(self, config: dict[str, Any]) -> SchedulerLeaseStore:
        return SQLiteSchedulerLeaseStore(self._get_shared_db(config))

    def build_agent_task_queue(self, config: dict[str, Any]) -> AgentTaskQueue:
        return SQLiteAgentTaskQueue(self._get_shared_db(config))

    def build_system_token_service(self, config: dict[str, Any]) -> SystemTokenService:
        raw_key_path = config.get("jwt_key_path")
        key_path = Path(str(raw_key_path)) if raw_key_path else None
        return Ed25519SystemTokenService(
            self._get_shared_db(config),
            issuer=str(config.get("jwt_issuer", "wattle-ward")),
            audience=str(config.get("jwt_audience", "wattle-ward-api")),
            access_ttl_seconds=int(config.get("jwt_access_ttl_seconds", 900)),
            refresh_ttl_seconds=int(config.get("jwt_refresh_ttl_seconds", 604_800)),
            key_path=key_path,
        )

    def build_oauth_token_verifier(self, config: dict[str, Any]) -> OAuthTokenVerifier:
        static_jwks = config.get("oauth_static_jwks") or []
        return HTTPOAuthTokenVerifier(
            OAuthVerifierConfig(
                provider_name=str(config.get("oauth_provider", "oidc")),
                issuer=config.get("oauth_issuer"),
                audience=config.get("oauth_audience"),
                client_id=config.get("oauth_client_id"),
                client_secret=config.get("oauth_client_secret"),
                authorize_url=config.get("oauth_authorize_url"),
                token_url=config.get("oauth_token_url"),
                userinfo_url=config.get("oauth_userinfo_url"),
                introspection_url=config.get("oauth_introspection_url"),
                jwks_url=config.get("oauth_jwks_url"),
                static_jwks=list(static_jwks) if isinstance(static_jwks, list) else [],
                allow_dev_tokens=bool(config.get("oauth_allow_dev_tokens", False)),
            )
        )

    def _build_cartography_config(self, config: dict[str, Any]) -> CartographyConfig:
        return CartographyConfig(
            neo4j_url=str(config.get("cartography_neo4j_url") or ""),
            database=str(config.get("cartography_neo4j_database") or "neo4j"),
            username=config.get("cartography_neo4j_user"),
            password=config.get("cartography_neo4j_password"),
            bearer_token=config.get("cartography_neo4j_token"),
            timeout_s=float(config.get("cartography_timeout_s", 10.0)),
            poll_interval_seconds=float(config.get("cartography_poll_interval_s", 120.0)),
        )

    def build_polling_watchers(
        self,
        config: dict[str, Any],
        *,
        repo_inspector: RepoInspector | None = None,
    ) -> list[PollingWatcher]:
        watchers: list[PollingWatcher] = []
        k8s_api = config.get("k8s_api_server")
        if k8s_api:
            raw_ns = config.get("k8s_namespaces") or ()
            namespaces = (
                tuple(n.strip() for n in raw_ns.split(",") if n.strip())
                if isinstance(raw_ns, str)
                else tuple(str(n).strip() for n in raw_ns if str(n).strip())
            )
            watchers.append(
                KubernetesHTTPPollingWatcher(
                    KubernetesWatcherConfig(
                        api_server_url=str(k8s_api),
                        cluster_name=str(config.get("k8s_cluster_name", "default")),
                        bearer_token=config.get("k8s_bearer_token"),
                        namespaces=namespaces,
                        poll_interval_seconds=float(config.get("k8s_poll_interval_s", 60.0)),
                    )
                )
            )

        if config.get("cartography_neo4j_url"):
            watchers.append(CartographyPollingWatcher(self._build_cartography_config(config)))

        inspector = repo_inspector or self.build_repo_inspector(config)
        raw_roots = config.get("repo_roots") or []
        if raw_roots or config.get("github_repos") or config.get("github_org"):
            root_map = {Path(str(p)).name: Path(str(p)) for p in raw_roots if str(p).strip()}

            async def _read_local_file(repo_id: str, rel_path: str) -> str | None:
                base = root_map.get(repo_id) or root_map.get(repo_id.split("/")[-1])
                if base is None:
                    return None
                target = base / rel_path
                if target.is_file():
                    return target.read_text(encoding="utf-8", errors="ignore")
                return None

            watchers.append(
                OutOfBandRepoWatcher(
                    repo_inspector=inspector,
                    file_reader=_read_local_file if root_map else None,
                    poll_interval_seconds=float(config.get("repo_poll_interval_s", 300.0)),
                )
            )
        return watchers

    def build_artifact_store(self, config: dict[str, Any]) -> ArtifactStore:
        data_dir = str(config.get("data_dir") or self._default_data_dir())
        cas_dir = (
            Path(tempfile.mkdtemp(prefix="wattle-ward-cas-"))
            if data_dir == ":memory:"
            else Path(data_dir) / "cas"
        )
        return LocalCASArtifactStore(cas_dir)

    def build_event_bus(self, config: dict[str, Any], ledger: LedgerStore) -> EventBus:
        max_hops = int(config.get("max_hops", 8))
        return InMemoryAsyncEventBus(ledger, max_hops=max_hops)

    def _build_llm_client(self, config: dict[str, Any]) -> OpenAICompatibleLLMClient:
        llm_cfg = LLMAgentConfig(
            endpoint_url=str(
                config.get("llm_endpoint", "https://api.openai.com/v1/chat/completions")
            ),
            model=str(config.get("llm_model", "gpt-4.1-mini")),
            api_key=config.get("llm_api_key"),
            timeout_s=float(config.get("llm_timeout_s", 30.0)),
            temperature=float(config.get("llm_temperature", 0.0)),
        )
        return OpenAICompatibleLLMClient(llm_cfg)

    def build_sandbox_runner(self, config: dict[str, Any]) -> SandboxRunner:
        tmp_dir = config.get("sandbox_tmp_dir")
        mode = str(config.get("sandbox_mode", "subprocess")).lower()
        if mode in {"saas_staging", "saas_docker"}:
            raw_hosts = config.get("staging_allowed_hosts") or ()
            if isinstance(raw_hosts, str):
                allowed_hosts = tuple(h.strip() for h in raw_hosts.split(",") if h.strip())
            else:
                allowed_hosts = tuple(str(h).strip() for h in raw_hosts if str(h).strip())
            saas_cfg = SaaSStagingSandboxConfig(
                allowed_hosts=allowed_hosts,
                default_target_url=config.get("staging_default_target_url"),
                allow_private_networks=bool(config.get("staging_allow_private_networks", False)),
                isolation_mode="docker" if mode == "saas_docker" else "subprocess",
                docker_probe_image=str(config.get("staging_docker_probe_image", "alpine:3.21")),
                auth_header_name=config.get("staging_auth_header_name"),
                auth_token=config.get("staging_auth_token"),
                regression_health_path=config.get("staging_regression_health_path"),
            )
            return SaaSStagingSandboxRunner(
                saas_cfg, base_tmp_dir=str(tmp_dir) if tmp_dir else None
            )
        return SubprocessSandboxRunner(base_tmp_dir=str(tmp_dir) if tmp_dir else None)

    def build_key_verifier(self, config: dict[str, Any]) -> KeyVerifier:
        verifier = LocalEd25519KeyVerifier()
        keys_path = config.get("authorized_keys_path")
        if keys_path:
            for key in load_authorized_keys_from_file(str(keys_path)):
                verifier.register_key(key)
        return verifier

    def build_edge_enforcer(self, config: dict[str, Any]) -> EdgeEnforcer:
        return InMemoryEdgeEnforcer()

    def build_decision_model(self, config: dict[str, Any]) -> CalibratedDecisionModel:
        backend = str(config.get("decision_model_backend", "local")).lower()
        if backend == "jev":
            jev_cfg = JevDecisionModelConfig(
                endpoint_url=str(
                    config.get("jev_endpoint", "https://api.typesafe.ai/v1/systemone")
                ),
                model_id=str(config.get("jev_model_id", "jev-latest")),
                model_version=str(config.get("jev_model_version", "systemone")),
                api_key=config.get("jev_api_key"),
                timeout_ms=int(config.get("jev_timeout_ms", 600)),
            )
            return JevHTTPDecisionModel(jev_cfg)
        return DeterministicRuleDecisionModel()

    def _build_decepticon_config(self, config: dict[str, Any]) -> SidecarAgentConfig:
        raw_hosts = config.get("staging_allowed_hosts") or ()
        allowed_hosts = (
            [h.strip() for h in raw_hosts.split(",") if h.strip()]
            if isinstance(raw_hosts, str)
            else [str(h).strip() for h in raw_hosts if str(h).strip()]
        )
        proto = str(config.get("decepticon_protocol", "http")).lower()
        return SidecarAgentConfig(
            endpoint_url=str(
                config.get("decepticon_endpoint", "http://127.0.0.1:8091/api/v1/repro")
            ),
            protocol="mcp" if proto == "mcp" else "http",
            tool_name="synthesize_repro",
            api_key=config.get("decepticon_api_key"),
            timeout_s=float(config.get("decepticon_timeout_s", 120.0)),
            allowed_hosts=allowed_hosts,
        )

    def _build_autobot_config(
        self, config: dict[str, Any], *, tool_name: str
    ) -> SidecarAgentConfig:
        proto = str(config.get("autobot_protocol", "http")).lower()
        return SidecarAgentConfig(
            endpoint_url=str(config.get("autobot_endpoint", "http://127.0.0.1:8092/api/v1/blue")),
            protocol="mcp" if proto == "mcp" else "http",
            tool_name=tool_name,
            api_key=config.get("autobot_api_key"),
            timeout_s=float(config.get("autobot_timeout_s", 60.0)),
        )

    def build_synthesis_agent(self, config: dict[str, Any]) -> SynthesisAgent:
        backend = str(
            config.get("synthesis_backend") or config.get("agent_backend", "local")
        ).lower()
        if backend == "decepticon":
            return DecepticonSynthesisAgent(self._build_decepticon_config(config))
        if backend == "llm":
            return LLMSynthesisAgent(self._build_llm_client(config))
        return DeterministicSynthesisAgent()

    def build_defense_agent(self, config: dict[str, Any]) -> DefenseAgent:
        backend = str(config.get("defense_backend") or config.get("agent_backend", "local")).lower()
        if backend == "autobot":
            return AutoBotDefenseAgent(
                self._build_autobot_config(config, tool_name="synthesize_mitigation")
            )
        if backend == "llm":
            return LLMDefenseAgent(self._build_llm_client(config))
        return DeterministicDefenseAgent()

    def build_remediation_agent(self, config: dict[str, Any]) -> RemediationAgent:
        backend = str(
            config.get("remediation_backend") or config.get("agent_backend", "local")
        ).lower()
        if backend == "autobot":
            return AutoBotRemediationAgent(
                self._build_autobot_config(config, tool_name="synthesize_patch")
            )
        if backend == "llm":
            return LLMRemediationAgent(self._build_llm_client(config))
        return DeterministicRemediationAgent()

    def build_bug_bounty_pipeline(
        self, config: dict[str, Any]
    ) -> tuple[BugBountySafetyClassifier, BugBountyExtractor, BugBountyExtractor]:
        """Build Step 1 safety classifier + Step 2 dual-pass extractors (local or LLM)."""
        backend = str(config.get("bounty_digest_backend", "local")).lower()
        if backend == "llm":
            client_a = self._build_llm_client(config)
            pass_b_model = config.get("bounty_pass_b_model")
            if pass_b_model:
                cfg_b = dict(config)
                cfg_b["llm_model"] = str(pass_b_model)
                client_b = self._build_llm_client(cfg_b)
            else:
                client_b = client_a
            return (
                LLMBugBountyClassifier(client_a),
                LLMBugBountyExtractor(
                    client_a, extractor_id=f"llm-bounty-pass-a:{client_a.config.model}"
                ),
                LLMBugBountyExtractor(
                    client_b, extractor_id=f"llm-bounty-pass-b:{client_b.config.model}"
                ),
            )
        return (
            DeterministicBugBountyClassifier(),
            DeterministicBugBountyExtractor(extractor_id="local-bounty-extractor-a"),
            DeterministicBugBountyExtractor(extractor_id="local-bounty-extractor-b"),
        )

    def build_replay_engine(self, config: dict[str, Any]) -> TrafficReplayEngine:
        if str(config.get("replay_backend", "local")).lower() == "http":
            replay_cfg = HTTPTrafficReplayConfig(
                target_base_url=str(config.get("replay_target_url", "http://127.0.0.1:8080")),
                corpus_dir=config.get("replay_corpus_dir"),
                timeout_s=float(config.get("replay_timeout_s", 5.0)),
            )
            return HTTPTrafficReplayEngine(replay_cfg)
        return LocalTrafficReplayEngine()

    def build_repo_inspector(self, config: dict[str, Any]) -> RepoInspector:
        if str(config.get("repo_inspector_backend", "local")).lower() == "github":
            raw_repos = config.get("github_repos") or ()
            if isinstance(raw_repos, str):
                repos = tuple(r.strip() for r in raw_repos.split(",") if r.strip())
            else:
                repos = tuple(str(r).strip() for r in raw_repos if str(r).strip())
            gh_cfg = GitHubIntegrationConfig(
                api_url=str(config.get("github_api_url", "https://api.github.com")),
                token=config.get("github_token"),
                org=config.get("github_org"),
                repos=repos,
            )
            return GitHubRepoInspector(gh_cfg)
        raw_roots = config.get("repo_roots") or []
        if isinstance(raw_roots, str):
            paths = [Path(p.strip()) for p in raw_roots.split(",") if p.strip()]
        else:
            paths = [Path(p) for p in raw_roots if str(p).strip()]
        return LocalFilesystemRepoInspector(paths)

    def build_enrichment_provider(
        self,
        name: str,
        config: dict[str, Any],
        repo_inspector: RepoInspector | None = None,
    ) -> EnrichmentProvider | None:
        if name == "osv_live":
            osv_cfg = OSVProviderConfig(
                base_url=str(config.get("osv_endpoint", "https://api.osv.dev")),
                timeout_s=float(config.get("osv_timeout_s", 5.0)),
            )
            return OSVLiveEnrichmentProvider(osv_cfg)
        if name == "code_reachability":
            return CodeReachabilityEnrichmentProvider(
                inspector=repo_inspector or self.build_repo_inspector(config)
            )
        if name == "llm_cve_research":
            return LLMCVEResearchProvider(self._build_llm_client(config))
        if name == "cartography_cloud_context":
            return CartographyEnrichmentProvider(self._build_cartography_config(config))
        return None

    def build_default_enrichment_providers(
        self, config: dict[str, Any]
    ) -> list[EnrichmentProvider]:
        return [
            DeterministicCVEResearchProvider(),
            CodeReachabilityEnrichmentProvider(inspector=self.build_repo_inspector(config)),
            GraphContextEnrichmentProvider(),
        ]

    def build_metrics_provider(
        self, config: dict[str, Any], *, backend: str | None = None
    ) -> MetricsProvider:
        selected = (backend or str(config.get("metrics_backend", "local"))).lower()
        if selected == "prometheus":
            return PrometheusMetricsProvider()
        if selected == "otlp":
            otlp_cfg = OTLPConfig(
                endpoint_url=str(config.get("otlp_endpoint", "http://127.0.0.1:4318/v1/metrics")),
                service_name=str(config.get("telemetry_service_name", "wattle-ward")),
                api_key=config.get("otlp_api_key"),
                timeout_s=float(config.get("otlp_timeout_s", 3.0)),
            )
            return OTLPHTTPMetricsProvider(otlp_cfg)
        if selected == "statsd":
            statsd_cfg = StatsDConfig(
                host=str(config.get("statsd_host", "127.0.0.1")),
                port=int(config.get("statsd_port", 8125)),
                prefix=str(config.get("statsd_prefix", "wattle_ward")),
            )
            return StatsDMetricsProvider(statsd_cfg)
        return InMemoryMetricsProvider(provider_id="local")

    def build_telemetry_provider(
        self,
        config: dict[str, Any],
        *,
        metrics: MetricsProvider | None = None,
    ) -> TelemetryProvider:
        return StructuredTelemetryProvider(
            metrics=metrics or self.build_metrics_provider(config),
            service_name=str(config.get("telemetry_service_name", "wattle-ward")),
            emit_json_logs=bool(config.get("structured_logs", False)),
        )

    def create_demo_signer(self, signer_identity: str) -> Any:
        from wattle_ward_local.ed25519_keys import generate_ed25519_keypair

        return generate_ed25519_keypair(signer_identity)
