"""LocalAdapterProvider — entry-point factory wiring all local/Docker adapters & Jev model."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import EnrichmentProvider, RepoInspector
from wattle_ward_core.ports.execution import (
    DefenseAgent,
    RemediationAgent,
    SandboxRunner,
    SynthesisAgent,
    TrafficReplayEngine,
)
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.security import EdgeEnforcer, KeyVerifier

from wattle_ward_local.code_reachability import (
    CodeReachabilityEnrichmentProvider,
    LocalFilesystemRepoInspector,
)
from wattle_ward_local.decision_models import (
    DeterministicRuleDecisionModel,
    JevDecisionModelConfig,
    JevHTTPDecisionModel,
)
from wattle_ward_local.ed25519_keys import LocalEd25519KeyVerifier
from wattle_ward_local.enrichment_providers import (
    DeterministicCVEResearchProvider,
    GraphContextEnrichmentProvider,
)
from wattle_ward_local.local_cas import LocalCASArtifactStore
from wattle_ward_local.memory_bus import InMemoryAsyncEventBus
from wattle_ward_local.memory_enforcer import InMemoryEdgeEnforcer
from wattle_ward_local.mock_agents import (
    DeterministicDefenseAgent,
    DeterministicRemediationAgent,
    DeterministicSynthesisAgent,
    LocalTrafficReplayEngine,
)
from wattle_ward_local.osv_enrichment import OSVLiveEnrichmentProvider, OSVProviderConfig
from wattle_ward_local.sqlite_gate_state import SQLiteGateStateStore
from wattle_ward_local.sqlite_graph import SQLiteGraphStore
from wattle_ward_local.sqlite_ledger import SQLiteLedgerStore
from wattle_ward_local.sqlite_store import SharedSQLiteDatabase
from wattle_ward_local.subprocess_sandbox import SubprocessSandboxRunner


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

    def build_sandbox_runner(self, config: dict[str, Any]) -> SandboxRunner:
        tmp_dir = config.get("sandbox_tmp_dir")
        return SubprocessSandboxRunner(base_tmp_dir=str(tmp_dir) if tmp_dir else None)

    def build_key_verifier(self, config: dict[str, Any]) -> KeyVerifier:
        return LocalEd25519KeyVerifier()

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

    def build_synthesis_agent(self, config: dict[str, Any]) -> SynthesisAgent:
        return DeterministicSynthesisAgent()

    def build_defense_agent(self, config: dict[str, Any]) -> DefenseAgent:
        return DeterministicDefenseAgent()

    def build_remediation_agent(self, config: dict[str, Any]) -> RemediationAgent:
        return DeterministicRemediationAgent()

    def build_replay_engine(self, config: dict[str, Any]) -> TrafficReplayEngine:
        return LocalTrafficReplayEngine()

    def build_repo_inspector(self, config: dict[str, Any]) -> RepoInspector:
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
        return None

    def build_default_enrichment_providers(
        self, config: dict[str, Any]
    ) -> list[EnrichmentProvider]:
        return [
            DeterministicCVEResearchProvider(),
            CodeReachabilityEnrichmentProvider(inspector=self.build_repo_inspector(config)),
            GraphContextEnrichmentProvider(),
        ]

    def create_demo_signer(self, signer_identity: str) -> Any:
        from wattle_ward_local.ed25519_keys import generate_ed25519_keypair

        return generate_ed25519_keypair(signer_identity)
