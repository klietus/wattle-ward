"""Execute all reusable wattle-ward-contracts test suites against wattle-ward-local adapters."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from wattle_ward_contracts import (
    ArtifactStoreContractSuite,
    CalibratedDecisionModelContractSuite,
    EdgeEnforcerContractSuite,
    EnrichmentProviderContractSuite,
    EventBusContractSuite,
    GateStateStoreContractSuite,
    GraphStoreContractSuite,
    KeyVerifierContractSuite,
    LedgerStoreContractSuite,
    SandboxRunnerContractSuite,
)
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import EnrichmentProvider
from wattle_ward_core.ports.execution import SandboxRunner
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.security import AuthorizedKey, EdgeEnforcer, KeyVerifier
from wattle_ward_local.decision_models import (
    DeterministicRuleDecisionModel,
    JevDecisionModelConfig,
    JevHTTPDecisionModel,
)
from wattle_ward_local.ed25519_keys import LocalEd25519KeyVerifier, generate_ed25519_keypair
from wattle_ward_local.enrichment_providers import (
    DeterministicCVEResearchProvider,
    GraphContextEnrichmentProvider,
)
from wattle_ward_local.local_cas import LocalCASArtifactStore
from wattle_ward_local.memory_bus import InMemoryAsyncEventBus
from wattle_ward_local.memory_enforcer import InMemoryEdgeEnforcer
from wattle_ward_local.sqlite_gate_state import SQLiteGateStateStore
from wattle_ward_local.sqlite_graph import SQLiteGraphStore
from wattle_ward_local.sqlite_ledger import SQLiteLedgerStore
from wattle_ward_local.subprocess_sandbox import SubprocessSandboxRunner


class TestLocalGraphStoreContract(GraphStoreContractSuite):
    @pytest.fixture
    async def graph_store(self, tmp_path: Path) -> AsyncIterator[GraphStore]:
        store = SQLiteGraphStore(tmp_path / "graph.db")
        await store.initialize()
        yield store
        await store.close()


class TestLocalLedgerStoreContract(LedgerStoreContractSuite):
    @pytest.fixture
    async def ledger_store(self, tmp_path: Path) -> AsyncIterator[LedgerStore]:
        store = SQLiteLedgerStore(tmp_path / "ledger.db")
        await store.initialize()
        yield store
        await store.close()


class TestLocalArtifactStoreContract(ArtifactStoreContractSuite):
    @pytest.fixture
    def artifact_store(self, tmp_path: Path) -> ArtifactStore:
        return LocalCASArtifactStore(tmp_path / "cas")


class TestLocalGateStateStoreContract(GateStateStoreContractSuite):
    @pytest.fixture
    async def gate_state_store(self, tmp_path: Path) -> AsyncIterator[GateStateStore]:
        store = SQLiteGateStateStore(tmp_path / "gate.db")
        await store.initialize()
        yield store
        await store.close()


class TestLocalRuleDecisionModelContract(CalibratedDecisionModelContractSuite):
    @pytest.fixture
    def decision_model(self) -> CalibratedDecisionModel:
        return DeterministicRuleDecisionModel()


class TestJevHTTPDecisionModelContract(CalibratedDecisionModelContractSuite):
    @pytest.fixture
    def decision_model(self) -> CalibratedDecisionModel:
        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "action": "escalate",
                    "route_targets": ["workflow:enrichment"],
                    "confidence": 0.96,
                    "calibrated_probabilities": {
                        "escalate": 0.96,
                        "route": 0.03,
                        "drop_calibrated": 0.01,
                    },
                    "model_id": "jev-calibrated-v1",
                    "model_version": "1.0",
                    "latency_ms": 1.4,
                    "rationale": "jev_high_severity",
                },
            )

        return JevHTTPDecisionModel(
            JevDecisionModelConfig(endpoint_url="http://jev.internal/v1/decide"),
            transport=httpx.MockTransport(_handler),
        )


class TestCVEResearchEnrichmentContract(EnrichmentProviderContractSuite):
    @pytest.fixture
    def enrichment_provider(self) -> EnrichmentProvider:
        return DeterministicCVEResearchProvider()


class TestGraphContextEnrichmentContract(EnrichmentProviderContractSuite):
    @pytest.fixture
    def enrichment_provider(self) -> EnrichmentProvider:
        return GraphContextEnrichmentProvider()


class TestLocalEventBusContract(EventBusContractSuite):
    @pytest.fixture
    async def event_bus(self, tmp_path: Path) -> AsyncIterator[EventBus]:
        ledger = SQLiteLedgerStore(tmp_path / "bus_ledger.db")
        await ledger.initialize()
        yield InMemoryAsyncEventBus(ledger)
        await ledger.close()


class TestLocalSandboxRunnerContract(SandboxRunnerContractSuite):
    @pytest.fixture
    def sandbox_runner(self, tmp_path: Path) -> SandboxRunner:
        return SubprocessSandboxRunner(base_tmp_dir=tmp_path / "sandboxes")


class TestLocalKeyVerifierContract(KeyVerifierContractSuite):
    @pytest.fixture
    def key_verifier(self) -> KeyVerifier:
        return LocalEd25519KeyVerifier()

    @pytest.fixture
    def ed25519_signer(self) -> tuple[AuthorizedKey, object]:
        kp = generate_ed25519_keypair("sec-eng@infra.internal")
        return kp.authorized_key, kp.sign_bytes


class TestLocalEdgeEnforcerContract(EdgeEnforcerContractSuite):
    @pytest.fixture
    def edge_enforcer(self) -> EdgeEnforcer:
        return InMemoryEdgeEnforcer()
