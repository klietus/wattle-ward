"""Execute all reusable wattle-ward-contracts test suites against wattle-ward-local adapters."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from wattle_ward_contracts import (
    AgentTaskQueueContractSuite,
    ArtifactStoreContractSuite,
    BugBountyDigestContractSuite,
    CalibratedDecisionModelContractSuite,
    EdgeEnforcerContractSuite,
    EnrichmentProviderContractSuite,
    EventBusContractSuite,
    FactQueueContractSuite,
    GateStateStoreContractSuite,
    GraphStoreContractSuite,
    KeyVerifierContractSuite,
    LedgerStoreContractSuite,
    MetricsProviderContractSuite,
    RepoInspectorContractSuite,
    RuleSetProviderContractSuite,
    SandboxRunnerContractSuite,
    SchedulerLeaseStoreContractSuite,
    SystemTokenServiceContractSuite,
    TelemetryProviderContractSuite,
    TrafficReplayEngineContractSuite,
)
from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.auth import SystemTokenService
from wattle_ward_core.ports.bug_bounty import BugBountyExtractor, BugBountySafetyClassifier
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.enrichment import EnrichmentProvider, RepoInspector
from wattle_ward_core.ports.execution import SandboxRunner, TrafficReplayEngine
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import CalibratedDecisionModel, GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import SchedulerLeaseStore
from wattle_ward_core.ports.security import AuthorizedKey, EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import MetricsProvider, TelemetryProvider
from wattle_ward_local.bug_bounty_adapters import (
    DeterministicBugBountyClassifier,
    DeterministicBugBountyExtractor,
    LLMBugBountyClassifier,
    LLMBugBountyExtractor,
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
from wattle_ward_local.ed25519_keys import LocalEd25519KeyVerifier, generate_ed25519_keypair
from wattle_ward_local.enrichment_providers import (
    DeterministicCVEResearchProvider,
    GraphContextEnrichmentProvider,
)
from wattle_ward_local.flat_rule_store import FlatFileRuleSetProvider
from wattle_ward_local.github_integration import GitHubIntegrationConfig, GitHubRepoInspector
from wattle_ward_local.llm_agents import (
    LLMAgentConfig,
    LLMCVEResearchProvider,
    OpenAICompatibleLLMClient,
)
from wattle_ward_local.local_cas import LocalCASArtifactStore
from wattle_ward_local.local_jwt import Ed25519SystemTokenService
from wattle_ward_local.memory_bus import InMemoryAsyncEventBus
from wattle_ward_local.memory_enforcer import InMemoryEdgeEnforcer
from wattle_ward_local.mock_agents import LocalTrafficReplayEngine
from wattle_ward_local.osv_enrichment import OSVLiveEnrichmentProvider, OSVProviderConfig
from wattle_ward_local.saas_sandbox import SaaSStagingSandboxConfig, SaaSStagingSandboxRunner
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
    StatsDMetricsProvider,
    StructuredTelemetryProvider,
)
from wattle_ward_local.traffic_replay import (
    HTTPTrafficReplayConfig,
    HTTPTrafficReplayEngine,
    ReplayCorpusRequest,
)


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
        def _handler(request: httpx.Request) -> httpx.Response:
            import json

            body = json.loads(request.content.decode("utf-8"))
            assert body["model"] == "jev-latest"
            assert body["questions"]["gate_action"]["type"] == "choice"
            assert body["questions"]["is_valid_signal"]["type"] == "noul"
            assert body["questions"]["consequence_score"]["type"] == "score"
            return httpx.Response(
                200,
                json={
                    "model": "systemone",
                    "answers": {
                        "gate_action": {
                            "type": "choice",
                            "choice": "escalate",
                            "confidence": 0.96,
                            "probabilities": {
                                "escalate": 0.96,
                                "route": 0.03,
                                "defer": 0.005,
                                "drop_calibrated": 0.005,
                            },
                        },
                        "is_valid_signal": {"type": "noul", "noul": 0.99},
                        "consequence_score": {
                            "type": "score",
                            "score": 1.94,
                            "confidence": 0.95,
                            "probabilities": {"0": 0.01, "1": 0.04, "2": 0.95},
                        },
                    },
                    "usage": {"input_tokens": 118, "output_tokens": 20},
                },
            )

        return JevHTTPDecisionModel(
            JevDecisionModelConfig(
                endpoint_url="https://api.typesafe.ai/v1/systemone",
                model_id="jev-latest",
                model_version="systemone",
            ),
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


class TestOSVLiveEnrichmentContract(EnrichmentProviderContractSuite):
    @pytest.fixture
    def enrichment_provider(self) -> EnrichmentProvider:
        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "id": "OSV-2026-0812",
                    "aliases": ["CVE-2026-0812"],
                    "database_specific": {"cwe_ids": ["CWE-89"], "severity": "HIGH"},
                    "affected": [{"package": {"name": "payments-parser", "ecosystem": "PyPI"}}],
                },
            )

        return OSVLiveEnrichmentProvider(
            OSVProviderConfig(),
            transport=httpx.MockTransport(_handler),
        )


class TestCodeReachabilityEnrichmentContract(EnrichmentProviderContractSuite):
    @pytest.fixture
    def enrichment_provider(self, tmp_path: Path) -> EnrichmentProvider:
        repo = tmp_path / "sample-repo"
        repo.mkdir()
        (repo / "requirements.txt").write_text("payments-parser==1.2.0\n", encoding="utf-8")
        (repo / "app.py").write_text("import payments_parser\n", encoding="utf-8")
        return CodeReachabilityEnrichmentProvider(LocalFilesystemRepoInspector([repo]))


class TestLocalRepoInspectorContract(RepoInspectorContractSuite):
    @pytest.fixture
    def repo_inspector(self, tmp_path: Path) -> RepoInspector:
        repo = tmp_path / "sample-repo"
        repo.mkdir()
        (repo / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")
        (repo / "app.py").write_text("import yaml\nyaml.load('x: 1')\n", encoding="utf-8")
        return LocalFilesystemRepoInspector([repo])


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


class TestSaaSStagingSandboxRunnerContract(SandboxRunnerContractSuite):
    @pytest.fixture
    def sandbox_runner(self, tmp_path: Path) -> SandboxRunner:
        return SaaSStagingSandboxRunner(
            SaaSStagingSandboxConfig(allowed_hosts=("*.staging.example",)),
            base_tmp_dir=tmp_path / "saas-sandboxes",
        )


class TestLLMCVEResearchContract(EnrichmentProviderContractSuite):
    @pytest.fixture
    def enrichment_provider(self) -> EnrichmentProvider:
        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": '{"cwe_id": "CWE-89", "confidence": 0.9, "notes": "ok"}'
                            }
                        }
                    ]
                },
            )

        client = OpenAICompatibleLLMClient(
            LLMAgentConfig(endpoint_url="https://llm.local/v1/chat/completions"),
            transport=httpx.MockTransport(_handler),
        )
        return LLMCVEResearchProvider(client)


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


class TestInMemoryMetricsContract(MetricsProviderContractSuite):
    @pytest.fixture
    def metrics_provider(self) -> MetricsProvider:
        return InMemoryMetricsProvider()


class TestPrometheusMetricsContract(MetricsProviderContractSuite):
    @pytest.fixture
    def metrics_provider(self) -> MetricsProvider:
        return PrometheusMetricsProvider()


class TestOTLPHTTPMetricsContract(MetricsProviderContractSuite):
    @pytest.fixture
    def metrics_provider(self) -> MetricsProvider:
        transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={}))
        return OTLPHTTPMetricsProvider(
            OTLPConfig(endpoint_url="https://otel.local/v1/metrics"),
            transport=transport,
        )


class TestStatsDMetricsContract(MetricsProviderContractSuite):
    @pytest.fixture
    def metrics_provider(self) -> MetricsProvider:
        return StatsDMetricsProvider(sender=lambda _b: None)


class TestStructuredTelemetryContract(TelemetryProviderContractSuite):
    @pytest.fixture
    def telemetry_provider(self) -> TelemetryProvider:
        return StructuredTelemetryProvider(metrics=InMemoryMetricsProvider())


class TestLocalTrafficReplayContract(TrafficReplayEngineContractSuite):
    @pytest.fixture
    def replay_engine(self) -> TrafficReplayEngine:
        return LocalTrafficReplayEngine()


class TestHTTPTrafficReplayContract(TrafficReplayEngineContractSuite):
    @pytest.fixture
    def replay_engine(self) -> TrafficReplayEngine:
        return HTTPTrafficReplayEngine(
            HTTPTrafficReplayConfig(target_base_url="http://replay.local"),
            inline_corpus=[ReplayCorpusRequest(method="GET", path="/healthz", expected_status=200)],
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="ok")),
        )


class TestGitHubRepoInspectorContract(RepoInspectorContractSuite):
    @pytest.fixture
    def repo_inspector(self) -> RepoInspector:
        import base64

        pyproject_b64 = base64.b64encode(
            b'[project]\nname = "svc"\ndependencies = ["PyYAML>=6.0"]\n'
        ).decode("ascii")

        def _handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/repos/acme/svc/contents/pyproject.toml":
                return httpx.Response(200, json={"content": pyproject_b64})
            if req.url.path == "/search/code":
                return httpx.Response(200, json={"items": [{"path": "src/app.py"}]})
            return httpx.Response(404)

        return GitHubRepoInspector(
            GitHubIntegrationConfig(api_url="https://api.github.local", repos=("acme/svc",)),
            transport=httpx.MockTransport(_handler),
        )


class TestLocalFactQueueContract(FactQueueContractSuite):
    @pytest.fixture
    async def fact_queue(self, tmp_path: Path) -> AsyncIterator[FactQueue]:
        queue = SQLiteFIFOFactQueue(SharedSQLiteDatabase(tmp_path / "facts.db"))
        await queue.initialize()
        yield queue
        await queue.close()


class TestLocalFlatRuleSetProviderContract(RuleSetProviderContractSuite):
    @pytest.fixture
    def rule_set_provider(self, tmp_path: Path) -> RuleSetProvider:
        return FlatFileRuleSetProvider(tmp_path / "rules")


class TestLocalSchedulerLeaseStoreContract(SchedulerLeaseStoreContractSuite):
    @pytest.fixture
    async def lease_store(self, tmp_path: Path) -> AsyncIterator[SchedulerLeaseStore]:
        store = SQLiteSchedulerLeaseStore(SharedSQLiteDatabase(tmp_path / "leases.db"))
        await store.initialize()
        yield store
        await store.close()


class TestLocalAgentTaskQueueContract(AgentTaskQueueContractSuite):
    @pytest.fixture
    async def task_queue(self, tmp_path: Path) -> AsyncIterator[AgentTaskQueue]:
        queue = SQLiteAgentTaskQueue(SharedSQLiteDatabase(tmp_path / "agent_tasks.db"))
        await queue.initialize()
        yield queue
        await queue.close()


class TestLocalEd25519SystemTokenServiceContract(SystemTokenServiceContractSuite):
    @pytest.fixture
    async def token_service(self, tmp_path: Path) -> AsyncIterator[SystemTokenService]:
        svc = Ed25519SystemTokenService(
            SharedSQLiteDatabase(tmp_path / "auth.db"),
            key_path=tmp_path / "jwt_ed25519.pem",
        )
        await svc.initialize()
        yield svc
        await svc.close()


class TestLocalDeterministicBugBountyContract(BugBountyDigestContractSuite):
    @pytest.fixture
    def bounty_classifier(self) -> BugBountySafetyClassifier:
        return DeterministicBugBountyClassifier()

    @pytest.fixture
    def bounty_extractor(self) -> BugBountyExtractor:
        return DeterministicBugBountyExtractor()


class TestLocalLLMBugBountyContract(BugBountyDigestContractSuite):
    @pytest.fixture
    def bounty_classifier(self) -> BugBountySafetyClassifier:
        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    '{"is_safe_for_ingestion": true, '
                                    '"prompt_injection_detected": false, '
                                    '"llm_safety_flags": [], '
                                    '"report_category": "valid_vulnerability", '
                                    '"confidence": 0.96, '
                                    '"rationale": "Clean technical report"}'
                                )
                            }
                        }
                    ]
                },
            )

        client = OpenAICompatibleLLMClient(
            LLMAgentConfig(endpoint_url="https://llm.local/v1/chat/completions"),
            transport=httpx.MockTransport(_handler),
        )
        return LLMBugBountyClassifier(client)

    @pytest.fixture
    def bounty_extractor(self) -> BugBountyExtractor:
        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    '{"affected_service": "svc-webhook-gateway", '
                                    '"endpoint_path": "/api/v1/webhooks/preview", '
                                    '"http_method": "POST", '
                                    '"cwe_id": "CWE-918", '
                                    '"cwe_severity": 8.5, '
                                    '"trust_ring": "ring_1", '
                                    '"exposure_tier": "internet_facing", '
                                    '"data_sensitivity": [], '
                                    '"repro_summary": "SSRF via preview URL", '
                                    '"confidence": 0.91}'
                                )
                            }
                        }
                    ]
                },
            )

        client = OpenAICompatibleLLMClient(
            LLMAgentConfig(endpoint_url="https://llm.local/v1/chat/completions"),
            transport=httpx.MockTransport(_handler),
        )
        return LLMBugBountyExtractor(client)
