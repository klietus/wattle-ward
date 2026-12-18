"""Protocol conformance, config validation, entry-point discovery, and stub coverage for AWS & GCP."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from wattle_ward_aws.config import AWSAdapterConfig
from wattle_ward_aws.provider import AWSAdapterProvider
from wattle_ward_contracts import GraphStoreContractSuite
from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enrichment import EnrichmentRequest
from wattle_ward_core.domain.enums import EdgeType, GateAction, MutatorPrincipal, NodeType
from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import (
    AttestationChallenge,
    AttestationSubject,
    HITLAttestationToken,
    RollbackReceipt,
)
from wattle_ward_core.domain.ingestion import GateDecision
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.traces import ReasoningTrace
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import EventBus, WorkflowSubscription
from wattle_ward_core.ports.enrichment import EnrichmentProvider
from wattle_ward_core.ports.execution import SandboxHandle, SandboxRunner
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import SchedulerLeaseStore
from wattle_ward_core.ports.security import AuthorizedKey, EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import MetricsProvider
from wattle_ward_gcp.config import GCPAdapterConfig
from wattle_ward_gcp.provider import GCPAdapterProvider
from wattle_ward_local.enrichment_providers import AgenticCVEResearchProvider
from wattle_ward_runtime.registry import ProviderRegistry


def test_entry_point_discovery_finds_local_aws_gcp() -> None:
    reg = ProviderRegistry()
    providers = reg.list_adapter_providers()
    assert {"local", "aws", "gcp"}.issubset(set(providers))
    enrichment_names = reg.list_enrichment_providers()
    assert {"cve_research", "graph_context"}.issubset(set(enrichment_names))
    metrics_names = reg.list_metrics_providers()
    assert {"local", "prometheus", "otlp", "statsd", "aws_cloudwatch", "gcp_monitoring"}.issubset(
        set(metrics_names)
    )


async def _exercise_cloud_provider_stubs(provider: AWSAdapterProvider | GCPAdapterProvider) -> None:
    cfg: dict[str, object] = {}
    graph = provider.build_graph_store(cfg)
    ledger = provider.build_ledger_store(cfg)
    gate_state = provider.build_gate_state_store(cfg)
    artifacts = provider.build_artifact_store(cfg)
    bus = provider.build_event_bus(cfg, ledger)
    sandbox = provider.build_sandbox_runner(cfg)
    keys = provider.build_key_verifier(cfg)
    enforcer = provider.build_edge_enforcer(cfg)
    metrics = provider.build_metrics_provider(cfg)
    fact_queue = provider.build_fact_queue(cfg)
    rule_store = provider.build_rule_set_provider(cfg)
    lease_store = provider.build_scheduler_lease_store(cfg)

    assert isinstance(graph, GraphStore)
    assert isinstance(ledger, LedgerStore)
    assert isinstance(gate_state, GateStateStore)
    assert isinstance(artifacts, ArtifactStore)
    assert isinstance(bus, EventBus)
    assert isinstance(sandbox, SandboxRunner)
    assert isinstance(keys, KeyVerifier)
    assert isinstance(enforcer, EdgeEnforcer)
    assert isinstance(metrics, MetricsProvider)
    assert isinstance(fact_queue, FactQueue)
    assert isinstance(rule_store, RuleSetProvider)
    assert isinstance(lease_store, SchedulerLeaseStore)

    env_node = EnvironmentNode(node_id="env:1", name="prod")
    edge = GraphEdge(edge_id="e1", edge_type=EdgeType.HOSTS, source_id="env:1", target_id="svc:1")
    now = datetime.now(UTC)
    evt = StateChangeEvent(
        node_id="env:1",
        node_type=NodeType.ENVIRONMENT,
        mutator=MutatorPrincipal.INFRA_WATCHER,
        operation="create",
        state_version_hash="sha256:1",
    )
    subj = AttestationSubject(
        vuln_id="v1",
        control_id="c1",
        bundle_hash="sha256:b",
        mitigation_artifact_hash="sha256:m",
        rollback_spec_hash="sha256:r",
        control_state_version_hash="sha256:s",
        challenge_nonce="n1",
    )
    challenge = AttestationChallenge(
        challenge_nonce="n1", subject=subj, issued_at=1, expires_at=2, signing_payload_b64="a"
    )
    token = HITLAttestationToken(
        issued_at=1, expires_at=2, subject=subj, signer_identity="sec@x", signature="aa"
    )
    receipt = RollbackReceipt(
        control_id="c1",
        rollback_spec_hash="sha256:r",
        reason="r",
        trigger_source="manual",
        duration_ms=1.0,
        within_slo=True,
    )
    gate_dec = GateDecision(
        feed_id="f",
        external_delivery_id="d",
        entity_key="k",
        action=GateAction.ROUTE,
        calibration_version="v1",
    )
    handle = SandboxHandle(sandbox_id="s1", snapshot_id="snap:1")
    auth_key = AuthorizedKey(signer_identity="sec@x", key_id="k1", public_key_bytes=b"0" * 32)

    valid_ref = "sha256:" + "0" * 64
    trace = ReasoningTrace(verdict="ok", subject_node_id="env:1").with_computed_proof()
    async_calls = [
        graph.initialize(),
        graph.upsert_node(env_node),
        graph.get_node("env:1"),
        graph.list_nodes(),
        graph.upsert_edge(edge),
        graph.get_edges(),
        graph.traverse_bfs("env:1"),
        ledger.initialize(),
        ledger.append_event(evt),
        ledger.mark_event_published("e1"),
        ledger.list_unpublished_events(),
        ledger.list_events(),
        ledger.append_trace(trace),
        ledger.get_trace("d1"),
        ledger.list_traces(),
        ledger.record_webhook_delivery("s", "d"),
        ledger.record_workflow_dispatch("n", "h", "sub"),
        ledger.store_challenge(challenge),
        ledger.consume_challenge("n1"),
        ledger.append_rollback_audit(receipt),
        ledger.list_rollback_audits(),
        ledger.append_gate_decision(gate_dec),
        ledger.list_gate_decisions(),
        gate_state.initialize(),
        gate_state.check_and_record_semantic_dedup(
            feed_id="f", entity_key="k", payload_hash="h", now=now, ttl_seconds=10
        ),
        gate_state.upsert_debounce_bucket(
            feed_id="f",
            entity_key="k",
            delivery_id="d",
            payload={},
            now=now,
            window_ms=100,
            max_wait_ms=200,
        ),
        gate_state.pop_due_debounce_buckets(now=now),
        gate_state.increment_metric("f", "total"),
        gate_state.get_metrics("f"),
        gate_state.list_all_metrics(),
        artifacts.put_bytes(b"abc"),
        artifacts.put_json({"a": 1}),
        artifacts.get_bytes(valid_ref),
        artifacts.get_json(valid_ref),
        artifacts.exists(valid_ref),
        artifacts.verify(valid_ref),
        bus.publish(evt),
        sandbox.provision("snap:1"),
        sandbox.destroy(handle),
        enforcer.deploy_shadow("c1", "rule"),
        enforcer.enforce("c1", "rule", token),
        enforcer.rollback("c1", "undo"),
        enforcer.get_active_mode("c1"),
        fact_queue.initialize(),
        rule_store.list_packs(),
        lease_store.initialize(),
    ]
    for coro in async_calls:
        with pytest.raises(AdapterNotConfiguredError):
            await coro

    await graph.close()
    await ledger.close()
    await gate_state.close()

    async def _noop(_e: StateChangeEvent) -> None:
        return None

    bus.subscribe(WorkflowSubscription("s1", NodeType.ENVIRONMENT, _noop))
    assert bus.dead_letters() == []

    with pytest.raises(AdapterNotConfiguredError):
        keys.register_key(auth_key)
    with pytest.raises(AdapterNotConfiguredError):
        keys.revoke_key("sec@x", "k1")
    with pytest.raises(AdapterNotConfiguredError):
        keys.verify_signature(
            signer_identity="sec@x", key_id="k1", message=b"m", signature_hex="aa"
        )

    metrics.increment("m.count", 1.0)
    metrics.gauge("m.gauge", 1.0)
    metrics.observe_histogram("m.hist", 1.0)
    assert metrics.snapshot().provider_id in {"aws_cloudwatch", "gcp_monitoring"}
    assert "m_count" in metrics.render_prometheus()
    with pytest.raises(AdapterNotConfiguredError):
        metrics.flush()
    metrics.close()


async def test_aws_option_a_stubs_and_config() -> None:
    cfg = AWSAdapterConfig(region="us-east-1", s3_worm_bucket="sec-worm")
    assert cfg.region == "us-east-1"
    provider = AWSAdapterProvider()
    assert provider.build_graph_store({"aws": {"region": "us-east-1"}}).config.region == "us-east-1"  # type: ignore[attr-defined]
    await _exercise_cloud_provider_stubs(provider)


async def test_gcp_option_b_stubs_and_config() -> None:
    cfg = GCPAdapterConfig(project_id="my-gcp-proj", gcs_worm_bucket="gcp-worm")
    assert cfg.project_id == "my-gcp-proj"
    provider = GCPAdapterProvider()
    assert provider.build_graph_store({"gcp": {"project_id": "p1"}}).config.project_id == "p1"  # type: ignore[attr-defined]
    await _exercise_cloud_provider_stubs(provider)


async def test_agentic_cve_research_provider_stub() -> None:
    provider = AgenticCVEResearchProvider(model_name="gemini-pro")
    assert isinstance(provider, EnrichmentProvider)
    assert provider.provider_id == "agentic_cve_research"
    assert len(provider.supported_sources) == 3
    with pytest.raises(AdapterNotConfiguredError):
        await provider.enrich(EnrichmentRequest(vulnerability={"node_id": "v1"}))


@pytest.mark.aws_integration
@pytest.mark.skip(reason="Enable when AWS Neptune SDK & credentials are configured")
class TestAWSNeptuneIntegration(GraphStoreContractSuite):
    @pytest.fixture
    def graph_store(self) -> GraphStore:
        return AWSAdapterProvider().build_graph_store({})


@pytest.mark.gcp_integration
@pytest.mark.skip(reason="Enable when GCP Spanner SDK & credentials are configured")
class TestGCPSpannerIntegration(GraphStoreContractSuite):
    @pytest.fixture
    def graph_store(self) -> GraphStore:
        return GCPAdapterProvider().build_graph_store({})
