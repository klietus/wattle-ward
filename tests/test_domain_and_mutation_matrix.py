"""Domain models, 12 node schemas, schema_version upcasters, canonical hashing & mutation matrix."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_canonical
from wattle_ward_core.domain.edges import validate_edge_topology
from wattle_ward_core.domain.enums import (
    EdgeType,
    EnforcementState,
    EnrichmentStatus,
    ExposureTier,
    MutatorPrincipal,
    NodeType,
    ProjectState,
    PRStatus,
    ReproStatus,
    RolloutState,
    TicketState,
    TrustRing,
)
from wattle_ward_core.domain.errors import (
    ConcurrencyConflictError,
    IllegalStateTransitionError,
    InvalidEdgeTopologyError,
    UnauthorizedMutationError,
)
from wattle_ward_core.domain.nodes import (
    ADRNode,
    ApplicationNode,
    ControlNode,
    DeploymentNode,
    EndpointNode,
    EnvironmentNode,
    OracleNode,
    PRNode,
    ProjectNode,
    ServiceNode,
    ThreatModelNode,
    TicketNode,
    VulnerabilityNode,
    clear_upcasters,
    compute_state_version_hash,
    parse_node,
    register_upcaster,
)
from wattle_ward_core.services.graph_service import SymbolicGraphService
from wattle_ward_local.memory_bus import InMemoryAsyncEventBus
from wattle_ward_local.sqlite_graph import SQLiteGraphStore
from wattle_ward_local.sqlite_ledger import SQLiteLedgerStore
from wattle_ward_local.sqlite_store import SharedSQLiteDatabase


def test_all_13_node_types_roundtrip_and_canonical_hash() -> None:
    nodes = [
        EnvironmentNode(node_id="env:1", name="prod", tier=TrustRing.RING_0),
        ProjectNode(node_id="proj:1", name="checkout", owner_team="core"),
        ApplicationNode(node_id="app:1", name="checkout-app", project_id="proj:1"),
        ServiceNode(node_id="svc:1", name="payments"),
        EndpointNode(node_id="ep:1", service_id="svc:1", method="POST", path="/pay"),
        PRNode(node_id="pr:1", repo="org/pay", pr_number=1, title="fix"),
        DeploymentNode(node_id="dep:1", service_id="svc:1", environment_id="env:1"),
        VulnerabilityNode(node_id="vuln:1", affected_service="svc:1"),
        OracleNode(
            node_id="oracle:1",
            vulnerability_id="vuln:1",
            expected_value="0",
            repro_script_ref="sha256:a",
            oracle_spec_hash="sha256:b",
        ),
        ControlNode(node_id="ctrl:1"),
        ThreatModelNode(node_id="tm:1", name="payments-tm"),
        ADRNode(node_id="adr:1", adr_id="ADR-001", title="Use Ed25519"),
        TicketNode(node_id="ticket:1", external_key="SEC-1"),
    ]
    assert len(nodes) == 13
    for node in nodes:
        h1 = compute_state_version_hash(node)
        # Volatile fields (version, updated_at) must not alter semantic state_version_hash
        mutated_volatile = node.model_copy(
            update={"version": 99, "updated_at": datetime(2030, 1, 1, tzinfo=UTC)}
        )
        assert compute_state_version_hash(mutated_volatile) == h1
        reparsed = parse_node(node.model_dump(mode="json"))
        assert reparsed.node_type == node.node_type
        assert reparsed.node_id == node.node_id


def test_canonical_json_key_and_timezone_determinism() -> None:
    d1 = {"b": 1, "a": datetime(2026, 1, 1, 12, 0, tzinfo=UTC)}
    d2 = {"a": datetime(2026, 1, 1, 12, 0, tzinfo=UTC), "b": 1}
    assert canonical_json_bytes(d1) == canonical_json_bytes(d2)
    assert sha256_canonical(d1) == sha256_canonical(d2)


def test_schema_version_upcaster_migrates_old_payloads() -> None:
    clear_upcasters()
    try:

        def _upcast_v1_to_v2(raw: dict[str, object]) -> dict[str, object]:
            migrated = dict(raw)
            if "legacy_owner" in migrated:
                migrated["owner_team"] = migrated.pop("legacy_owner")
            migrated["schema_version"] = 2
            return migrated

        register_upcaster(NodeType.PROJECT, from_version=1, upcaster=_upcast_v1_to_v2)
        parsed = parse_node(
            {
                "node_id": "proj:legacy",
                "node_type": "project",
                "schema_version": 1,
                "name": "legacy-proj",
                "legacy_owner": "team-payments",
            }
        )
        assert isinstance(parsed, ProjectNode)
        assert parsed.owner_team == "team-payments"
        assert parsed.schema_version == 2
    finally:
        clear_upcasters()


def test_invalid_edge_topology_rejected() -> None:
    validate_edge_topology(EdgeType.AFFECTS, NodeType.VULNERABILITY, NodeType.ENDPOINT)
    with pytest.raises(InvalidEdgeTopologyError):
        validate_edge_topology(EdgeType.MITIGATES, NodeType.TICKET, NodeType.ENVIRONMENT)


async def test_mutation_matrix_and_fsm_enforcement(tmp_path: Path) -> None:
    db = SharedSQLiteDatabase(tmp_path / "matrix.db")
    graph = SQLiteGraphStore(db)
    ledger = SQLiteLedgerStore(db)
    await graph.initialize()
    await ledger.initialize()
    bus = InMemoryAsyncEventBus(ledger)
    svc = SymbolicGraphService(graph=graph, ledger=ledger, bus=bus)

    try:
        # Intake Agent CANNOT create a pre-confirmed vulnerability
        with pytest.raises(UnauthorizedMutationError):
            await svc.commit_node(
                VulnerabilityNode(node_id="v:bad", repro_status=ReproStatus.CONFIRMED),
                mutator=MutatorPrincipal.INTAKE_AGENT,
            )

        v, _ = await svc.commit_node(
            VulnerabilityNode(node_id="v:1", affected_service="svc:pay"),
            mutator=MutatorPrincipal.INTAKE_AGENT,
        )

        # ENRICHMENT_PIPELINE can update enrichment fields, NEVER repro_status!
        v_enriched, _ = await svc.commit_node(
            v.model_copy(update={"enrichment_status": EnrichmentStatus.VALIDATED}),
            mutator=MutatorPrincipal.ENRICHMENT_PIPELINE,
        )
        with pytest.raises(UnauthorizedMutationError):
            await svc.commit_node(
                v_enriched.model_copy(update={"repro_status": ReproStatus.CONFIRMED}),
                mutator=MutatorPrincipal.ENRICHMENT_PIPELINE,
            )

        # Only ORACLE_RUNNER may confirm reproduction
        v_conf, _ = await svc.commit_node(
            v_enriched.model_copy(update={"repro_status": ReproStatus.CONFIRMED}),
            mutator=MutatorPrincipal.ORACLE_RUNNER,
        )
        assert v_conf.repro_status == ReproStatus.CONFIRMED

        # ControlNode FSM: cannot create directly in enforced, cannot jump rolled_back -> enforced
        with pytest.raises(UnauthorizedMutationError):
            await svc.commit_node(
                ControlNode(node_id="c:bad", enforcement_state=EnforcementState.ENFORCED),
                mutator=MutatorPrincipal.MITIGATION_ENGINE,
            )

        c, _ = await svc.commit_node(
            ControlNode(node_id="c:1"), mutator=MutatorPrincipal.MITIGATION_ENGINE
        )
        c_shadow, _ = await svc.commit_node(
            c.model_copy(update={"enforcement_state": EnforcementState.SHADOW}),
            mutator=MutatorPrincipal.MITIGATION_ENGINE,
        )

        # Policy watcher CANNOT promote shadow -> enforced (must be HITL_ATTESTATION_GATE)
        with pytest.raises(UnauthorizedMutationError):
            await svc.commit_node(
                c_shadow.model_copy(update={"enforcement_state": EnforcementState.ENFORCED}),
                mutator=MutatorPrincipal.POLICY_WATCHER,
            )

        c_enf, _ = await svc.commit_node(
            c_shadow.model_copy(update={"enforcement_state": EnforcementState.ENFORCED}),
            mutator=MutatorPrincipal.HITL_ATTESTATION_GATE,
        )
        c_rb, _ = await svc.commit_node(
            c_enf.model_copy(update={"enforcement_state": EnforcementState.ROLLED_BACK}),
            mutator=MutatorPrincipal.ROLLBACK_CIRCUIT_BREAKER,
        )
        # Rolled-back control CANNOT jump straight back to enforced!
        with pytest.raises(IllegalStateTransitionError):
            await svc.commit_node(
                c_rb.model_copy(update={"enforcement_state": EnforcementState.ENFORCED}),
                mutator=MutatorPrincipal.HITL_ATTESTATION_GATE,
            )

        # Optimistic concurrency conflict raised on stale expected_version
        with pytest.raises(ConcurrencyConflictError):
            await svc.commit_node(
                c_rb.model_copy(update={"enforcement_state": EnforcementState.DRAFT}),
                mutator=MutatorPrincipal.MITIGATION_ENGINE,
                expected_version=1,
            )

        # Verify illegal transitions on Deployment, PR, Project, Ticket
        dep, _ = await svc.commit_node(
            DeploymentNode(
                node_id="d:1",
                service_id="s:1",
                environment_id="e:1",
                rollout_state=RolloutState.PROD_100,
            ),
            mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
        )
        with pytest.raises(IllegalStateTransitionError):
            await svc.commit_node(
                dep.model_copy(update={"rollout_state": RolloutState.CANARY}),
                mutator=MutatorPrincipal.DEPLOYMENT_WATCHER,
            )

        pr, _ = await svc.commit_node(
            PRNode(node_id="pr:1", repo="r", pr_number=1, title="t", status=PRStatus.MERGED),
            mutator=MutatorPrincipal.GITHUB_WATCHER,
        )
        with pytest.raises(IllegalStateTransitionError):
            await svc.commit_node(
                pr.model_copy(update={"status": PRStatus.OPEN}),
                mutator=MutatorPrincipal.GITHUB_WATCHER,
            )

        proj, _ = await svc.commit_node(
            ProjectNode(node_id="p:1", name="p", owner_team="t", state=ProjectState.DEPRECATED),
            mutator=MutatorPrincipal.JIRA_WATCHER,
        )
        with pytest.raises(IllegalStateTransitionError):
            await svc.commit_node(
                proj.model_copy(update={"state": ProjectState.ACTIVE}),
                mutator=MutatorPrincipal.JIRA_WATCHER,
            )

        ticket, _ = await svc.commit_node(
            TicketNode(node_id="t:1", external_key="SEC-9", state=TicketState.DEPRECATED),
            mutator=MutatorPrincipal.JIRA_WATCHER,
        )
        with pytest.raises(IllegalStateTransitionError):
            await svc.commit_node(
                ticket.model_copy(update={"state": TicketState.ACTIVE}),
                mutator=MutatorPrincipal.JIRA_WATCHER,
            )

        # Also check canonical vulnerability projection builds cleanly
        canon = await svc.build_canonical_vulnerability("v:1")
        assert canon.repro_status == ReproStatus.CONFIRMED
        assert canon.exposure_tier == ExposureTier.INTERNAL_VPC
    finally:
        await db.close()
