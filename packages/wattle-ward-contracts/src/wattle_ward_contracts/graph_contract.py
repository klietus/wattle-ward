"""Reusable contract test suite for GraphStore adapters."""

from __future__ import annotations

import pytest
from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enums import EdgeType, ExposureTier, NodeType, TrustRing
from wattle_ward_core.domain.errors import ConcurrencyConflictError
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.ports.graph import GraphStore


class GraphStoreContractSuite:
    """Subclass and provide a `graph_store` pytest fixture implementing GraphStore."""

    async def test_node_crud_and_optimistic_concurrency(self, graph_store: GraphStore) -> None:
        env = EnvironmentNode(
            node_id="env:prod",
            name="prod",
            tier=TrustRing.RING_0,
            exposure_tier=ExposureTier.INTERNET_FACING,
        ).with_computed_hash()
        saved = await graph_store.upsert_node(env)
        assert saved.node_id == "env:prod"

        loaded = await graph_store.get_node("env:prod")
        assert loaded is not None
        assert isinstance(loaded, EnvironmentNode)
        assert loaded.tier == TrustRing.RING_0

        # Matching expected_version succeeds
        updated = loaded.model_copy(update={"version": 2, "tier": TrustRing.RING_1})
        saved2 = await graph_store.upsert_node(updated, expected_version=1)
        assert saved2.version == 2

        # Stale expected_version MUST raise ConcurrencyConflictError
        stale = saved2.model_copy(update={"version": 3, "tier": TrustRing.RING_2})
        with pytest.raises(ConcurrencyConflictError):
            await graph_store.upsert_node(stale, expected_version=1)

    async def test_edges_and_bounded_bfs(self, graph_store: GraphStore) -> None:
        env = EnvironmentNode(node_id="env:us", name="us").with_computed_hash()
        svc = ServiceNode(node_id="svc:pay", name="pay").with_computed_hash()
        ep = EndpointNode(
            node_id="ep:pay/v1", service_id="svc:pay", method="POST", path="/v1"
        ).with_computed_hash()
        await graph_store.upsert_node(env)
        await graph_store.upsert_node(svc)
        await graph_store.upsert_node(ep)

        await graph_store.upsert_edge(
            GraphEdge(
                edge_id=GraphEdge.make_id(EdgeType.HOSTS, "env:us", "svc:pay"),
                edge_type=EdgeType.HOSTS,
                source_id="env:us",
                target_id="svc:pay",
            )
        )
        await graph_store.upsert_edge(
            GraphEdge(
                edge_id=GraphEdge.make_id(EdgeType.EXPOSES, "svc:pay", "ep:pay/v1"),
                edge_type=EdgeType.EXPOSES,
                source_id="svc:pay",
                target_id="ep:pay/v1",
            )
        )

        depth1 = await graph_store.traverse_bfs("env:us", max_depth=1, direction="out")
        assert set(depth1.nodes.keys()) == {"env:us", "svc:pay"}

        depth2 = await graph_store.traverse_bfs("env:us", max_depth=2, direction="out")
        assert set(depth2.nodes.keys()) == {"env:us", "svc:pay", "ep:pay/v1"}
        assert len(depth2.edges) == 2
        assert len(await graph_store.list_nodes(NodeType.SERVICE)) == 1
