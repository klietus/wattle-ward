"""Amazon Neptune openCypher GraphStore implementation (`boto3` `neptunedata`)."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from typing import Any

from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enums import EdgeType, NodeType
from wattle_ward_core.domain.errors import ConcurrencyConflictError
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.nodes.registry import parse_node
from wattle_ward_core.ports.graph import TraversalResult

from wattle_ward_aws._sdk import require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig


class NeptuneGraphStore:
    """Amazon Neptune GraphStore backed by parameterized `neptunedata` openCypher queries."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client

    @property
    def config(self) -> AWSAdapterConfig:
        return self._config

    def _neptune(self) -> Any:
        if self._client is None:
            endpoint = self._config.neptune_endpoint.replace("wss://", "https://").replace(
                "/gremlin", ""
            )
            self._client = require_boto3_client(
                "neptunedata",
                region=self._config.region,
                adapter_name="NeptuneGraphStore",
                endpoint_url=endpoint,
            )
        return self._client

    def _query_sync(
        self, cypher: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        kwargs: dict[str, Any] = {"openCypherQuery": cypher}
        if params is not None:
            kwargs["parameters"] = json.dumps(params)
        resp = self._neptune().execute_open_cypher_query(**kwargs)
        results = resp.get("results", [])
        return list(results) if isinstance(results, list) else []

    async def initialize(self) -> None:
        await asyncio.to_thread(self._query_sync, "RETURN 1 AS ok")

    async def upsert_node(self, node: BaseNode, *, expected_version: int | None = None) -> BaseNode:
        existing = await self.get_node(node.node_id)
        if expected_version is not None and (
            existing is None or existing.version != expected_version
        ):
            actual = None if existing is None else existing.version
            raise ConcurrencyConflictError(
                f"Optimistic concurrency conflict on Neptune node '{node.node_id}': "
                f"expected version {expected_version}, found {actual}"
            )

        cypher = (
            "MERGE (n:WattleNode {node_id: $node_id}) "
            "SET n.node_type = $node_type, n.version = $version, "
            "n.state_version_hash = $state_version_hash, n.payload_json = $payload_json "
            "RETURN n.payload_json AS payload_json"
        )
        await asyncio.to_thread(
            self._query_sync,
            cypher,
            {
                "node_id": node.node_id,
                "node_type": node.node_type.value,
                "version": node.version,
                "state_version_hash": node.state_version_hash,
                "payload_json": node.model_dump_json(),
            },
        )
        return node

    async def get_node(self, node_id: str) -> BaseNode | None:
        rows = await asyncio.to_thread(
            self._query_sync,
            "MATCH (n:WattleNode {node_id: $node_id}) RETURN n.payload_json AS payload_json LIMIT 1",
            {"node_id": node_id},
        )
        if not rows:
            return None
        raw_json = rows[0].get("payload_json")
        if not isinstance(raw_json, str):
            return None
        return parse_node(json.loads(raw_json))

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        if node_type is None:
            rows = await asyncio.to_thread(
                self._query_sync,
                "MATCH (n:WattleNode) RETURN n.payload_json AS payload_json",
            )
        else:
            rows = await asyncio.to_thread(
                self._query_sync,
                "MATCH (n:WattleNode {node_type: $node_type}) RETURN n.payload_json AS payload_json",
                {"node_type": node_type.value},
            )
        return [
            parse_node(json.loads(r["payload_json"]))
            for r in rows
            if isinstance(r.get("payload_json"), str)
        ]

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        cypher = (
            "MATCH (s:WattleNode {node_id: $source_id}), (t:WattleNode {node_id: $target_id}) "
            "MERGE (s)-[r:WATTLE_EDGE {edge_id: $edge_id}]->(t) "
            "SET r.edge_type = $edge_type, r.payload_json = $payload_json "
            "RETURN r.edge_id AS edge_id"
        )
        await asyncio.to_thread(
            self._query_sync,
            cypher,
            {
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "edge_id": edge.edge_id,
                "edge_type": edge.edge_type.value,
                "payload_json": edge.model_dump_json(),
            },
        )
        return edge

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
    ) -> list[GraphEdge]:
        clauses: list[str] = []
        params: dict[str, Any] = {}
        if source_id is not None:
            clauses.append("s.node_id = $source_id")
            params["source_id"] = source_id
        if target_id is not None:
            clauses.append("t.node_id = $target_id")
            params["target_id"] = target_id
        if edge_type is not None:
            clauses.append("r.edge_type = $edge_type")
            params["edge_type"] = edge_type.value

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        cypher = (
            f"MATCH (s:WattleNode)-[r:WATTLE_EDGE]->(t:WattleNode){where_sql} "
            "RETURN r.payload_json AS payload_json"
        )
        rows = await asyncio.to_thread(self._query_sync, cypher, params or None)
        return [
            GraphEdge.model_validate_json(r["payload_json"])
            for r in rows
            if isinstance(r.get("payload_json"), str)
        ]

    async def traverse_bfs(
        self,
        root_id: str,
        *,
        max_depth: int = 3,
        direction: str = "both",
        edge_types: set[EdgeType] | None = None,
    ) -> TraversalResult:
        root = await self.get_node(root_id)
        if root is None:
            return TraversalResult(root_id=root_id, nodes={}, edges=[])

        visited_nodes: dict[str, BaseNode] = {root_id: root}
        collected_edges: dict[str, GraphEdge] = {}
        queue: deque[tuple[str, int]] = deque([(root_id, 0)])

        while queue:
            current_id, depth = queue.popleft()
            if depth >= max_depth:
                continue

            adjacent: list[tuple[GraphEdge, str]] = []
            if direction in {"out", "both"}:
                for edge in await self.get_edges(source_id=current_id):
                    adjacent.append((edge, edge.target_id))
            if direction in {"in", "both"}:
                for edge in await self.get_edges(target_id=current_id):
                    adjacent.append((edge, edge.source_id))

            for edge, neighbor_id in adjacent:
                if edge_types is not None and edge.edge_type not in edge_types:
                    continue
                collected_edges[edge.edge_id] = edge
                if neighbor_id not in visited_nodes:
                    neighbor = await self.get_node(neighbor_id)
                    if neighbor is not None:
                        visited_nodes[neighbor_id] = neighbor
                        queue.append((neighbor_id, depth + 1))

        return TraversalResult(
            root_id=root_id,
            nodes=visited_nodes,
            edges=list(collected_edges.values()),
        )

    async def close(self) -> None:
        return None
