"""Google Cloud Spanner GraphStore implementation (`google-cloud-spanner`)."""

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

from wattle_ward_gcp._sdk import require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig


class SpannerGraphStore:
    """Cloud Spanner GraphStore with transactional optimistic locking and bounded BFS."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        database: Any | None = None,
    ) -> None:
        self._config = config
        self._database = database

    @property
    def config(self) -> GCPAdapterConfig:
        return self._config

    def _db(self) -> Any:
        if self._database is None:
            spanner = require_gcp_module("google.cloud.spanner", adapter_name="SpannerGraphStore")
            client = spanner.Client(project=self._config.project_id)
            instance = client.instance(self._config.spanner_instance)
            self._database = instance.database(self._config.spanner_database)
        return self._database

    def _query_rows_sync(
        self, sql: str, params: dict[str, Any] | None = None
    ) -> list[tuple[Any, ...]]:
        with self._db().snapshot() as snapshot:
            if params:
                return list(snapshot.execute_sql(sql, params=params))
            return list(snapshot.execute_sql(sql))

    async def initialize(self) -> None:
        await asyncio.to_thread(self._query_rows_sync, "SELECT 1")

    async def upsert_node(self, node: BaseNode, *, expected_version: int | None = None) -> BaseNode:
        def _txn(transaction: Any) -> None:
            rows = list(
                transaction.execute_sql(
                    "SELECT version FROM nodes WHERE node_id = @node_id",
                    params={"node_id": node.node_id},
                )
            )
            existing_version = int(rows[0][0]) if rows else None
            if expected_version is not None and existing_version != expected_version:
                raise ConcurrencyConflictError(
                    f"Optimistic concurrency conflict on Spanner node '{node.node_id}': "
                    f"expected version {expected_version}, found {existing_version}"
                )
            if existing_version is None:
                transaction.execute_update(
                    "INSERT INTO nodes (node_id, node_type, version, state_version_hash, payload_json) "
                    "VALUES (@node_id, @node_type, @version, @state_version_hash, @payload_json)",
                    params={
                        "node_id": node.node_id,
                        "node_type": node.node_type.value,
                        "version": node.version,
                        "state_version_hash": node.state_version_hash,
                        "payload_json": node.model_dump_json(),
                    },
                )
            else:
                transaction.execute_update(
                    "UPDATE nodes SET node_type = @node_type, version = @version, "
                    "state_version_hash = @state_version_hash, payload_json = @payload_json "
                    "WHERE node_id = @node_id",
                    params={
                        "node_id": node.node_id,
                        "node_type": node.node_type.value,
                        "version": node.version,
                        "state_version_hash": node.state_version_hash,
                        "payload_json": node.model_dump_json(),
                    },
                )

        await asyncio.to_thread(self._db().run_in_transaction, _txn)
        return node

    async def get_node(self, node_id: str) -> BaseNode | None:
        rows = await asyncio.to_thread(
            self._query_rows_sync,
            "SELECT payload_json FROM nodes WHERE node_id = @node_id",
            {"node_id": node_id},
        )
        if not rows:
            return None
        return parse_node(json.loads(str(rows[0][0])))

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        if node_type is None:
            rows = await asyncio.to_thread(
                self._query_rows_sync,
                "SELECT payload_json FROM nodes",
            )
        else:
            rows = await asyncio.to_thread(
                self._query_rows_sync,
                "SELECT payload_json FROM nodes WHERE node_type = @node_type",
                {"node_type": node_type.value},
            )
        return [parse_node(json.loads(str(r[0]))) for r in rows]

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        def _txn(transaction: Any) -> None:
            rows = list(
                transaction.execute_sql(
                    "SELECT edge_id FROM edges WHERE edge_id = @edge_id",
                    params={"edge_id": edge.edge_id},
                )
            )
            params = {
                "edge_id": edge.edge_id,
                "edge_type": edge.edge_type.value,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "payload_json": edge.model_dump_json(),
            }
            if not rows:
                transaction.execute_update(
                    "INSERT INTO edges (edge_id, edge_type, source_id, target_id, payload_json) "
                    "VALUES (@edge_id, @edge_type, @source_id, @target_id, @payload_json)",
                    params=params,
                )
            else:
                transaction.execute_update(
                    "UPDATE edges SET edge_type = @edge_type, source_id = @source_id, "
                    "target_id = @target_id, payload_json = @payload_json "
                    "WHERE edge_id = @edge_id",
                    params=params,
                )

        await asyncio.to_thread(self._db().run_in_transaction, _txn)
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
            clauses.append("source_id = @source_id")
            params["source_id"] = source_id
        if target_id is not None:
            clauses.append("target_id = @target_id")
            params["target_id"] = target_id
        if edge_type is not None:
            clauses.append("edge_type = @edge_type")
            params["edge_type"] = edge_type.value

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = await asyncio.to_thread(
            self._query_rows_sync,
            f"SELECT payload_json FROM edges{where_sql}",
            params or None,
        )
        return [GraphEdge.model_validate_json(str(r[0])) for r in rows]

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
