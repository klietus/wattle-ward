"""SQLiteGraphStore — local GraphStore adapter with optimistic concurrency and bounded BFS."""

from __future__ import annotations

import json
from collections import deque
from datetime import datetime
from pathlib import Path

from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enums import EdgeType, NodeType
from wattle_ward_core.domain.errors import ConcurrencyConflictError
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.nodes.registry import parse_node
from wattle_ward_core.ports.graph import TraversalResult

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase


class SQLiteGraphStore:
    """SQLite-backed Symbolic Graph store storing indexed envelopes + JSON node payloads."""

    def __init__(self, db: SharedSQLiteDatabase | str | Path) -> None:
        if isinstance(db, SharedSQLiteDatabase):
            self._db = db
            self._owns_db = False
        else:
            self._db = SharedSQLiteDatabase(db)
            self._owns_db = True

    async def initialize(self) -> None:
        conn = await self._db.connect()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                node_id TEXT PRIMARY KEY,
                node_type TEXT NOT NULL,
                version INTEGER NOT NULL,
                state_version_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(node_type);

            CREATE TABLE IF NOT EXISTS edges (
                edge_id TEXT PRIMARY KEY,
                edge_type TEXT NOT NULL,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                properties_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(edge_type, source_id, target_id)
            );
            CREATE INDEX IF NOT EXISTS idx_edges_source ON edges(source_id);
            CREATE INDEX IF NOT EXISTS idx_edges_target ON edges(target_id);
            """
        )
        await conn.commit()

    async def upsert_node(
        self,
        node: BaseNode,
        *,
        expected_version: int | None = None,
    ) -> BaseNode:
        conn = await self._db.connect()
        payload_json = node.model_dump_json()

        async with conn.execute(
            "SELECT version FROM nodes WHERE node_id = ?", (node.node_id,)
        ) as cur:
            row = await cur.fetchone()

        if row is None:
            if expected_version is not None and expected_version != 0:
                raise ConcurrencyConflictError(
                    f"Node '{node.node_id}' does not exist (expected_version={expected_version})"
                )
            await conn.execute(
                """
                INSERT INTO nodes (
                    node_id, node_type, version, state_version_hash,
                    created_at, updated_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    node.node_id,
                    node.node_type.value,
                    node.version,
                    node.state_version_hash,
                    node.created_at.isoformat(),
                    node.updated_at.isoformat(),
                    payload_json,
                ),
            )
        else:
            current_ver = int(row["version"])
            if expected_version is not None and current_ver != expected_version:
                raise ConcurrencyConflictError(
                    f"Optimistic lock conflict on '{node.node_id}': "
                    f"expected v{expected_version}, found v{current_ver}"
                )
            if expected_version is not None:
                res = await conn.execute(
                    """
                    UPDATE nodes
                    SET node_type = ?, version = ?, state_version_hash = ?,
                        updated_at = ?, payload_json = ?
                    WHERE node_id = ? AND version = ?
                    """,
                    (
                        node.node_type.value,
                        node.version,
                        node.state_version_hash,
                        node.updated_at.isoformat(),
                        payload_json,
                        node.node_id,
                        expected_version,
                    ),
                )
                if res.rowcount != 1:
                    raise ConcurrencyConflictError(
                        f"Concurrent update detected on '{node.node_id}'"
                    )
            else:
                await conn.execute(
                    """
                    UPDATE nodes
                    SET node_type = ?, version = ?, state_version_hash = ?,
                        updated_at = ?, payload_json = ?
                    WHERE node_id = ?
                    """,
                    (
                        node.node_type.value,
                        node.version,
                        node.state_version_hash,
                        node.updated_at.isoformat(),
                        payload_json,
                        node.node_id,
                    ),
                )

        await conn.commit()
        return node

    async def get_node(self, node_id: str) -> BaseNode | None:
        conn = await self._db.connect()
        async with conn.execute(
            "SELECT payload_json FROM nodes WHERE node_id = ?", (node_id,)
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return parse_node(json.loads(str(row["payload_json"])))

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        conn = await self._db.connect()
        if node_type is None:
            sql = "SELECT payload_json FROM nodes ORDER BY created_at ASC"
            params: tuple[str, ...] = ()
        else:
            sql = "SELECT payload_json FROM nodes WHERE node_type = ? ORDER BY created_at ASC"
            params = (node_type.value,)
        async with conn.execute(sql, params) as cur:
            rows = await cur.fetchall()
        return [parse_node(json.loads(str(r["payload_json"]))) for r in rows]

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        conn = await self._db.connect()
        props_json = json.dumps(edge.properties, sort_keys=True)
        await conn.execute(
            """
            INSERT INTO edges (
                edge_id, edge_type, source_id, target_id,
                properties_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(edge_type, source_id, target_id) DO UPDATE SET
                properties_json = excluded.properties_json,
                updated_at = excluded.updated_at
            """,
            (
                edge.edge_id,
                edge.edge_type.value,
                edge.source_id,
                edge.target_id,
                props_json,
                edge.created_at.isoformat(),
                edge.updated_at.isoformat(),
            ),
        )
        await conn.commit()
        return edge

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
    ) -> list[GraphEdge]:
        conn = await self._db.connect()
        edge_type_val = edge_type.value if edge_type is not None else None
        async with conn.execute(
            """
            SELECT * FROM edges
            WHERE (? IS NULL OR source_id = ?)
              AND (? IS NULL OR target_id = ?)
              AND (? IS NULL OR edge_type = ?)
            ORDER BY created_at ASC
            """,
            (source_id, source_id, target_id, target_id, edge_type_val, edge_type_val),
        ) as cur:
            rows = await cur.fetchall()

        return [
            GraphEdge(
                edge_id=str(r["edge_id"]),
                edge_type=EdgeType(str(r["edge_type"])),
                source_id=str(r["source_id"]),
                target_id=str(r["target_id"]),
                properties=json.loads(str(r["properties_json"])),
                created_at=datetime.fromisoformat(str(r["created_at"])),
                updated_at=datetime.fromisoformat(str(r["updated_at"])),
            )
            for r in rows
        ]

    async def traverse_bfs(
        self,
        root_id: str,
        *,
        max_depth: int = 3,
        direction: str = "both",
        edge_types: set[EdgeType] | None = None,
    ) -> TraversalResult:
        nodes: dict[str, BaseNode] = {}
        seen_edges: dict[str, GraphEdge] = {}

        root = await self.get_node(root_id)
        if root is None:
            return TraversalResult(root_id=root_id, nodes={}, edges=[])

        nodes[root_id] = root
        queue: deque[tuple[str, int]] = deque([(root_id, 0)])

        while queue:
            current_id, depth = queue.popleft()
            if depth >= max_depth:
                continue

            adjacent_edges: list[GraphEdge] = []
            if direction in {"out", "both"}:
                adjacent_edges.extend(await self.get_edges(source_id=current_id))
            if direction in {"in", "both"}:
                adjacent_edges.extend(await self.get_edges(target_id=current_id))

            for edge in adjacent_edges:
                if edge_types is not None and edge.edge_type not in edge_types:
                    continue
                seen_edges[edge.edge_id] = edge
                neighbor_id = edge.target_id if edge.source_id == current_id else edge.source_id
                if neighbor_id not in nodes:
                    neighbor = await self.get_node(neighbor_id)
                    if neighbor is not None:
                        nodes[neighbor_id] = neighbor
                        queue.append((neighbor_id, depth + 1))

        return TraversalResult(
            root_id=root_id,
            nodes=nodes,
            edges=list(seen_edges.values()),
        )

    async def close(self) -> None:
        await self._db.close()
