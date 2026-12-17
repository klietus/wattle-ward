"""GraphStore port interface — single source of truth for Symbolic Graph nodes & edges."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enums import EdgeType, NodeType
from wattle_ward_core.domain.nodes.base import BaseNode


@dataclass(frozen=True)
class TraversalResult:
    """Bounded BFS traversal output returning discovered nodes and connecting edges."""

    root_id: str
    nodes: dict[str, BaseNode]
    edges: list[GraphEdge]


@runtime_checkable
class GraphStore(Protocol):
    """Port for typed property-graph persistence with optimistic concurrency control."""

    async def initialize(self) -> None: ...

    async def upsert_node(
        self,
        node: BaseNode,
        *,
        expected_version: int | None = None,
    ) -> BaseNode: ...

    async def get_node(self, node_id: str) -> BaseNode | None: ...

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]: ...

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge: ...

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
    ) -> list[GraphEdge]: ...

    async def traverse_bfs(
        self,
        root_id: str,
        *,
        max_depth: int = 3,
        direction: str = "both",  # out | in | both
        edge_types: set[EdgeType] | None = None,
    ) -> TraversalResult: ...

    async def close(self) -> None: ...
