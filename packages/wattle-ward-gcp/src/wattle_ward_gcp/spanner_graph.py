"""Google Cloud Spanner Graph GraphStore adapter stub."""

from __future__ import annotations

from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enums import EdgeType, NodeType
from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.ports.graph import TraversalResult

from wattle_ward_gcp.config import GCPAdapterConfig


class SpannerGraphStore:
    """Protocol-compliant Cloud Spanner Graph GraphStore stub."""

    def __init__(self, config: GCPAdapterConfig) -> None:
        self._config = config

    @property
    def config(self) -> GCPAdapterConfig:
        return self._config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"SpannerGraphStore.{op} requires google-cloud-spanner wiring for "
            f"'{self._config.project_id}/{self._config.spanner_instance}/{self._config.spanner_database}'."
        )

    async def initialize(self) -> None:
        raise self._err("initialize")

    async def upsert_node(self, node: BaseNode, *, expected_version: int | None = None) -> BaseNode:
        raise self._err("upsert_node")

    async def get_node(self, node_id: str) -> BaseNode | None:
        raise self._err("get_node")

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        raise self._err("list_nodes")

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        raise self._err("upsert_edge")

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
    ) -> list[GraphEdge]:
        raise self._err("get_edges")

    async def traverse_bfs(
        self,
        root_id: str,
        *,
        max_depth: int = 3,
        direction: str = "both",
        edge_types: set[EdgeType] | None = None,
    ) -> TraversalResult:
        raise self._err("traverse_bfs")

    async def close(self) -> None:
        raise self._err("close")
