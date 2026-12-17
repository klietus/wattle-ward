"""Amazon Neptune GraphStore adapter stub."""

from __future__ import annotations

from wattle_ward_core.domain.edges import GraphEdge
from wattle_ward_core.domain.enums import EdgeType, NodeType
from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.ports.graph import TraversalResult

from wattle_ward_aws.config import AWSAdapterConfig


class NeptuneGraphStore:
    """Protocol-compliant Amazon Neptune (openCypher/Gremlin) GraphStore stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    @property
    def config(self) -> AWSAdapterConfig:
        return self._config

    def _not_configured(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"NeptuneGraphStore.{op} requires AWS SDK wiring against '{self._config.neptune_endpoint}'."
        )

    async def initialize(self) -> None:
        raise self._not_configured("initialize")

    async def upsert_node(self, node: BaseNode, *, expected_version: int | None = None) -> BaseNode:
        raise self._not_configured("upsert_node")

    async def get_node(self, node_id: str) -> BaseNode | None:
        raise self._not_configured("get_node")

    async def list_nodes(self, node_type: NodeType | None = None) -> list[BaseNode]:
        raise self._not_configured("list_nodes")

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        raise self._not_configured("upsert_edge")

    async def get_edges(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        edge_type: EdgeType | None = None,
    ) -> list[GraphEdge]:
        raise self._not_configured("get_edges")

    async def traverse_bfs(
        self,
        root_id: str,
        *,
        max_depth: int = 3,
        direction: str = "both",
        edge_types: set[EdgeType] | None = None,
    ) -> TraversalResult:
        raise self._not_configured("traverse_bfs")

    async def close(self) -> None:
        raise self._not_configured("close")
