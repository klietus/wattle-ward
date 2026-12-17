"""Typed directional edges and allowed graph topology rules."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from wattle_ward_core.domain.enums import EdgeType, NodeType
from wattle_ward_core.domain.errors import InvalidEdgeTopologyError


class GraphEdge(BaseModel):
    """Typed directional edge between two Symbolic Graph nodes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    edge_id: str
    edge_type: EdgeType
    source_id: str
    target_id: str
    properties: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @classmethod
    def make_id(cls, edge_type: EdgeType, source_id: str, target_id: str) -> str:
        return f"{source_id}--{edge_type.value}-->{target_id}"


ALLOWED_EDGE_ENDPOINTS: dict[EdgeType, tuple[frozenset[NodeType], frozenset[NodeType]]] = {
    EdgeType.HOSTS: (
        frozenset({NodeType.ENVIRONMENT}),
        frozenset({NodeType.APPLICATION, NodeType.SERVICE, NodeType.DEPLOYMENT}),
    ),
    EdgeType.OWNS: (
        frozenset({NodeType.PROJECT}),
        frozenset({NodeType.APPLICATION, NodeType.SERVICE}),
    ),
    EdgeType.CONTAINS: (
        frozenset({NodeType.APPLICATION}),
        frozenset({NodeType.SERVICE}),
    ),
    EdgeType.HAS_ENVIRONMENT: (
        frozenset({NodeType.APPLICATION}),
        frozenset({NodeType.ENVIRONMENT}),
    ),
    EdgeType.EXPOSES: (
        frozenset({NodeType.SERVICE}),
        frozenset({NodeType.ENDPOINT}),
    ),
    EdgeType.DEPLOYS: (
        frozenset({NodeType.DEPLOYMENT}),
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE}),
    ),
    EdgeType.DEPLOYED_BY: (
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE}),
        frozenset({NodeType.DEPLOYMENT}),
    ),
    EdgeType.BOUND_TO: (
        frozenset({NodeType.CONTROL}),
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE, NodeType.APPLICATION}),
    ),
    EdgeType.PROTECTED_BY: (
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE, NodeType.APPLICATION}),
        frozenset({NodeType.CONTROL}),
    ),
    EdgeType.AFFECTS: (
        frozenset({NodeType.VULNERABILITY}),
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE, NodeType.APPLICATION}),
    ),
    EdgeType.VERIFIED_BY: (
        frozenset({NodeType.VULNERABILITY}),
        frozenset({NodeType.ORACLE}),
    ),
    EdgeType.MITIGATES: (
        frozenset({NodeType.CONTROL}),
        frozenset({NodeType.VULNERABILITY}),
    ),
    EdgeType.REMEDIATES: (
        frozenset({NodeType.PR}),
        frozenset({NodeType.VULNERABILITY}),
    ),
    EdgeType.CLOSES: (
        frozenset({NodeType.PR}),
        frozenset({NodeType.VULNERABILITY}),
    ),
    EdgeType.ADVANCES: (
        frozenset({NodeType.PR}),
        frozenset({NodeType.PROJECT}),
    ),
    EdgeType.COMPLETES: (
        frozenset({NodeType.PR}),
        frozenset({NodeType.PROJECT}),
    ),
    EdgeType.BUNDLES: (
        frozenset({NodeType.DEPLOYMENT}),
        frozenset({NodeType.PR}),
    ),
    EdgeType.GOVERNS: (
        frozenset({NodeType.THREAT_MODEL, NodeType.ADR}),
        frozenset({NodeType.SERVICE, NodeType.PROJECT}),
    ),
    EdgeType.ASSUMES: (
        frozenset({NodeType.THREAT_MODEL, NodeType.ADR}),
        frozenset({NodeType.CONTROL}),
    ),
    EdgeType.TRACKS: (
        frozenset({NodeType.TICKET}),
        frozenset({NodeType.VULNERABILITY, NodeType.PROJECT, NodeType.SERVICE}),
    ),
    EdgeType.CALLS: (
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE}),
        frozenset({NodeType.ENDPOINT, NodeType.SERVICE}),
    ),
}


def validate_edge_topology(
    edge_type: EdgeType,
    source_type: NodeType,
    target_type: NodeType,
) -> None:
    """Validate that an edge connects permitted source and target node types."""
    allowed_sources, allowed_targets = ALLOWED_EDGE_ENDPOINTS[edge_type]
    if source_type not in allowed_sources or target_type not in allowed_targets:
        raise InvalidEdgeTopologyError(
            f"Edge '{edge_type.value}' cannot connect '{source_type.value}' -> '{target_type.value}'"
        )
