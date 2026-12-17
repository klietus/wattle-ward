"""Node schema registry and schema_version upcaster pipeline."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from wattle_ward_core.domain.enums import NodeType
from wattle_ward_core.domain.nodes.adr import ADRNode
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.base import BaseNode
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode

NodeUpcaster = Callable[[dict[str, Any]], dict[str, Any]]

NODE_REGISTRY: dict[NodeType, type[BaseNode]] = {
    NodeType.ENVIRONMENT: EnvironmentNode,
    NodeType.PROJECT: ProjectNode,
    NodeType.APPLICATION: ApplicationNode,
    NodeType.SERVICE: ServiceNode,
    NodeType.ENDPOINT: EndpointNode,
    NodeType.PR: PRNode,
    NodeType.DEPLOYMENT: DeploymentNode,
    NodeType.VULNERABILITY: VulnerabilityNode,
    NodeType.ORACLE: OracleNode,
    NodeType.CONTROL: ControlNode,
    NodeType.THREAT_MODEL: ThreatModelNode,
    NodeType.ADR: ADRNode,
    NodeType.TICKET: TicketNode,
}

_UPCASTERS: dict[tuple[NodeType, int], NodeUpcaster] = {}


def register_node_model(node_type: NodeType, model_cls: type[BaseNode]) -> None:
    """Register or override a node model class in the schema registry."""
    NODE_REGISTRY[node_type] = model_cls


def register_upcaster(
    node_type: NodeType,
    from_version: int,
    upcaster: NodeUpcaster,
) -> None:
    """Register a pure payload upcaster migrating `from_version` -> `from_version + 1`."""
    _UPCASTERS[(node_type, from_version)] = upcaster


def clear_upcasters() -> None:
    """Clear registered upcasters (primarily for isolated test fixtures)."""
    _UPCASTERS.clear()


def parse_node(raw: dict[str, Any]) -> BaseNode:
    """Apply sequential schema upcasters and validate a raw payload into its typed node model."""
    node_type_val = raw.get("node_type")
    if node_type_val is None:
        raise ValueError("Node payload missing required 'node_type' field")
    node_type = NodeType(node_type_val)
    model_cls = NODE_REGISTRY[node_type]

    payload = dict(raw)
    current_version = int(payload.get("schema_version", 1))
    while (node_type, current_version) in _UPCASTERS:
        payload = _UPCASTERS[(node_type, current_version)](payload)
        current_version = int(payload.get("schema_version", current_version + 1))
        payload["schema_version"] = current_version

    return model_cls.model_validate(payload)
