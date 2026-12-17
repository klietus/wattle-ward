"""All 13 Symbolic Graph node types (one file per node type) and registry helpers."""

from wattle_ward_core.domain.nodes.adr import ADRNode
from wattle_ward_core.domain.nodes.application import ApplicationNode
from wattle_ward_core.domain.nodes.base import BaseNode, compute_state_version_hash
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.nodes.deployment import DeploymentNode
from wattle_ward_core.domain.nodes.endpoint import EndpointNode
from wattle_ward_core.domain.nodes.environment import EnvironmentNode
from wattle_ward_core.domain.nodes.oracle import OracleNode
from wattle_ward_core.domain.nodes.project import ProjectNode
from wattle_ward_core.domain.nodes.pull_request import PRNode
from wattle_ward_core.domain.nodes.registry import (
    NODE_REGISTRY,
    clear_upcasters,
    parse_node,
    register_node_model,
    register_upcaster,
)
from wattle_ward_core.domain.nodes.service import ServiceNode
from wattle_ward_core.domain.nodes.threat_model import ThreatModelNode
from wattle_ward_core.domain.nodes.ticket import TicketNode
from wattle_ward_core.domain.nodes.vulnerability import VulnerabilityNode

__all__ = [
    "NODE_REGISTRY",
    "ADRNode",
    "ApplicationNode",
    "BaseNode",
    "ControlNode",
    "DeploymentNode",
    "EndpointNode",
    "EnvironmentNode",
    "OracleNode",
    "PRNode",
    "ProjectNode",
    "ServiceNode",
    "ThreatModelNode",
    "TicketNode",
    "VulnerabilityNode",
    "clear_upcasters",
    "compute_state_version_hash",
    "parse_node",
    "register_node_model",
    "register_upcaster",
]
