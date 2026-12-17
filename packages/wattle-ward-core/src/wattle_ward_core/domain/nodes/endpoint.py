"""EndpointNode schema — HTTP/RPC route, ingress exposure, and authentication scheme."""

from __future__ import annotations

from typing import Literal

from wattle_ward_core.domain.enums import ExposureTier, NodeType
from wattle_ward_core.domain.nodes.base import BaseNode


class EndpointNode(BaseNode):
    node_type: Literal[NodeType.ENDPOINT] = NodeType.ENDPOINT
    service_id: str
    method: str
    path: str
    protocol: str = "http"
    ingress: ExposureTier = ExposureTier.INTERNAL_VPC
    auth_scheme: str = "unknown"
    api_version: str = "v1"
    commit_sha: str = ""
