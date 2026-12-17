"""ServiceNode schema — microservice metadata, CODEOWNERS, and routing queue."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import DataSensitivity, NodeType, TrustRing
from wattle_ward_core.domain.nodes.base import BaseNode


class ServiceNode(BaseNode):
    node_type: Literal[NodeType.SERVICE] = NodeType.SERVICE
    name: str
    repo_url: str = ""
    commit_sha: str = ""
    codeowners: list[str] = Field(default_factory=list)
    git_velocity_owner: str | None = None
    routing_issue_queue_ref: str | None = None
    trust_ring: TrustRing = TrustRing.RING_2
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    deprecated: bool = False
