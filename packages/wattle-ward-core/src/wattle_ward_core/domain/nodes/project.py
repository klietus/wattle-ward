"""ProjectNode schema — ownership boundaries, compliance scope, and invariants."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import DataSensitivity, NodeType, ProjectState, TrustRing
from wattle_ward_core.domain.nodes.base import BaseNode


class ProjectNode(BaseNode):
    node_type: Literal[NodeType.PROJECT] = NodeType.PROJECT
    name: str
    state: ProjectState = ProjectState.ACTIVE
    owner_team: str
    repo_urls: list[str] = Field(default_factory=list)
    compliance_scope: list[str] = Field(default_factory=list)
    trust_ring: TrustRing = TrustRing.RING_2
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    invariants: list[str] = Field(default_factory=list)
