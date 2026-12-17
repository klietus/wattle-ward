"""ThreatModelNode schema — trust boundaries, security invariants, and assumed controls."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import NodeType
from wattle_ward_core.domain.nodes.base import BaseNode


class ThreatModelNode(BaseNode):
    node_type: Literal[NodeType.THREAT_MODEL] = NodeType.THREAT_MODEL
    name: str
    repo_path: str = ""
    spec_hash: str = ""
    trust_boundaries: list[str] = Field(default_factory=list)
    invariants: list[str] = Field(default_factory=list)
    assumed_controls: list[str] = Field(default_factory=list)
