"""ADRNode schema — architectural decision records, invariants, and trust boundaries."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import NodeType
from wattle_ward_core.domain.nodes.base import BaseNode


class ADRNode(BaseNode):
    node_type: Literal[NodeType.ADR] = NodeType.ADR
    adr_id: str
    title: str
    status: str = "accepted"
    repo_path: str = ""
    spec_hash: str = ""
    invariants: list[str] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list)
