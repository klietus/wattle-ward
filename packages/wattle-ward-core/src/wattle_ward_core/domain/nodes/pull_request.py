"""PRNode schema — pull request lifecycle and inherited upstream security context."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import NodeType, PROriginType, PRStatus, TrustRing
from wattle_ward_core.domain.nodes.base import BaseNode


class PRNode(BaseNode):
    node_type: Literal[NodeType.PR] = NodeType.PR
    repo: str
    pr_number: int
    title: str
    status: PRStatus = PRStatus.OPEN
    commit_sha: str = ""
    author: str = ""
    origin_type: PROriginType = PROriginType.MAINTENANCE
    inherited_compliance_scope: list[str] = Field(default_factory=list)
    inherited_trust_ring: TrustRing = TrustRing.RING_3
    inherited_invariants: list[str] = Field(default_factory=list)
    inherited_oracle_hashes: list[str] = Field(default_factory=list)
    candidate_image_digest: str | None = None
