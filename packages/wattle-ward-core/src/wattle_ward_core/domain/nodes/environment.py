"""EnvironmentNode schema — blast-radius ring, exposure tier, and compliance domains."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import ExposureTier, NodeType, TrustRing
from wattle_ward_core.domain.nodes.base import BaseNode


class EnvironmentNode(BaseNode):
    node_type: Literal[NodeType.ENVIRONMENT] = NodeType.ENVIRONMENT
    name: str
    tier: TrustRing = TrustRing.RING_2
    exposure_tier: ExposureTier = ExposureTier.INTERNAL_VPC
    compliance_domains: list[str] = Field(default_factory=list)
    active_status: bool = True
    cloud_account_ref: str | None = None
