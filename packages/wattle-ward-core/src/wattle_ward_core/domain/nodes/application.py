"""ApplicationNode schema — enterprise application boundary grouping services and per-app environments."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import DataSensitivity, NodeType, TrustRing
from wattle_ward_core.domain.nodes.base import BaseNode


class ApplicationNode(BaseNode):
    """Enterprise application owning 1..N ServiceNodes and its own dev/qa/staging/prod environments."""

    node_type: Literal[NodeType.APPLICATION] = NodeType.APPLICATION
    name: str
    project_id: str | None = None
    owner_team: str = ""
    tier: TrustRing = TrustRing.RING_2
    compliance_scope: list[str] = Field(default_factory=list)
    data_sensitivity: list[DataSensitivity] = Field(default_factory=list)
    default_staging_env_id: str | None = None
    active_status: bool = True
