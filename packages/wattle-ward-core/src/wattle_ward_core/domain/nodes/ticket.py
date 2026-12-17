"""TicketNode schema — issue tracker state, deprecation targets, and feature flags."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import NodeType, TicketState
from wattle_ward_core.domain.nodes.base import BaseNode


class TicketNode(BaseNode):
    node_type: Literal[NodeType.TICKET] = NodeType.TICKET
    external_key: str
    state: TicketState = TicketState.ACTIVE
    epic_ref: str | None = None
    owner_team: str = ""
    deprecation_target: datetime | None = None
    feature_flags: dict[str, bool] = Field(default_factory=dict)
