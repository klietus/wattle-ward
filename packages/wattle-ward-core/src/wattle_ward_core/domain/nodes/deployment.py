"""DeploymentNode schema — rollout state, container digest, and feature flags."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from wattle_ward_core.domain.enums import NodeType, RolloutState
from wattle_ward_core.domain.nodes.base import BaseNode


class DeploymentNode(BaseNode):
    node_type: Literal[NodeType.DEPLOYMENT] = NodeType.DEPLOYMENT
    service_id: str
    environment_id: str
    rollout_state: RolloutState = RolloutState.PENDING
    image_digest: str = ""
    commit_sha: str = ""
    version_tag: str = ""
    replica_count: int = 1
    feature_flags: dict[str, bool] = Field(default_factory=dict)
